# SPDX-License-Identifier: AGPL-3.0-or-later
"""Process isolation of untrusted processing (P1 E10.2/E10.3, issues #34 and #35).

Architecture: ONE SINGLE-USE WORKER PROCESS PER OPERATION, owned by the HTTP process.

- The HTTP process authenticates, parses and schema-validates the request, admits it (at most
  ``ENGINE_HTTP_MAX_CONCURRENCY`` operations, so at most that many workers, plus a bounded
  queue), then starts ``python -I -m signport_engine.api.worker`` in a NEW SESSION (own process
  group), with a minimal environment (only ``PATH``), only fds 0-2, cwd ``/``.
- The worker receives its configuration over stdin (never argv or environ; the HTTP service
  token and TLS settings are not sent), opens the services, applies its limits, answers
  ``ready``, then receives exactly one job, answers exactly one result and exits.
- IPC: length-prefixed frames (4-byte big-endian length, then UTF-8 JSON), bounded in both
  directions, strict JSON (duplicate members refused), validated structure. Never pickle.
- Enforcement, measured by the parent and by the kernel:
  * wall-clock deadline (``ENGINE_OPERATION_DEADLINE_SECONDS``) from admission to result: the
    parent SIGKILLs the worker's process group when it is reached; the worker also arms
    a ``setitimer`` deadline timer before opening its services, so it dies even if the parent
    is gone (before the init frame arrives an orphaned worker ends on stdin EOF);
  * CPU time (``ENGINE_WORKER_CPU_SECONDS``): ``RLIMIT_CPU`` soft limit (SIGXCPU) at the CPU
    used by initialization plus the budget, hard limit one second later (SIGKILL);
  * memory: ``RLIMIT_AS`` (address space, Linux; ``ENGINE_WORKER_MAX_ADDRESS_SPACE_MB``) and a
    resident-set watchdog sampled by the parent every 50 ms on Linux and macOS
    (``ENGINE_WORKER_MAX_RSS_MB``; sampled, so a spike shorter than the period can pass it;
    the address-space limit is the hard bound). macOS does not enforce ``RLIMIT_AS``:
    production refuses to start anywhere the address-space limit is not available;
  * no core dumps (``RLIMIT_CORE`` 0): a worker holds decrypted state and keys in memory.
- A worker's slot is released only after its process group was signalled (SIGKILL) and the
  direct child reaped (descendants are reaped by init once orphaned). A worker
  never outlives its operation.

What this protects against: CPU exhaustion, memory exhaustion, parser hangs, crashes and
native-library faults in the processing of one request; none of them can take the HTTP process
or other requests with it, and capacity always comes back. What it does NOT provide: exploit
containment. The worker runs with the Engine's UID, opens the authenticated state and the
keyring (it must: preparation and completion persist encrypted state), and can read and write
everything the Engine can. A compromised parser is as powerful as the Engine (see the E10 note).
"""

import contextlib
import ctypes
import ctypes.util
import errno
import json
import logging
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from signport_engine.api.errors import ApiError
from signport_engine.config import EngineSettings
from signport_engine.errors import ConfigurationError

log = logging.getLogger("signport_engine.http")

PROTOCOL_VERSION = 1
HEADER = struct.Struct(">I")
MAX_RESULT_BYTES = 1024 * 1024  # worker -> parent: response bodies are small (no reports)
MAX_DETAILS = 50
MAX_TEXT = 512
STARTUP_SECONDS = 30.0  # spawn + imports + opening the services (inside the deadline too)
POLL_SECONDS = 0.05  # resident-set sampling period
LEASE_MARGIN_SECONDS = 10  # spawn, clock flooring and kill/reap time between deadline and lease
_MIB = 1024 * 1024
# never sent to a worker: the HTTP service token and the HTTP process's TLS material
_HTTP_ONLY = ("ENGINE_SERVICE_TOKEN", "ENGINE_TLS_")
_FORWARDED = ("ENGINE_", "SIGNING_", "SIGNPORT_TEST_")


def _int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name)
    if raw is None:
        return default
    if not raw.isascii() or not raw.isdigit():
        raise ConfigurationError(f"{name} must be an integer")
    value = int(raw)
    if not low <= value <= high:
        raise ConfigurationError(f"{name} must be between {low} and {high}")
    return value


def address_space_limit_supported() -> bool:
    """``RLIMIT_AS`` is enforced by Linux; macOS accepts or rejects it but never enforces it."""
    return sys.platform.startswith("linux")


@dataclass(frozen=True, slots=True)
class IsolationSettings:
    mode: str  # "process" | "inline" (inline: test/development profiles only)
    deadline_seconds: int
    cpu_seconds: int
    max_rss_bytes: int
    max_address_space_bytes: int
    shutdown_grace_seconds: int

    @classmethod
    def from_env(cls, env: Mapping[str, str], *, profile: str, engine: EngineSettings) -> "IsolationSettings":
        mode = env.get("ENGINE_ISOLATION", "process")
        if mode not in ("process", "inline"):
            raise ConfigurationError("ENGINE_ISOLATION must be 'process' or 'inline'")
        if mode == "inline" and profile == "production":
            raise ConfigurationError("production requires ENGINE_ISOLATION=process")
        if profile == "production" and not address_space_limit_supported():
            raise ConfigurationError("production requires a platform enforcing RLIMIT_AS (Linux)")
        settings = cls(
            mode=mode,
            deadline_seconds=_int(env, "ENGINE_OPERATION_DEADLINE_SECONDS", 120, 5, 900),
            cpu_seconds=_int(env, "ENGINE_WORKER_CPU_SECONDS", 60, 1, 900),
            max_rss_bytes=_int(env, "ENGINE_WORKER_MAX_RSS_MB", 1024, 64, 65536) * _MIB,
            max_address_space_bytes=_int(env, "ENGINE_WORKER_MAX_ADDRESS_SPACE_MB", 4096, 1024, 262144)
            * _MIB,
            shutdown_grace_seconds=_int(env, "ENGINE_SHUTDOWN_GRACE_SECONDS", 30, 0, 600),
        )
        if settings.cpu_seconds > settings.deadline_seconds:
            raise ConfigurationError("ENGINE_WORKER_CPU_SECONDS must not exceed the operation deadline")
        if settings.deadline_seconds <= engine.validation_timeout_seconds:
            # a validation must be able to finish (or record 'failed') inside its worker
            raise ConfigurationError("ENGINE_OPERATION_DEADLINE_SECONDS must exceed the validation timeout")
        if settings.deadline_seconds + LEASE_MARGIN_SECONDS > engine.idempotency_lease_seconds:
            # a reservation's lease must outlive the worker that holds it: once the lease has
            # expired, its original worker is certainly dead (killed at the deadline)
            raise ConfigurationError(
                "ENGINE_OPERATION_DEADLINE_SECONDS plus 10 s must not exceed the idempotency lease"
            )
        return settings


class WorkerFailure(Exception):
    """A worker did not produce a valid result. ``kind``: startup, deadline, cpu, memory, crash,
    protocol, closing. Never a success, never a cryptographic verdict."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self.kind = kind


# ------------------------------------------------------------------ resident set (parent side)
_libproc: Any = None


def _rss_bytes(pid: int) -> int | None:
    """Current resident set of ``pid`` (None when unknown or gone)."""
    global _libproc
    try:
        if sys.platform.startswith("linux"):
            with open(f"/proc/{pid}/statm", "rb") as f:
                return int(f.read().split()[1]) * os.sysconf("SC_PAGE_SIZE")
        if sys.platform == "darwin":
            if _libproc is None:
                _libproc = ctypes.CDLL(ctypes.util.find_library("proc") or "libproc.dylib", use_errno=True)
            buf = (ctypes.c_uint8 * 96)()  # struct rusage_info_v0
            if _libproc.proc_pid_rusage(ctypes.c_int(pid), ctypes.c_int(0), ctypes.byref(buf)) != 0:
                return None
            return int.from_bytes(bytes(buf[64:72]), sys.byteorder)  # ri_resident_size
    except (OSError, ValueError, IndexError):
        return None
    return None


# ------------------------------------------------------------------ framing
def encode_frame(message: Mapping[str, object]) -> bytes:
    raw = json.dumps(message, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    return HEADER.pack(len(raw)) + raw


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate member")
        out[key] = value
    return out


def decode_frame(raw: bytes) -> dict[str, Any]:
    doc = json.loads(raw.decode("ascii"), object_pairs_hook=_no_duplicates, parse_constant=_reject)
    if not isinstance(doc, dict):
        raise ValueError("not an object")
    return cast(dict[str, Any], doc)


def _reject(_: str) -> object:
    raise ValueError("non-finite number")


# ------------------------------------------------------------------ supervisor
class ProcessIsolation:
    """Owns every worker process of this HTTP process. Thread-safe; ``execute`` blocks (it runs
    in one of the runtime's admission-bounded threads)."""

    def __init__(
        self,
        env: Mapping[str, str],
        settings: IsolationSettings,
        *,
        storage_dir: Path,
        command: Sequence[str] | None = None,
    ) -> None:
        self.settings = settings
        self._config = {
            k: v for k, v in env.items() if k.startswith(_FORWARDED) and not k.startswith(_HTTP_ONLY)
        }
        self._storage_dir = str(storage_dir)
        self._command = list(command or (sys.executable, "-I", "-m", "signport_engine.api.worker"))
        self._lock = threading.Lock()
        self._live: dict[int, subprocess.Popen[bytes]] = {}
        self._closing = False
        self.consecutive_failures = 0

    # -------------------------------------------------------------- lifecycle
    def probe(self) -> None:
        """Startup: one worker must start, apply every limit and open the services (fail closed)."""
        try:
            self._run(None, None, time.monotonic() + STARTUP_SECONDS)
        except WorkerFailure as failure:
            raise ConfigurationError(f"isolated worker unavailable ({failure.kind})") from None

    def live(self) -> int:
        with self._lock:
            return len(self._live)

    def kill_all(self) -> None:
        """Shutdown escalation: no new worker starts; every live worker's group is SIGKILLed.
        Reaping stays with the thread that owns each worker (it is unblocked by the kill)."""
        with self._lock:
            self._closing = True
            # under the lock: an owner pops its worker here BEFORE reaping it, so no pid seen
            # here can have been reaped (and reused) meanwhile
            for proc in self._live.values():
                _kill_group(proc)

    # -------------------------------------------------------------- execution
    def execute(self, op: str, payload: Mapping[str, object], deadline: float) -> dict[str, Any]:
        """Run one operation in a fresh worker; ``deadline`` is ``time.monotonic()``-based and was
        fixed at admission (it is never reset). Returns the result frame (validated)."""
        return cast(dict[str, Any], self._run(op, payload, deadline))

    def _run(
        self, op: str | None, payload: Mapping[str, object] | None, deadline: float
    ) -> dict[str, Any] | None:
        with self._lock:
            if self._closing:
                raise WorkerFailure("closing")
        try:
            proc = subprocess.Popen(  # noqa: S603 - fixed command, no shell, no user input
                self._command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=None,  # sanitized logs of the worker go where ours go
                env={"PATH": os.defpath},
                cwd="/",
                close_fds=True,
                start_new_session=True,  # own process group: killed as a whole
            )
        except OSError:
            self._failed()
            raise WorkerFailure("startup") from None
        with self._lock:
            if self._closing:  # shutdown raced the start: never leave it running
                _kill_group(proc)
                _reap(proc)
                raise WorkerFailure("closing")
            self._live[proc.pid] = proc
        killed_for: str | None = None
        try:
            channel = _Channel(proc, self.settings.max_rss_bytes, deadline)
            try:
                # E10-REV-03 / E10-R2-01: the WHOLE pre-ready phase (sending the init frame and
                # waiting for 'ready'): the worker has seen no untrusted input, so a crash, a
                # broken pipe, a CPU or a memory limit is a STARTUP failure (503, retryable,
                # counted for readiness), never the operation's input-limit code. A deadline
                # stays a deadline (not counted for readiness).
                channel.send(
                    {
                        "v": PROTOCOL_VERSION,
                        "type": "init",
                        "config": self._config,
                        "storage_dir": self._storage_dir,
                        "limits": {
                            "cpu_seconds": self.settings.cpu_seconds,
                            "address_space_bytes": self.settings.max_address_space_bytes,
                            # E10-REV-01: the absolute admission deadline itself, never a rounded
                            # duration re-based on the worker's own (later) start
                            "deadline_monotonic": deadline,
                        },
                    }
                )
                ready = channel.receive(startup=True)
            except WorkerFailure as early:
                kind = "startup" if early.kind in ("crash", "cpu", "memory") else early.kind
                raise WorkerFailure(kind) from None
            if ready.get("type") != "ready":
                # the worker refused to start; when the deadline had already passed (queue
                # wait), that is the deadline, not a broken environment (readiness)
                raise WorkerFailure("deadline" if time.monotonic() >= deadline else "startup")
            with self._lock:
                self.consecutive_failures = 0  # a worker started with every limit applied
            if op is None:  # startup probe: imports and headroom under the limits
                channel.send({"type": "exit"})
                if channel.receive(startup=True).get("type") != "probed":
                    raise WorkerFailure("startup")
                return None
            channel.send({"type": "job", "op": op, "payload": payload})
            result = channel.receive(startup=False)
            _check_result(result)
            return result
        except WorkerFailure as failure:
            killed_for = failure.kind
            raise
        finally:
            _kill_group(proc)  # before reaping: the group id cannot be reused meanwhile
            with self._lock:
                self._live.pop(proc.pid, None)  # before reaping (see kill_all)
            status = _reap(proc)
            if killed_for is not None:
                if killed_for == "startup":
                    self._failed()
                log.warning(
                    "isolated worker failed", extra={"error_type": f"worker-{killed_for}", "status": status}
                )

    def _failed(self) -> None:
        with self._lock:
            self.consecutive_failures += 1


class _Channel:
    """Both directions of one worker's pipes, non-blocking, with the deadline and the resident
    set watchdog checked at least every ``POLL_SECONDS``."""

    def __init__(self, proc: subprocess.Popen[bytes], max_rss: int, deadline: float) -> None:
        if proc.stdin is None or proc.stdout is None:
            raise WorkerFailure("startup")
        self._proc = proc
        self._out = proc.stdin.fileno()
        self._in = proc.stdout.fileno()
        os.set_blocking(self._out, False)
        os.set_blocking(self._in, False)
        self._max_rss = max_rss
        self._deadline = deadline
        self._started = time.monotonic()
        self._buffer = bytearray()

    @staticmethod
    def _ready(fd: int, events: int) -> bool:
        """poll(), not select(): select() fails on descriptors >= 1024 (E10 review L2)."""
        poller = select.poll()
        poller.register(fd, events | select.POLLERR)
        return bool(poller.poll(int(POLL_SECONDS * 1000)))

    def _watch(self, *, startup: bool) -> None:
        now = time.monotonic()
        if now >= self._deadline:
            raise WorkerFailure("deadline")
        if startup and now - self._started > STARTUP_SECONDS:
            raise WorkerFailure("startup")
        rss = _rss_bytes(self._proc.pid)
        if rss is not None and rss > self._max_rss:
            raise WorkerFailure("memory")

    def send(self, message: Mapping[str, object]) -> None:
        data = memoryview(encode_frame(message))
        while data:
            self._watch(startup=True)
            if self._ready(self._out, select.POLLOUT):
                try:
                    data = data[os.write(self._out, data) :]
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    raise WorkerFailure(self._exit_kind()) from None

    def receive(self, *, startup: bool) -> dict[str, Any]:
        while True:
            if len(self._buffer) >= HEADER.size:
                (size,) = HEADER.unpack_from(self._buffer)
                if size > MAX_RESULT_BYTES:
                    raise WorkerFailure("protocol")
                if len(self._buffer) >= HEADER.size + size:
                    if time.monotonic() >= self._deadline:
                        # E10-REV-02: a frame completed at or after the deadline is never
                        # accepted (a late result is not a success; whatever the worker
                        # persisted is reconciled by the idempotent retry)
                        raise WorkerFailure("deadline")
                    raw = bytes(self._buffer[HEADER.size : HEADER.size + size])
                    del self._buffer[: HEADER.size + size]
                    try:
                        return decode_frame(raw)
                    except (UnicodeDecodeError, ValueError, RecursionError):
                        raise WorkerFailure("protocol") from None
            self._watch(startup=startup)
            if self._ready(self._in, select.POLLIN | select.POLLHUP):
                try:
                    chunk = os.read(self._in, 65536)
                except BlockingIOError:
                    continue
                if not chunk:  # the worker is gone without a complete answer
                    raise WorkerFailure(self._exit_kind())
                self._buffer += chunk
                if len(self._buffer) > HEADER.size + MAX_RESULT_BYTES:
                    raise WorkerFailure("protocol")

    def _exit_kind(self) -> str:
        """Why a worker closed its pipe early (waited for briefly; never reaped here)."""
        try:
            info = os.waitid(os.P_PID, self._proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
            end = time.monotonic() + 1.0
            while info is None and time.monotonic() < end:
                time.sleep(0.01)
                info = os.waitid(os.P_PID, self._proc.pid, os.WEXITED | os.WNOWAIT | os.WNOHANG)
        except ChildProcessError:
            return "crash"
        if info is not None and info.si_code == os.CLD_KILLED and info.si_status == signal.SIGALRM:
            return "deadline"  # its own timer at the admission deadline (E10-REV-01)
        if info is not None and info.si_code == os.CLD_KILLED and info.si_status == signal.SIGXCPU:
            return "cpu"
        if info is not None and info.si_code == os.CLD_DUMPED and info.si_status == signal.SIGXCPU:
            return "cpu"
        return "crash"


def _check_result(result: Mapping[str, Any]) -> None:
    """The only shapes a worker may answer; anything else is a protocol failure (500)."""
    if result.get("type") != "result" or not isinstance(result.get("ok"), bool):
        raise WorkerFailure("protocol")
    if result["ok"]:
        if set(result) != {"type", "ok", "body"} or not isinstance(result["body"], dict):
            raise WorkerFailure("protocol")
        return
    if "limit" in result:
        if set(result) != {"type", "ok", "limit"} or result["limit"] not in ("memory", "cpu"):
            raise WorkerFailure("protocol")
        return
    if set(result) - {"type", "ok", "code", "details"} or not isinstance(result.get("code"), str):
        raise WorkerFailure("protocol")
    details = result.get("details", [])
    if not isinstance(details, list) or len(cast(list[Any], details)) > MAX_DETAILS:
        raise WorkerFailure("protocol")
    for item in cast(list[Any], details):
        if (
            not isinstance(item, dict)
            or set(cast(dict[str, Any], item)) - {"pointer", "reason"}
            or not all(isinstance(v, str) and len(v) <= MAX_TEXT for v in cast(dict[str, Any], item).values())
        ):
            raise WorkerFailure("protocol")


def _kill_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)  # the worker leads its own session/process group
    except ProcessLookupError:
        pass
    except PermissionError:  # the group id is no longer ours: kill at least our child
        with contextlib.suppress(ProcessLookupError):
            proc.kill()


def _reap(proc: subprocess.Popen[bytes]) -> int | None:
    for stream in (proc.stdin, proc.stdout):
        if stream is not None:
            with contextlib.suppress(OSError):
                stream.close()
    while True:
        try:
            return proc.wait()
        except OSError as exc:  # EINTR is retried by wait(); anything else: already reaped
            if exc.errno != errno.EINTR:
                return proc.returncode


def to_api_error(failure: WorkerFailure, op: str, limit_codes: Mapping[str, str]) -> ApiError:
    """Map a worker failure to the canonical registry (no new public codes):
    - CPU or memory budget exceeded: the operation's declared processing limit over its input
      (``DOCUMENT_INVALID`` for PDFs, ``CERTIFICATE_INVALID`` for certificates);
    - deadline, crash, startup, shutdown: ``SERVICE_UNAVAILABLE`` (operational, retryable;
      the idempotent retry reconciles whatever the dead worker persisted);
    - malformed IPC: ``INTERNAL_ERROR``. Never a success and never a cryptographic verdict."""
    if failure.kind in ("cpu", "memory"):
        return ApiError(limit_codes[op])
    if failure.kind == "protocol":
        return ApiError("INTERNAL_ERROR")
    return ApiError("SERVICE_UNAVAILABLE")
