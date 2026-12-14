# SPDX-License-Identifier: AGPL-3.0-or-later
"""Isolated worker of the Engine HTTP API (P1 E10.2): ``python -I -m signport_engine.api.worker``.

Started only by ``api/isolation.py``; one process per operation. Protocol on stdin/stdout
(length-prefixed strict JSON, see ``isolation.py``); stdout carries nothing else (fd 1 is
redirected to stderr before anything is imported that could print).

1. ``init``: configuration (the Engine's ENGINE_/SIGNING_ settings, never the HTTP service
   token), storage directory and limits. The worker opens the services, then applies its
   limits BEFORE it receives any untrusted input: no core dumps, ``RLIMIT_CPU`` (the CPU used
   so far plus the budget; SIGXCPU, then SIGKILL one second later), ``RLIMIT_AS`` where the
   kernel enforces it (Linux); the deadline timer (``setitimer``) is armed right after the init
   frame, before the services are opened (it dies on its own at the deadline even if the
   parent is gone). A failure here answers ``failed`` (no job is ever run without limits).
2. ``job``: exactly one operation of ``operations.OPERATIONS``; the answer is its JSON body or
   a P0 error code (never a message, a value or a stack trace). ``MemoryError`` is reported as a
   memory limit. Then the process exits.
"""

import json
import logging
import math
import os
import resource
import signal
import sys
import threading
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, BinaryIO

from signport_engine.api.isolation import (
    HEADER,
    PROTOCOL_VERSION,
    address_space_limit_supported,
    decode_frame,
    encode_frame,
)
from signport_engine.api.logs import JsonLines

protocol_stream: BinaryIO | None = None  # the protocol stream (fd 1 of the parent pipe)
MAX_INIT_BYTES = 256 * 1024
PROBE_HEADROOM_BYTES = 64 * 1024 * 1024
MAX_JOB_BYTES = 64 * 1024 * 1024  # the validated request body (bounded by ENGINE_HTTP_MAX_BODY_BYTES)


def _read_frame(stream: BinaryIO, limit: int) -> dict[str, Any]:
    header = stream.read(HEADER.size)
    if len(header) != HEADER.size:
        raise EOFError("no frame")
    (size,) = HEADER.unpack(header)
    if size > limit:
        raise ValueError("frame too large")
    raw = stream.read(size)
    if len(raw) != size:
        raise EOFError("truncated frame")
    return decode_frame(raw)


def _cpu_used() -> float:
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return usage.ru_utime + usage.ru_stime


def arm_deadline(limits: Mapping[str, Any]) -> None:
    """E10-REV-01: right after the init frame, BEFORE the services are opened. The deadline is
    the parent's absolute monotonic instant fixed at admission (``time.monotonic`` reads the
    same system-wide monotonic clock in every process of the host on Linux and macOS), so
    spawn and initialization consume it and nothing extends it. ``setitimer`` (sub-second, no
    rounding up) delivers SIGALRM, whose default action terminates the worker even if the parent
    is gone. A provisional CPU limit bounds initialization too (the hard limit stays open so the
    final one can be set after initialization; a worker can only lower it)."""
    remaining = float(limits["deadline_monotonic"]) - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("operation deadline already reached")
    signal.setitimer(signal.ITIMER_REAL, remaining)
    provisional = math.ceil(_cpu_used()) + int(limits["cpu_seconds"])
    _, hard = resource.getrlimit(resource.RLIMIT_CPU)
    resource.setrlimit(resource.RLIMIT_CPU, (provisional, hard))


def apply_limits(limits: Mapping[str, Any]) -> None:
    """After initialization, before the job (untrusted input). Raises on any limit that cannot
    be applied (the worker then refuses to run a job). ``RLIMIT_CORE`` is already 0 (``main``)
    and the deadline timer is already armed (``arm_deadline``)."""
    soft = math.ceil(_cpu_used()) + int(limits["cpu_seconds"])
    resource.setrlimit(resource.RLIMIT_CPU, (soft, soft + 1))
    if address_space_limit_supported():
        size = int(limits["address_space_bytes"])
        resource.setrlimit(resource.RLIMIT_AS, (size, size))


def main(prepare: Callable[[Mapping[str, str]], None] | None = None) -> int:
    """``prepare``: test harnesses only (it runs before the services are opened, e.g. to
    install a synthetic normative basis); production calls ``main()`` without it."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))  # first: the init frame carries the state key
    # anything uncaught is reported by type only (no traceback, no values, no paths)
    sys.excepthook = lambda kind, _value, _tb: sys.stderr.write(f"worker failure: {kind.__name__}\n")
    threading.excepthook = lambda failed: sys.excepthook(failed.exc_type, RuntimeError(), None)
    sys.unraisablehook = lambda failed: sys.excepthook(failed.exc_type, RuntimeError(), None)
    protocol_fd = os.dup(1)
    os.dup2(2, 1)  # anything printed by a library goes to stderr, never into the protocol
    sys.stdout = sys.stderr
    out = os.fdopen(protocol_fd, "wb", buffering=0)
    global protocol_stream
    protocol_stream = out
    inp = sys.stdin.buffer

    def send(message: Mapping[str, object]) -> None:
        out.write(encode_frame(message))

    # third-party records may name certificates or URLs: below CRITICAL they are not emitted, and
    # the formatter withholds the content of the rest; the parent logs every worker failure.
    # Configured before the heavy imports, so that their warnings pass through it too.
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(JsonLines())
    logging.basicConfig(level=logging.CRITICAL, handlers=[handler], force=True)
    logging.getLogger("signport_engine").setLevel(logging.WARNING)
    logging.captureWarnings(True)
    logging.getLogger("py.warnings").setLevel(logging.WARNING)
    try:
        init = _read_frame(inp, MAX_INIT_BYTES)
        if init.get("v") != PROTOCOL_VERSION or init.get("type") != "init":
            return 2
    except (EOFError, ValueError, UnicodeDecodeError):
        return 2

    try:
        # before anything slow, including the heavy imports: initialization runs on the clock
        arm_deadline(init["limits"])
    except Exception:  # noqa: BLE001 - deadline already reached or limits unusable
        send({"type": "failed", "code": "SERVICE_UNAVAILABLE"})
        return 1

    from signport_engine.api.operations import OPERATIONS, code_of, open_services

    try:
        config: dict[str, str] = dict(init["config"])
        if prepare is not None:
            prepare(config)
        services = open_services(config, storage_dir=Path(init["storage_dir"]))
        apply_limits(init["limits"])
    except Exception as exc:  # noqa: BLE001 - reported as a code; the parent fails closed
        send({"type": "failed", "code": code_of(exc)})
        return 1
    send({"type": "ready"})
    try:
        job = _read_frame(inp, MAX_JOB_BYTES)
    except (EOFError, ValueError, UnicodeDecodeError):
        return 2
    if job.get("type") == "exit":  # startup probe: headroom under the limits for a real job
        try:
            _ = bytearray(PROBE_HEADROOM_BYTES)
            import importlib

            importlib.import_module("pyhanko.sign.validation")  # the heavy imports a job needs
        except MemoryError:
            send({"type": "failed", "code": "SERVICE_UNAVAILABLE"})
            return 1
        send({"type": "probed"})
        return 0
    operation = OPERATIONS.get(str(job.get("op")))
    if job.get("type") != "job" or operation is None or not isinstance(job.get("payload"), dict):
        send({"type": "result", "ok": False, "code": "INTERNAL_ERROR"})
        return 2
    try:
        body = operation(services, job["payload"])
        json.dumps(body, allow_nan=False)  # fails here, not half-way through the frame
        send({"type": "result", "ok": True, "body": body})
    except MemoryError:
        send({"type": "result", "ok": False, "limit": "memory"})
    except BaseException as exc:  # noqa: BLE001 - every failure becomes a P0 code
        code = code_of(exc)
        if code == "INTERNAL_ERROR":
            logging.getLogger("signport_engine.worker").error(
                "operation failed", extra={"error_type": type(exc).__name__}
            )
        details = list(getattr(exc, "details", ()) or ())[:50]
        message: dict[str, object] = {"type": "result", "ok": False, "code": code}
        if details:
            message["details"] = details
        send(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
