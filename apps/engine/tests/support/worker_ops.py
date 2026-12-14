# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test-only pathological operations for the isolated worker (installed by ``worker_boot``
when ``SIGNPORT_TEST_WORKER_OPS=1``). They stand for a parser that burns CPU, allocates without
bound, hangs, crashes natively or answers garbage. Never part of the production registry."""

import ctypes
import os
import signal
import sys
import time
from collections.abc import Mapping
from typing import Any

from signport_engine.api import operations
from signport_engine.api.operations import Services


def burn(_: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    end = time.monotonic() + float(payload.get("seconds", 3600))
    x = 0
    while time.monotonic() < end:
        x += 1
    return {"spun": x}


def allocate(_: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    chunks: list[bytearray] = []
    for _i in range(int(payload["mib"])):
        block = bytearray(1024 * 1024)
        block[::4096] = b"\x01" * len(block[::4096])  # touch every page: resident, not just mapped
        chunks.append(block)
    time.sleep(float(payload.get("hold", 0)))
    return {"allocated_mib": len(chunks)}


def hang(_: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    time.sleep(float(payload.get("seconds", 3600)))
    return {"slept": True}


def segfault(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    sys.stderr.flush()
    ctypes.string_at(0)  # a native fault (SIGSEGV)
    return {}


def die(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    os.kill(os.getpid(), signal.SIGKILL)
    return {}


def garbage(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    from signport_engine.api import worker

    assert worker.protocol_stream is not None
    worker.protocol_stream.write(b"\x00\x00\x00\x05nope!")  # a frame that is not JSON
    time.sleep(5)
    return {}


def unknown_code(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    """A well-formed result carrying a code outside the P0 registry (a compromised worker)."""
    from signport_engine.api import isolation, worker

    assert worker.protocol_stream is not None
    worker.protocol_stream.write(
        isolation.encode_frame({"type": "result", "ok": False, "code": "NOT_A_P0_CODE"})
    )
    time.sleep(5)
    return {}


def huge(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    return {"blob": "x" * (2 * 1024 * 1024)}  # above the 1 MiB result bound


def spawn_child(_: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    """A descendant that would outlive the worker if its process group were not killed."""
    pid = os.fork()
    if pid == 0:
        time.sleep(3600)
        os._exit(0)
    with open(str(payload["pidfile"]), "w") as f:
        f.write(str(pid))
    time.sleep(3600)
    return {}


def noisy(_: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    """Third-party style records carrying a marker (stands for a certificate name or URL)."""
    import logging

    logging.getLogger("pyhanko").warning("leak %s", payload["marker"])
    logging.getLogger("aiohttp.client").error("leak %s", payload["marker"])
    return {"logged": True}


CANARY = "CANARYHOLDER:99999999999"


def diagnostics(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    """Every way a library's text can reach the worker's stderr, carrying a personal-data canary."""
    import logging
    import threading
    import warnings

    library = logging.getLogger("pyhanko.canary")
    try:
        try:
            raise ValueError(CANARY)
        except ValueError as inner:
            raise RuntimeError(CANARY) from inner
    except RuntimeError:
        library.critical("subject %s", CANARY, exc_info=True, stack_info=True)
    library.critical("%d", CANARY)  # unformattable: logging prints the arguments of those
    warnings.warn(f"subject {CANARY}", stacklevel=1)

    def fail() -> None:
        raise LookupError(CANARY)

    thread = threading.Thread(target=fail)
    thread.start()
    thread.join()

    class Finalized:
        def __del__(self) -> None:
            raise KeyError(CANARY)

    Finalized()
    logging.getLogger("signport_engine.validation").warning("engine_event_written")
    return {"emitted": True}


def ok(_: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    return {"echo": payload.get("value")}


def fail(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    raise RuntimeError("an unexpected failure inside the worker")


def limits(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    import resource

    return {
        "core": list(resource.getrlimit(resource.RLIMIT_CORE)),
        "cpu": list(resource.getrlimit(resource.RLIMIT_CPU)),
        "as": list(resource.getrlimit(resource.RLIMIT_AS)),
        "timer": signal.getitimer(signal.ITIMER_REAL)[0],  # seconds left on the deadline timer
    }


def environment(_: Services, __: Mapping[str, Any]) -> dict[str, object]:
    return {"environ": sorted(os.environ), "argv": list(sys.argv)}


class _HangAt:
    """Blocks forever at one Engine fault point (a persistent boundary): the parent's
    deadline then SIGKILLs the worker exactly there."""

    def __init__(self, point: str) -> None:
        self.point = point

    def hit(self, name: str) -> None:
        if name == self.point:
            time.sleep(3600)


def hang_at(svc: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    svc.engine._faults = _HangAt(str(payload["point"]))  # pyright: ignore[reportPrivateUsage]
    return operations.OPERATIONS[str(payload["op"])](svc, payload["payload"])


TEST_OPERATIONS = {
    "test-burn": burn,
    "test-allocate": allocate,
    "test-hang": hang,
    "test-segfault": segfault,
    "test-die": die,
    "test-garbage": garbage,
    "test-huge": huge,
    "test-unknown-code": unknown_code,
    "test-spawn": spawn_child,
    "test-ok": ok,
    "test-raise": fail,
    "test-env": environment,
    "test-limits": limits,
    "test-noisy": noisy,
    "test-diagnostics": diagnostics,
    "test-hang-at": hang_at,
}


def exhaust(kind: str) -> None:
    """Exceed the worker's CPU or memory limit right here (the kernel or the parent kills it)."""
    if kind == "cpu":
        while True:
            pass
    chunks: list[bytearray] = []
    while True:  # memory: touch pages until the resident-set watchdog (or RLIMIT_AS) acts
        block = bytearray(16 * 1024 * 1024)
        block[::4096] = b"\x01" * len(block[::4096])
        chunks.append(block)


def initialization(spec: str) -> None:
    """Runs during worker initialization (after the deadline timer, before the services are
    opened): ``sleep:<seconds>`` (slow or hung), ``cpu`` or ``memory`` (exhaustion)."""
    kind, _, value = spec.partition(":")
    if kind == "sleep":
        time.sleep(float(value))
    else:
        exhaust(kind)


def install_fault(spec: str) -> None:
    """``<point>:<cpu|memory>``: the REAL operations run, and the worker exceeds a limit at one
    persistent boundary. ``before_complete`` (nothing persisted by the completion yet) and
    ``during_delivery`` (completed, exporting) wrap the service; the others are the Engine's
    named fault points (signport_engine.faults)."""
    from signport_engine import faults, service
    from signport_engine.api import storage

    point, kind = spec.split(":")
    if point == "before_complete":
        original = service.PreparationService.complete

        async def complete(self: Any, *a: Any, **kw: Any) -> Any:
            exhaust(kind)
            return await original(self, *a, **kw)

        service.PreparationService.complete = complete  # type: ignore[method-assign]
    elif point == "during_delivery":

        def export(self: Any, ref: str, data: bytes) -> None:
            exhaust(kind)

        storage.SharedStorage.export = export  # type: ignore[method-assign]
    else:
        assert point in faults.FAULT_POINTS
        original_hit = faults.NoFaults.hit

        def hit(self: Any, name: str) -> None:
            original_hit(self, name)
            if name == point:
                exhaust(kind)

        faults.NoFaults.hit = hit  # type: ignore[method-assign]


def install() -> None:
    operations.OPERATIONS.update(TEST_OPERATIONS)
    operations.LIMIT_CODES.update(dict.fromkeys(TEST_OPERATIONS, "DOCUMENT_INVALID"))
