# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E10.2/E10.3 (#34, #35): process isolation, worker lifecycle, resource limits, deadline,
shutdown and readiness, with REAL worker processes (the production worker behind the test
bootstrap, plus test-only pathological operations; see ``support/worker_ops.py``)."""

import asyncio
import contextlib
import hashlib
import os
import signal
import sys
import time
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from support.http import (
    WORKER_COMMAND,
    api,
    assert_http_error,
    completion_body,
    http_env,
    platform_gate,
    preparation_body,
    running,
)
from support.pdfs import synthetic_pdf
from support.pki import LabPki

from signport_engine.api import isolation
from signport_engine.api.errors import ApiError
from signport_engine.api.isolation import IsolationSettings
from signport_engine.api.runtime import EngineRuntime
from signport_engine.config import EngineSettings
from signport_engine.errors import ConfigurationError

PREPARATIONS = "/v1/pdf/preparations"
KEY = "e10-isolation-key-0001"
FAST = {  # small but valid bounds (deadline > validation timeout, <= idempotency lease)
    "ENGINE_ISOLATION": "process",
    "SIGNPORT_TEST_WORKER_OPS": "1",
    "ENGINE_VALIDATION_TIMEOUT_SECONDS": "1",
    "ENGINE_OPERATION_DEADLINE_SECONDS": "5",
    "ENGINE_WORKER_CPU_SECONDS": "2",
    "ENGINE_SHUTDOWN_GRACE_SECONDS": "1",
}


@pytest.fixture(autouse=True)
def test_operation_limit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    """The parent maps the test-only operations' limits like a PDF operation's."""
    from support.worker_ops import TEST_OPERATIONS

    from signport_engine.api import operations

    for name in TEST_OPERATIONS:
        monkeypatch.setitem(operations.LIMIT_CODES, name, "DOCUMENT_INVALID")


def env_for(tmp_path: Path, **extra: str) -> dict[str, str]:
    return http_env(tmp_path, **{**FAST, **extra})


@contextlib.contextmanager
def runtime(tmp_path: Path, **extra: str) -> Generator[EngineRuntime]:
    with platform_gate():
        rt = EngineRuntime(env_for(tmp_path, **extra), worker_command=WORKER_COMMAND)
        try:
            yield rt
        finally:
            rt.close()


def execute(rt: EngineRuntime, op: str, payload: dict[str, Any] | None = None) -> dict[str, object]:
    return asyncio.run(rt.execute(op, payload or {}))


def expect(rt: EngineRuntime, op: str, code: str, payload: dict[str, Any] | None = None) -> float:
    started = time.monotonic()
    with pytest.raises(ApiError) as caught:
        execute(rt, op, payload)
    assert caught.value.code == code
    return time.monotonic() - started


def gone(pid: int, within: float = 5.0) -> bool:
    end = time.monotonic() + within
    while time.monotonic() < end:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return True  # reused by another user's process: ours is gone
        time.sleep(0.05)
    return False


# ------------------------------------------------------------------ lifecycle
def test_success_and_capacity_recovered_after_every_failure_kind(tmp_path: Path) -> None:
    with runtime(tmp_path) as rt:
        assert rt.isolation is not None
        assert execute(rt, "test-ok", {"value": 7}) == {"echo": 7}
        expect(rt, "test-raise", "INTERNAL_ERROR")  # worker exception: sanitized, never success
        expect(rt, "test-die", "SERVICE_UNAVAILABLE")  # exits unexpectedly (SIGKILL)
        expect(rt, "test-segfault", "SERVICE_UNAVAILABLE")  # native fault
        expect(rt, "test-garbage", "INTERNAL_ERROR")  # malformed frame
        expect(rt, "test-huge", "INTERNAL_ERROR")  # frame above the bound
        expect(rt, "test-unknown-code", "INTERNAL_ERROR")  # only codes of the P0 registry cross
        for _ in range(3):  # repeated failures never exhaust capacity
            expect(rt, "test-die", "SERVICE_UNAVAILABLE")
        assert execute(rt, "test-ok", {"value": "again"}) == {"echo": "again"}
        assert rt.isolation.live() == 0
        assert not rt._slots.locked()  # pyright: ignore[reportPrivateUsage]
        assert rt.readiness().ready  # crashes caused by a job are not a readiness failure


def test_wall_clock_deadline_kills_a_hung_worker(tmp_path: Path) -> None:
    with runtime(tmp_path) as rt:
        elapsed = expect(rt, "test-hang", "SERVICE_UNAVAILABLE")
        assert 4.5 <= elapsed < 6.5  # killed at the admission deadline (parent kill and worker timer)
        assert rt.isolation is not None
        assert rt.isolation.live() == 0
        assert execute(rt, "test-ok", {"value": 1}) == {"echo": 1}


def test_cpu_limit_is_enforced_by_the_kernel(tmp_path: Path) -> None:
    with runtime(tmp_path) as rt:
        elapsed = expect(rt, "test-burn", "DOCUMENT_INVALID")  # SIGXCPU at 2 s of CPU
        assert elapsed < 4.9  # well before the 5 s wall-clock deadline
        assert execute(rt, "test-ok") == {"echo": None}


def test_resident_memory_watchdog_kills_the_worker(tmp_path: Path) -> None:
    with runtime(tmp_path, ENGINE_WORKER_MAX_RSS_MB="256") as rt:
        expect(rt, "test-allocate", "DOCUMENT_INVALID", {"mib": 600, "hold": 10})
        assert execute(rt, "test-allocate", {"mib": 16}) == {"allocated_mib": 16}


def test_address_space_limit_on_linux_or_production_refused_elsewhere(tmp_path: Path) -> None:
    if sys.platform.startswith("linux"):
        # RLIMIT_AS: the allocation fails inside the worker (MemoryError), reported as a limit
        with runtime(
            tmp_path, ENGINE_WORKER_MAX_ADDRESS_SPACE_MB="2048", ENGINE_WORKER_MAX_RSS_MB="65536"
        ) as rt:
            expect(rt, "test-allocate", "DOCUMENT_INVALID", {"mib": 3072})
            assert execute(rt, "test-allocate", {"mib": 64}) == {"allocated_mib": 64}
    else:
        assert not isolation.address_space_limit_supported()
        env = http_env(tmp_path, ENGINE_PROFILE="production", ENGINE_TRUSTED_PROXIES="10.0.0.1")
        with pytest.raises(ConfigurationError, match="RLIMIT_AS"):
            EngineRuntime(env, worker_command=WORKER_COMMAND)


def test_limits_are_applied_before_the_job(tmp_path: Path) -> None:
    with runtime(tmp_path) as rt:
        out = execute(rt, "test-limits")
        assert out["core"] == [0, 0]  # no core dump of decrypted state or keys
        soft, hard = out["cpu"]  # type: ignore[misc]
        assert 2 <= soft <= 2 + 5  # init CPU (a few seconds at most) + the 2 s budget
        assert hard == soft + 1
        assert 0 < out["timer"] <= 5  # type: ignore[operator]  # the admission deadline, never extended
        if sys.platform.startswith("linux"):
            assert out["as"] == [4096 * 1024 * 1024] * 2


def test_an_orphaned_worker_dies_on_its_own_at_its_deadline(tmp_path: Path) -> None:
    """Even if the parent is gone (never sends the job, never kills), the worker's own alarm
    ends it: no worker outlives its operation deadline."""
    import subprocess

    env = env_for(tmp_path)
    config = {k: v for k, v in env.items() if k.startswith(("ENGINE_", "SIGNING_", "SIGNPORT_TEST_"))}
    config.pop("ENGINE_SERVICE_TOKEN")
    proc = subprocess.Popen(
        WORKER_COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={"PATH": os.defpath}
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    init = {
        "v": 1,
        "type": "init",
        "config": config,
        "storage_dir": env["ENGINE_STORAGE_DIR"],
        "limits": {
            "cpu_seconds": 5,
            "address_space_bytes": 4096 * 1024 * 1024,
            "deadline_monotonic": time.monotonic() + 2,
        },
    }
    proc.stdin.write(isolation.encode_frame(init))
    proc.stdin.flush()
    header = proc.stdout.read(4)
    assert isolation.decode_frame(proc.stdout.read(int.from_bytes(header, "big"))) == {"type": "ready"}
    started = time.monotonic()
    try:
        code = proc.wait(timeout=30)  # stdin stays open: only the alarm can end it
    finally:
        proc.stdin.close()
        proc.stdout.close()
    assert code == -signal.SIGALRM
    assert time.monotonic() - started < 4


def test_descendants_die_with_their_worker(tmp_path: Path) -> None:
    pidfile = tmp_path / "child.pid"
    with runtime(tmp_path) as rt:
        expect(rt, "test-spawn", "SERVICE_UNAVAILABLE", {"pidfile": str(pidfile)})
        child = int(pidfile.read_text())
        assert gone(child), "a descendant outlived its worker's process group"


def test_the_deadline_is_fixed_at_admission_and_never_reset(tmp_path: Path) -> None:
    """The queue wait counts: a request admitted at t=0 that waits 3 s for the only slot has
    2 s left for its worker, not a fresh 5 s."""
    with runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="10000") as rt:

        async def scenario() -> tuple[object, float]:
            first = asyncio.create_task(rt.execute("test-hang", {"seconds": 3}))
            await asyncio.sleep(0.5)  # the first holds the only slot
            started = time.monotonic()
            with pytest.raises(ApiError) as caught:
                await rt.execute("test-hang", {"seconds": 4})
            assert caught.value.code == "SERVICE_UNAVAILABLE"
            return await first, time.monotonic() - started

        first, waited = asyncio.run(scenario())
        assert first == {"slept": True}
        assert waited < 5.5  # killed at its own admission deadline (not 3 s + a new 5 s)


def test_saturation_never_starts_more_workers_than_slots(tmp_path: Path) -> None:
    with runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_MAX_QUEUE="0") as rt:
        assert rt.isolation is not None

        async def scenario() -> None:
            busy = asyncio.create_task(rt.execute("test-hang", {"seconds": 2}))
            await asyncio.sleep(1.0)
            assert rt.isolation is not None
            assert rt.isolation.live() == 1
            with pytest.raises(ApiError) as caught:
                await rt.execute("test-ok", {})
            assert caught.value.code == "SERVICE_UNAVAILABLE"
            assert rt.isolation.live() == 1
            assert await busy == {"slept": True}

        asyncio.run(scenario())
        assert rt.isolation.live() == 0


def test_client_cancellation_never_releases_the_slot_before_the_worker_exits(tmp_path: Path) -> None:
    with runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1") as rt:
        assert rt.isolation is not None

        async def scenario() -> None:
            task = asyncio.create_task(rt.execute("test-hang", {"seconds": 2}))
            await asyncio.sleep(1.0)
            task.cancel()
            await asyncio.sleep(0.3)
            assert rt.isolation is not None
            assert rt.isolation.live() == 1  # still owned and running
            assert rt._slots.locked()  # pyright: ignore[reportPrivateUsage]
            with pytest.raises(asyncio.CancelledError):
                await task
            assert rt.isolation.live() == 0
            assert not rt._slots.locked()  # pyright: ignore[reportPrivateUsage]

        asyncio.run(scenario())


def test_shutdown_refuses_new_work_and_kills_overdue_workers(tmp_path: Path) -> None:
    with platform_gate():
        rt = EngineRuntime(
            env_for(tmp_path, ENGINE_OPERATION_DEADLINE_SECONDS="60", ENGINE_WORKER_CPU_SECONDS="60"),
            worker_command=WORKER_COMMAND,
        )
    assert rt.isolation is not None
    pids: list[int] = []

    async def scenario() -> float:
        task = asyncio.create_task(rt.execute("test-hang", {"seconds": 3600}))
        await asyncio.sleep(1.0)
        assert rt.isolation is not None
        with rt.isolation._lock:  # pyright: ignore[reportPrivateUsage]
            pids.extend(rt.isolation._live)  # pyright: ignore[reportPrivateUsage]
        started = time.monotonic()
        closing = asyncio.create_task(asyncio.to_thread(rt.close))
        await asyncio.sleep(0.1)
        with pytest.raises(ApiError) as refused:  # no new work once closing
            await rt.execute("test-ok", {})
        assert refused.value.code == "SERVICE_UNAVAILABLE"
        await closing
        elapsed = time.monotonic() - started
        with pytest.raises(ApiError) as killed:
            await task
        assert killed.value.code == "SERVICE_UNAVAILABLE"
        return elapsed

    elapsed = asyncio.run(scenario())
    assert elapsed < 4.0  # 1 s grace + kill + reap, not the 60 s deadline
    assert pids
    assert all(gone(pid) for pid in pids)
    assert rt.isolation.live() == 0


def test_worker_startup_failure_fails_closed_and_recovers(tmp_path: Path) -> None:
    broken = (sys.executable, "-I", "-c", "import sys; sys.exit(3)")
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    with platform_gate(), pytest.raises(ConfigurationError, match="isolated worker unavailable"):
        EngineRuntime(env_for(tmp_path / "a"), worker_command=broken)
    with runtime(tmp_path / "b") as rt:
        assert rt.isolation is not None
        good = rt.isolation._command  # pyright: ignore[reportPrivateUsage]
        rt.isolation._command = list(broken)  # pyright: ignore[reportPrivateUsage]
        for _ in range(3):
            expect(rt, "test-ok", "SERVICE_UNAVAILABLE")
        assert not rt.readiness().ready  # repeated start failures: not ready (state_store)
        assert rt.readiness().to_p0()["checks"] == {  # type: ignore[comparison-overlap]
            "storage": "ok",
            "trust_bundle": "ok",
            "state_store": "failing",
        }
        rt.isolation._command = good  # pyright: ignore[reportPrivateUsage]
        assert execute(rt, "test-ok", {"value": "back"}) == {"echo": "back"}
        assert rt.readiness().ready


def test_the_worker_never_receives_the_service_token(tmp_path: Path) -> None:
    with runtime(tmp_path) as rt:
        out = execute(rt, "test-env")
        environ, argv = out["environ"], out["argv"]
        assert isinstance(environ, list)
        assert isinstance(argv, list)
        assert not any(str(k).startswith(("ENGINE_", "SIGNING_")) for k in environ)  # not in environ
        token = rt.http.service_token
        assert all(token not in str(a) for a in argv)
        assert rt.isolation is not None
        config = rt.isolation._config  # pyright: ignore[reportPrivateUsage]
        assert "ENGINE_SERVICE_TOKEN" not in config
        assert token not in config.values()
        assert not any(k.startswith("ENGINE_TLS_") for k in config)


# ------------------------------------------------------------------ configuration
def test_isolation_settings_fail_closed() -> None:
    engine = EngineSettings(data_dir=Path("/x"), instance_id="0" * 8 + "-0000-0000-0000-" + "0" * 12)
    base = {"ENGINE_PROFILE": "test"}
    ok = IsolationSettings.from_env(base, profile="test", engine=engine)
    assert (ok.mode, ok.deadline_seconds, ok.cpu_seconds) == ("process", 120, 60)
    bad = [
        ({"ENGINE_ISOLATION": "threads"}, "process' or 'inline"),
        ({"ENGINE_OPERATION_DEADLINE_SECONDS": "4"}, "between"),
        ({"ENGINE_WORKER_CPU_SECONDS": "200"}, "must not exceed the operation deadline"),
        ({"ENGINE_OPERATION_DEADLINE_SECONDS": "60"}, "exceed the validation timeout"),
        ({"ENGINE_OPERATION_DEADLINE_SECONDS": "291", "ENGINE_WORKER_CPU_SECONDS": "5"}, "idempotency lease"),
        ({"ENGINE_WORKER_MAX_ADDRESS_SPACE_MB": "512"}, "between"),
        ({"ENGINE_WORKER_MAX_RSS_MB": "1"}, "between"),
    ]
    for extra, message in bad:
        with pytest.raises(ConfigurationError, match=message):
            IsolationSettings.from_env({**base, **extra}, profile="test", engine=engine)
    margin = IsolationSettings.from_env(  # deadline + 10 s margin <= lease (E10 review L1)
        {"ENGINE_OPERATION_DEADLINE_SECONDS": "290", "ENGINE_WORKER_CPU_SECONDS": "5"},
        profile="test",
        engine=engine,
    )
    assert margin.deadline_seconds == 290
    with pytest.raises(ConfigurationError, match="requires ENGINE_ISOLATION=process"):
        IsolationSettings.from_env({"ENGINE_ISOLATION": "inline"}, profile="production", engine=engine)


def test_an_injected_clock_requires_inline(tmp_path: Path) -> None:
    from support.engine import FakeClock

    with platform_gate(), pytest.raises(ConfigurationError, match="inline"):
        EngineRuntime(env_for(tmp_path), clock=FakeClock(), worker_command=WORKER_COMMAND)


def test_frames_are_bounded_and_strict() -> None:
    frame = isolation.encode_frame({"type": "ready"})
    assert frame[:4] == len(frame[4:]).to_bytes(4, "big")
    for raw in (b'{"a":1,"a":2}', b"[1]", b'{"x":NaN}', b"\xff"):
        with pytest.raises((ValueError, UnicodeDecodeError)):
            isolation.decode_frame(raw)
    for result in (
        {"type": "result", "ok": True, "body": [], "extra": 1},
        {"type": "result", "ok": "yes"},
        {"type": "result", "ok": False, "code": 1},
        {"type": "result", "ok": False, "code": "X", "details": [{"pointer": "x" * 600}]},
        {"type": "result", "ok": False, "limit": "disk"},
        {"type": "other"},
    ):
        with pytest.raises(isolation.WorkerFailure):
            isolation._check_result(result)  # pyright: ignore[reportPrivateUsage]


# ------------------------------------------------------------------ HTTP, end to end, in process mode
def test_full_flow_over_http_with_isolated_workers(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path, ENGINE_ISOLATION="process") as engine:
        ref, sha = engine.store(synthetic_pdf())
        created = engine.post(PREPARATIONS, preparation_body(pki, ref, sha), {"Idempotency-Key": KEY})
        assert created.status_code == 201, created.text
        prep = created.json()
        again = engine.post(PREPARATIONS, preparation_body(pki, ref, sha), {"Idempotency-Key": KEY})
        assert_http_error(again, "IDEMPOTENCY_CONFLICT")  # a different body (new document_version_id)
        done = engine.post(f"{PREPARATIONS}/{prep['preparation_id']}/complete", completion_body(pki, prep))
        assert done.status_code == 200, done.text
        artifact = done.json()["artifact"]
        exported = (engine.storage / artifact["artifact_ref"]).read_bytes()
        assert hashlib.sha256(exported).hexdigest() == artifact["sha256"]
        accepted = engine.post(
            "/v1/pdf/validations",
            {"artifact_ref": artifact["artifact_ref"], "expected_sha256": artifact["sha256"]},
        )
        assert accepted.status_code == 202, accepted.text
        report = engine.get(f"/v1/pdf/validations/{accepted.json()['validation_id']}")
        assert report.status_code == 200
        assert report.json()["signatures"][0]["checks"]["integrity"]["status"] == "passed"
        import base64

        inspected = engine.post(
            "/v1/certificates/inspect", {"certificate_der_b64": base64.b64encode(pki.signer.der).decode()}
        )
        assert inspected.status_code == 200, inspected.text
        bad = engine.post(PREPARATIONS, preparation_body(pki, ref, "1" * 64))
        assert_http_error(bad, "DOCUMENT_HASH_MISMATCH")  # domain failure crosses the boundary intact


# ------------------------------------------------------------------ killed at persistent boundaries
def hang_at(rt: EngineRuntime, op: str, point: str, payload: dict[str, Any]) -> str:
    """Run the REAL operation in a real worker that blocks at a persistent boundary until the
    deadline SIGKILLs it (called on the test thread: the app's loop owns the admission slots)."""
    assert rt.isolation is not None
    deadline = time.monotonic() + rt.isolation_settings.deadline_seconds
    with pytest.raises(isolation.WorkerFailure) as caught:
        rt.isolation.execute("test-hang-at", {"op": op, "point": point, "payload": payload}, deadline)
    return caught.value.kind


def boundary_env(tmp_path: Path) -> dict[str, str]:
    return env_for(
        tmp_path,
        ENGINE_COMPLETION_LEASE_SECONDS="5",
        ENGINE_OPERATION_DEADLINE_SECONDS="5",
    )


@pytest.mark.parametrize(
    "point",
    [
        "after_claim",
        "before_publication_authorization",
        "after_publication_authorized",
        "after_artifact_write",
    ],
)
def test_completion_killed_at_a_persistent_boundary_is_recovered(
    tmp_path: Path, pki: LabPki, point: str
) -> None:
    env = boundary_env(tmp_path)
    from support.engine import service

    service(env)  # LPA acceptance (operator maintenance)
    with running(env) as engine:
        ref, sha = engine.store(synthetic_pdf())
        prep = engine.post(PREPARATIONS, preparation_body(pki, ref, sha)).json()
        body = completion_body(pki, prep)
        pid = prep["preparation_id"]
        runtime_ = engine.runtime()
        payload = {"body": body, "key": KEY, "preparation_id": pid}
        started = time.monotonic()
        assert hang_at(runtime_, "complete-preparation", point, payload) == "deadline"  # never success
        assert time.monotonic() - started < 8
        assert runtime_.isolation is not None
        assert runtime_.isolation.live() == 0
        status = engine.get(f"{PREPARATIONS}/{pid}").json()["status"]
        assert status in ("prepared", "completing", "completed")
        time.sleep(5.5)  # the dead worker's completion lease (5 s) expires
        retry = engine.post(f"{PREPARATIONS}/{pid}/complete", body, {"Idempotency-Key": KEY})
        assert retry.status_code == 200, retry.text
        artifact = retry.json()["artifact"]
        exported = (engine.storage / artifact["artifact_ref"]).read_bytes()
        assert hashlib.sha256(exported).hexdigest() == artifact["sha256"]
        assert (
            engine.post(f"{PREPARATIONS}/{pid}/complete", body, {"Idempotency-Key": KEY}).json()
            == retry.json()
        )
        assert not list((engine.storage / ".engine-staging").glob("*.tmp"))


def test_preparation_killed_after_its_blob_keeps_its_identity_and_never_duplicates(
    tmp_path: Path, pki: LabPki
) -> None:
    env = boundary_env(tmp_path)
    from support.engine import service

    from signport_engine.ids import uuid7

    service(env)
    with running(env) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        rid = uuid7()
        payload = {"body": body, "key": KEY, "resource_id": rid}
        assert hang_at(engine.runtime(), "create-preparation", "after_prepared_blob", payload) == "deadline"
        # the reservation (lease > deadline) still names the same identity: an immediate retry
        # never starts a second preparation, and nothing was acknowledged
        retry = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert_http_error(retry, "SERVICE_UNAVAILABLE")
        missing = engine.get(f"{PREPARATIONS}/{rid}")
        assert_http_error(missing, "NOT_FOUND")
        other = engine.post(PREPARATIONS, preparation_body(pki, ref, sha))  # capacity is back
        assert other.status_code == 201, other.text


# ------------------------------------------------------------------ security review round (E10)
def test_a_completion_killed_by_a_limit_is_never_a_final_answer() -> None:
    """Review M1: a completion may already have durable effects (claim, publication
    authorization) when a limit kills it; the answer must stay retryable."""
    from signport_engine.api.operations import LIMIT_CODES

    failure = isolation.WorkerFailure("memory")
    assert isolation.to_api_error(failure, "complete-preparation", LIMIT_CODES).code == "SERVICE_UNAVAILABLE"
    assert isolation.to_api_error(failure, "create-preparation", LIMIT_CODES).code == "DOCUMENT_INVALID"
    assert isolation.to_api_error(
        isolation.WorkerFailure("cpu"), "validate-certificate", LIMIT_CODES
    ).code == ("CERTIFICATE_INVALID")


def test_descriptors_above_1024_do_not_break_the_supervisor(tmp_path: Path) -> None:
    """Review L2: select() fails on fds >= 1024; the supervisor polls instead."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    wanted = 1400
    if soft < wanted:
        resource.setrlimit(resource.RLIMIT_NOFILE, (min(wanted, hard), hard))
    held: list[int] = []
    try:
        with runtime(tmp_path) as rt:
            null = os.open(os.devnull, os.O_RDONLY)
            held.append(null)
            while held[-1] < 1100:
                held.append(os.dup(null))
            assert execute(rt, "test-ok", {"value": "high fds"}) == {"echo": "high fds"}
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_worker_logs_never_carry_third_party_records(
    tmp_path: Path, capfd: pytest.CaptureFixture[str]
) -> None:
    """Review L4: third-party records (which may name certificates or URLs) are not emitted."""
    marker = "SYNTHETIC-MARKER-" + "7" * 12
    with runtime(tmp_path) as rt:
        capfd.readouterr()
        assert execute(rt, "test-noisy", {"marker": marker}) == {"logged": True}
        captured = capfd.readouterr()
    assert marker not in captured.err
    assert marker not in captured.out


# ------------------------------------------------------ M1: completions killed by a LIMIT stay retryable
M1_POINTS = [
    ("before_complete", "cpu"),  # nothing persisted by the completion yet
    ("after_claim", "cpu"),  # persistent claim (prepared -> completing)
    ("after_publication_authorized", "memory"),  # durable publication authorization (ADR-0016)
    ("after_artifact_write", "cpu"),  # artifact on disk, completion not committed
    ("during_delivery", "cpu"),  # completed and committed; export to the shared storage interrupted
]


@pytest.mark.parametrize(("point", "kind"), M1_POINTS)
def test_a_completion_killed_by_a_limit_answers_503_and_the_retry_reconciles_it(
    tmp_path: Path, pki: LabPki, point: str, kind: str
) -> None:
    """The REAL completion runs in a real worker that exceeds its CPU or memory limit at a
    persistent boundary. The answer is SERVICE_UNAVAILABLE (retryable, never a final 422); a
    retry with the same Idempotency-Key, after the dead worker's E4 lease, reaches the SAME
    completed result: one artifact, same reference, never a new operation."""
    from support.engine import service

    base = boundary_env(tmp_path)
    base.update({"ENGINE_WORKER_CPU_SECONDS": "2", "ENGINE_WORKER_MAX_RSS_MB": "384"})
    service(base)
    with running(base) as engine:
        ref, sha = engine.store(synthetic_pdf())
        prep = engine.post(PREPARATIONS, preparation_body(pki, ref, sha)).json()
    pid = prep["preparation_id"]
    body = completion_body(pki, prep)
    path = f"{PREPARATIONS}/{pid}/complete"
    with running({**base, "SIGNPORT_TEST_FAULT": f"{point}:{kind}"}) as faulty:
        first = faulty.post(path, body, {"Idempotency-Key": KEY})
        assert_http_error(first, "SERVICE_UNAVAILABLE")
        assert first.json()["retryable"] is True
        status = faulty.get(f"{PREPARATIONS}/{pid}").json()["status"]
        assert status in {"prepared", "completing", "completed"}
        if point == "during_delivery":
            assert status == "completed"  # the signature operation itself is done
    time.sleep(5.5)  # the dead worker's completion lease (5 s) expires
    with running(base) as engine:
        retry = engine.post(path, body, {"Idempotency-Key": KEY})
        assert retry.status_code == 200, retry.text
        artifact = retry.json()["artifact"]
        exported = (engine.storage / artifact["artifact_ref"]).read_bytes()
        assert hashlib.sha256(exported).hexdigest() == artifact["sha256"]
        assert engine.post(path, body, {"Idempotency-Key": KEY}).json() == retry.json()
        assert engine.get(f"{PREPARATIONS}/{pid}").json()["status"] == "completed"
        files = list((engine.storage / "artifacts" / pid).iterdir())
        assert [f.name for f in files] == [artifact["artifact_ref"].rsplit("/", 1)[1]]  # one artifact
        assert not list((engine.storage / ".engine-staging").glob("*.tmp"))


# ---------------------------------------------- L6: 503 declared and answered on the isolated routes
def openapi_responses() -> dict[tuple[str, str], set[str]]:
    import re

    spec = Path(__file__).resolve().parents[4] / "packages" / "protocol" / "openapi" / "engine.v1.yaml"
    out: dict[tuple[str, str], set[str]] = {}
    route, method, in_paths = "", "", False
    for line in spec.read_text().splitlines():
        if re.fullmatch(r"[a-z]\w*:.*", line):
            in_paths = line.startswith("paths:")
            continue
        if not in_paths:
            continue
        if m := re.fullmatch(r"  (/\S*):", line):
            route = m.group(1)
        elif m := re.fullmatch(r"    (get|post|put|patch|delete):", line):
            method = m.group(1).upper()
            out[(method, route)] = set()
        elif m := re.match(r"        '(\d{3})':", line):
            out[(method, route)].add(m.group(1))
    return out


ISOLATED_ROUTES = {
    "create-preparation": ("POST", "/v1/pdf/preparations"),
    "complete-preparation": ("POST", "/v1/pdf/preparations/{preparation_id}/complete"),
    "create-validation": ("POST", "/v1/pdf/validations"),
    "inspect-certificate": ("POST", "/v1/certificates/inspect"),
    "validate-certificate": ("POST", "/v1/certificates/validate"),
}


def test_every_status_a_worker_failure_can_produce_is_declared_per_route() -> None:
    """503 (deadline, crash, startup, shutdown) and each operation's limit code. 500 is the
    generic INTERNAL_ERROR of every route (malformed IPC), undeclared in P0 since E9."""
    from signport_engine.api.operations import LIMIT_CODES, OPERATIONS

    declared = openapi_responses()
    status = {"DOCUMENT_INVALID": "422", "CERTIFICATE_INVALID": "422", "SERVICE_UNAVAILABLE": "503"}
    assert set(ISOLATED_ROUTES) == set(OPERATIONS)
    for op, route in ISOLATED_ROUTES.items():
        assert {"503", status[LIMIT_CODES[op]]} <= declared[route], (op, declared[route])


def test_complete_and_inspect_answer_a_contractual_503_when_no_worker_can_start(
    tmp_path: Path, pki: LabPki
) -> None:
    import base64

    with api(tmp_path, ENGINE_ISOLATION="process") as engine:
        ref, sha = engine.store(synthetic_pdf())
        prep = engine.post(PREPARATIONS, preparation_body(pki, ref, sha)).json()
        isolation_ = engine.runtime().isolation
        assert isolation_ is not None
        isolation_._command = [sys.executable, "-I", "-c", "import sys; sys.exit(3)"]  # pyright: ignore[reportPrivateUsage]
        done = engine.post(f"{PREPARATIONS}/{prep['preparation_id']}/complete", completion_body(pki, prep))
        inspected = engine.post(
            "/v1/certificates/inspect", {"certificate_der_b64": base64.b64encode(pki.signer.der).decode()}
        )
        for response in (done, inspected):
            body = assert_http_error(response, "SERVICE_UNAVAILABLE")
            assert response.status_code == 503
            assert body["retryable"] is True  # assert_http_error validated the P0 HttpError body


def test_inline_close_never_abandons_a_thread_after_the_grace_period(tmp_path: Path) -> None:
    """Threads cannot be killed: in inline mode (tests/development) close() keeps waiting after
    the grace period instead of abandoning a running operation (closes E9 mutant R22)."""
    import threading

    started, release = threading.Event(), threading.Event()
    rt = EngineRuntime(http_env(tmp_path, ENGINE_SHUTDOWN_GRACE_SECONDS="0"))
    assert rt.isolation is None

    def blocking() -> str:
        started.set()
        assert release.wait(30)
        return "done"

    async def scenario() -> None:
        task = asyncio.create_task(rt.run(blocking))
        assert await asyncio.to_thread(started.wait, 30)
        closing = asyncio.create_task(asyncio.to_thread(rt.close))
        done, _ = await asyncio.wait({closing}, timeout=0.5)
        assert not done, "close() abandoned a running thread after the grace period"
        release.set()
        await closing
        assert await task == "done"

    try:
        asyncio.run(scenario())
    finally:
        release.set()


# ------------------------------------------------ external review round 1 (E10-REV-01..03)
def worker_init(env: dict[str, str], deadline: float, **extra: str) -> dict[str, Any]:
    config = {k: v for k, v in env.items() if k.startswith(("ENGINE_", "SIGNING_", "SIGNPORT_TEST_"))}
    config.pop("ENGINE_SERVICE_TOKEN")
    config.update(extra)
    return {
        "v": 1,
        "type": "init",
        "config": config,
        "storage_dir": env["ENGINE_STORAGE_DIR"],
        "limits": {
            "cpu_seconds": 5,
            "address_space_bytes": 4096 * 1024 * 1024,
            "deadline_monotonic": deadline,
        },
    }


def test_slow_initialization_consumes_the_admission_deadline(tmp_path: Path) -> None:
    """REV-01: initialization runs on the admission deadline; it never extends it, and a
    deadline reached during initialization is not counted as a broken environment."""
    with runtime(tmp_path) as rt:
        assert rt.isolation is not None
        rt.isolation._config["SIGNPORT_TEST_INIT"] = "sleep:60"  # pyright: ignore[reportPrivateUsage]
        elapsed = expect(rt, "test-ok", "SERVICE_UNAVAILABLE")
        assert 4.5 <= elapsed < 6.5
        assert rt.isolation.consecutive_failures == 0
        assert rt.isolation.live() == 0


def test_a_worker_hung_in_initialization_dies_at_its_deadline_without_a_supervisor(tmp_path: Path) -> None:
    """REV-01: the deadline timer is armed before the services are opened. The worker never
    becomes ready and nobody kills it: it must end by itself at the admission deadline."""
    import subprocess

    env = env_for(tmp_path)
    proc = subprocess.Popen(
        WORKER_COMMAND,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        env={"PATH": os.defpath},
        start_new_session=True,
    )
    assert proc.stdin is not None
    assert proc.stdout is not None
    started = time.monotonic()
    proc.stdin.write(isolation.encode_frame(worker_init(env, started + 2, SIGNPORT_TEST_INIT="sleep:60")))
    proc.stdin.flush()
    try:
        code = proc.wait(timeout=30)
    finally:
        proc.stdin.close()
        proc.stdout.close()
    assert code == -signal.SIGALRM
    assert time.monotonic() - started < 3.5


SUPERVISOR = """
import json, os, subprocess, sys, time
sys.path.insert(0, {tests!r})
from signport_engine.api import isolation
command, env = json.loads(sys.argv[1]), json.loads(sys.argv[2])
proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env={{"PATH": os.defpath}},
                        start_new_session=True)
config = {{k: v for k, v in env.items() if k.startswith(("ENGINE_", "SIGNING_", "SIGNPORT_TEST_"))}}
config.pop("ENGINE_SERVICE_TOKEN")
config["SIGNPORT_TEST_INIT"] = "sleep:60"
init = {{"v": 1, "type": "init", "config": config, "storage_dir": env["ENGINE_STORAGE_DIR"],
        "limits": {{"cpu_seconds": 5, "address_space_bytes": 4294967296,
                    "deadline_monotonic": time.monotonic() + 3}}}}
proc.stdin.write(isolation.encode_frame(init)); proc.stdin.flush()
print(proc.pid, flush=True)
time.sleep(600)
"""


def test_a_worker_whose_supervisor_disappears_during_initialization_still_dies_at_the_deadline(
    tmp_path: Path,
) -> None:
    """REV-01 with a real supervisor process SIGKILLed while its worker initializes."""
    import json
    import subprocess

    env = env_for(tmp_path)
    script = tmp_path / "supervisor.py"
    script.write_text(SUPERVISOR.format(tests=str(Path(__file__).resolve().parents[1])))
    supervisor = subprocess.Popen(
        [sys.executable, "-I", str(script), json.dumps(list(WORKER_COMMAND)), json.dumps(env)],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert supervisor.stdout is not None
    worker_pid = int(supervisor.stdout.readline())
    started = time.monotonic()
    supervisor.kill()  # the supervisor disappears; nobody will ever kill or reap-wait for the worker
    supervisor.wait()
    supervisor.stdout.close()
    assert gone(worker_pid, within=6.0), "an orphaned initializing worker outlived its deadline"
    assert time.monotonic() - started < 6.0


def test_a_late_result_is_never_accepted(tmp_path: Path) -> None:
    """REV-02: a complete frame already buffered when the deadline is reached is refused."""
    import subprocess

    proc = subprocess.Popen(
        [sys.executable, "-I", "-c", "import time; time.sleep(30)"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        channel = isolation._Channel(proc, 1 << 40, time.monotonic() - 0.01)  # pyright: ignore[reportPrivateUsage]
        late = isolation.encode_frame({"type": "result", "ok": True, "body": {"echo": "late"}})
        channel._buffer += late  # pyright: ignore[reportPrivateUsage]
        with pytest.raises(isolation.WorkerFailure) as caught:
            channel.receive(startup=False)
        assert caught.value.kind == "deadline"
    finally:
        proc.kill()
        proc.wait()
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                stream.close()


@pytest.mark.parametrize("kind", ["memory", "cpu"])
def test_resource_exhaustion_during_initialization_is_a_retryable_startup_failure(
    tmp_path: Path, kind: str
) -> None:
    """REV-03: before 'ready' the worker has seen no untrusted input: CPU or memory exhaustion
    there is SERVICE_UNAVAILABLE (never the operation's input-limit code), counted for
    readiness, and readiness recovers after a successful start."""
    with runtime(tmp_path, ENGINE_WORKER_MAX_RSS_MB="256") as rt:
        assert rt.isolation is not None
        config = rt.isolation._config  # pyright: ignore[reportPrivateUsage]
        config["SIGNPORT_TEST_INIT"] = kind
        for _ in range(3):
            elapsed = expect(rt, "test-ok", "SERVICE_UNAVAILABLE")  # test-ok's input limit is 422
            assert elapsed < 4.5  # killed by the limit, before the 5 s deadline
        assert rt.isolation.consecutive_failures >= 3
        assert not rt.readiness().ready
        del config["SIGNPORT_TEST_INIT"]
        assert execute(rt, "test-ok", {"value": "recovered"}) == {"echo": "recovered"}
        assert rt.isolation.consecutive_failures == 0
        assert rt.readiness().ready


# ------------------------------------------------ external review round 2 (E10-R2-01)
NEVER_READS = {
    # exits at once, never reading its stdin: the parent's write of a large init frame breaks
    "crash": "import sys; sys.exit(0)",
    # grows its resident set without reading stdin: the watchdog acts while the parent writes
    "memory": (
        "import time\n"
        "b = bytearray(600 * 1024 * 1024)\n"
        "b[::4096] = b'\\x01' * len(b[::4096])\n"
        "time.sleep(30)\n"
    ),
}


@pytest.mark.parametrize("kind", sorted(NEVER_READS))
def test_failures_while_sending_the_init_frame_are_startup_failures(tmp_path: Path, kind: str) -> None:
    """R2-01: the whole pre-ready phase, including the write of the init frame, classifies a
    crash, a broken pipe or a memory limit as a retryable startup failure (never 422)."""
    with runtime(tmp_path, ENGINE_WORKER_MAX_RSS_MB="256") as rt:
        assert rt.isolation is not None
        rt.isolation._command = [sys.executable, "-I", "-c", NEVER_READS[kind]]  # pyright: ignore[reportPrivateUsage]
        # an init frame far larger than a pipe buffer: the write blocks until the worker reads
        rt.isolation._config["SIGNPORT_TEST_PAD"] = "x" * (1024 * 1024)  # pyright: ignore[reportPrivateUsage]
        before = rt.isolation.consecutive_failures
        elapsed = expect(rt, "test-ok", "SERVICE_UNAVAILABLE")  # test-ok's input limit is 422
        assert elapsed < 4.5  # not the 5 s deadline
        assert rt.isolation.consecutive_failures == before + 1
        assert rt.isolation.live() == 0
