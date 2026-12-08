# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9 external review round (E9-REV-01..06): focused regressions.

Real process interruptions use child processes killed by SIGKILL at a precise point; everything
is synthetic (lab PKI, generated PDFs, per-test directories)."""

import asyncio
import contextlib
import datetime as dt
import hashlib
import json
import os
import signal
import sqlite3
import stat
import subprocess
import sys
import threading
import uuid
from collections.abc import Callable, Iterator
from io import BytesIO
from pathlib import Path
from typing import Any

import anyio
import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.writer import PdfFileWriter
from support import normative
from support.engine import FakeClock, new_key, repository, service
from support.http import (
    Api,
    api,
    assert_http_error,
    completion_body,
    http_env,
    preparation_body,
    running,
    uncached_readiness,  # noqa: F401  # pyright: ignore[reportUnusedImport]
)
from support.pdfs import synthetic_pdf
from support.pki import LabPki
from support.reports import assert_p0, p0_registry

from signport_engine.api import storage as storage_module
from signport_engine.api.app import canonical_sha256, uuid7
from signport_engine.api.errors import ApiError
from signport_engine.api.runtime import EngineRuntime
from signport_engine.api.storage import SharedStorage
from signport_engine.pdf.prior_signatures import (
    MAX_PAGE_TREE_DEPTH,
    MAX_PAGE_TREE_NODES,
    MAX_PDF_PAGES,
    PriorSignatureError,
    _reader,  # pyright: ignore[reportPrivateUsage]
)
from signport_engine.persistence.repository import IdempotencyRecord
from signport_engine.persistence.sqlite import SqlitePreparationRepository

TESTS_DIR = str(Path(__file__).resolve().parents[1])
KEY = "review-key-00000001"
PREPARATIONS = "/v1/pdf/preparations"
DIGEST = "ab" * 32
ARTIFACT = f"artifacts/{uuid.uuid4()}/{DIGEST}.bin"


def rows(engine_env: dict[str, str], sql: str) -> list[tuple[Any, ...]]:
    db = Path(engine_env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
    with contextlib.closing(sqlite3.connect(db, timeout=10)) as conn:
        return [tuple(r) for r in conn.execute(sql).fetchall()]


def count(env: dict[str, str], table: str, where: str = "1") -> int:
    return int(rows(env, f"SELECT COUNT(*) FROM {table} WHERE {where}")[0][0])  # noqa: S608


@pytest.fixture
def umask022() -> Iterator[None]:
    old = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(old)


def child(
    tmp_path: Path, script: str, *args: str, expect_kill: bool = True
) -> subprocess.CompletedProcess[str]:
    path = tmp_path / "child.py"
    path.write_text(script)
    done = subprocess.run(
        [sys.executable, "-I", str(path), *args], capture_output=True, text=True, timeout=180, cwd=tmp_path
    )
    if expect_kill:
        assert done.returncode == -signal.SIGKILL, (done.returncode, done.stdout, done.stderr[-2000:])
    return done


# =============================================================== REV-01: crash-safe export
EXPORT_THEN_DIE = """
import os, signal, sys
from pathlib import Path
from signport_engine.api.storage import SharedStorage
os.link = lambda *a, **k: os.kill(os.getpid(), signal.SIGKILL)   # after the temp is durable, before the link
SharedStorage(Path(sys.argv[1]), max_bytes=10**7).export(sys.argv[2], b"synthetic artifact bytes")
"""


def staged(root: Path) -> list[str]:
    folder = root / storage_module.STAGING
    return sorted(p.name for p in folder.iterdir()) if folder.exists() else []


def test_rev01_killed_export_leaves_a_temp_that_recovery_removes(tmp_path: Path, umask022: None) -> None:
    root = tmp_path / "root"
    root.mkdir()
    child(tmp_path, EXPORT_THEN_DIE, str(root), ARTIFACT)
    [left] = staged(root)
    host, pid, _, suffix = left.split(".")
    assert host == storage_module._HOST  # pyright: ignore[reportPrivateUsage]
    assert suffix == "tmp"
    assert int(pid) > 0
    assert (root / storage_module.STAGING / left).read_bytes() == b"synthetic artifact bytes"
    assert not (root / ARTIFACT).exists()  # never half-published
    assert SharedStorage(root, max_bytes=10**7).recover_staging() == 1
    assert staged(root) == []
    # a retry after the crash publishes normally
    SharedStorage(root, max_bytes=10**7).export(ARTIFACT, b"synthetic artifact bytes")
    assert (root / ARTIFACT).read_bytes() == b"synthetic artifact bytes"
    assert staged(root) == []


HOLD_LOCK = """
import fcntl, os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY)
fcntl.flock(fd, fcntl.LOCK_EX)
print("locked", flush=True)
time.sleep(120)
"""


def test_rev01_recovery_removes_unlocked_orphans_and_keeps_locked_files(
    tmp_path: Path, umask022: None
) -> None:
    """E9-REV-01 (flock): ownership is decided by the lock, not by host or pid: an unlocked orphan
    is removed even if it carries this process's own pid or another host; a file locked by a
    live holder (another process, or another open file description here) is kept."""
    import fcntl

    root = tmp_path / "root"
    staging = root / storage_module.STAGING
    staging.mkdir(parents=True, mode=0o700)
    host = storage_module._HOST  # pyright: ignore[reportPrivateUsage]
    names = {
        "own_pid_orphan": f"{host}.{os.getpid()}.{'a' * 32}.tmp",
        "other_host_orphan": f"some-other-host.4242.{'b' * 32}.tmp",
        "locked_by_child": f"{host}.1.{'c' * 32}.tmp",
        "locked_here": f"other-host.2.{'d' * 32}.tmp",
        "unrelated": "notes.txt",
        "bad_shape": f"{host}.7.zz.tmp",
    }
    for name in names.values():
        (staging / name).write_bytes(b"x")
    holder = subprocess.Popen(
        [sys.executable, "-I", "-c", HOLD_LOCK, str(staging / names["locked_by_child"])],
        stdout=subprocess.PIPE,
        text=True,
    )
    held = os.open(staging / names["locked_here"], os.O_RDONLY)
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "locked"
        fcntl.flock(held, fcntl.LOCK_EX)
        assert SharedStorage(root, max_bytes=10**6).recover_staging() == 2
        assert sorted(p.name for p in staging.iterdir()) == sorted(
            names[k] for k in ("locked_by_child", "locked_here", "unrelated", "bad_shape")
        )
    finally:
        os.close(held)
        holder.kill()
        holder.wait(30)
        if holder.stdout is not None:
            holder.stdout.close()
    # once the holders are gone both are orphans
    assert SharedStorage(root, max_bytes=10**6).recover_staging() == 2


def test_rev01_an_export_in_progress_is_never_recovered(
    tmp_path: Path, umask022: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    reached, proceed = threading.Event(), threading.Event()
    real_link = os.link

    def slow_link(*a: Any, **kw: Any) -> None:
        reached.set()  # the temporary is written and locked; the link has not happened yet
        assert proceed.wait(60)
        real_link(*a, **kw)

    monkeypatch.setattr(os, "link", slow_link)
    errors: list[BaseException] = []

    def export() -> None:
        try:
            SharedStorage(root, max_bytes=10**6).export(ARTIFACT, b"in flight")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    thread = threading.Thread(target=export)
    thread.start()
    try:
        assert reached.wait(30)
        assert len(staged(root)) == 1
        assert SharedStorage(root, max_bytes=10**6).recover_staging() == 0  # locked: not an orphan
        assert len(staged(root)) == 1
    finally:
        proceed.set()
        thread.join(60)
    assert errors == []
    assert (root / ARTIFACT).read_bytes() == b"in flight"
    assert staged(root) == []


def test_rev01_concurrent_exports_of_one_artifact_leave_one_file_and_no_temp(
    tmp_path: Path, umask022: None
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    store = SharedStorage(root, max_bytes=10**6)
    data = os.urandom(200_000)
    barrier = threading.Barrier(8)
    failures: list[BaseException] = []

    def go() -> None:
        try:
            barrier.wait(30)
            store.export(ARTIFACT, data)
        except BaseException as exc:  # noqa: BLE001
            failures.append(exc)

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert failures == []
    assert (root / ARTIFACT).read_bytes() == data
    assert [p.name for p in (root / ARTIFACT).parent.iterdir()] == [Path(ARTIFACT).name]
    assert staged(root) == []


def completed(engine: Api, pki: LabPki) -> tuple[str, dict[str, Any], dict[str, Any], dict[str, str]]:
    ref, sha = engine.store(synthetic_pdf())
    prep = engine.post(PREPARATIONS, preparation_body(pki, ref, sha))
    assert prep.status_code == 201, prep.text
    prep_json = prep.json()
    path = f"{PREPARATIONS}/{prep_json['preparation_id']}/complete"
    return path, completion_body(pki, prep_json), prep_json, {}


def test_rev01_group_writable_namespace_or_open_staging_is_refused_503(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        path, body, prep, _ = completed(engine, pki)
        artifacts = engine.storage / "artifacts"
        artifacts.mkdir(mode=0o700)
        artifacts.chmod(0o770)
        r = engine.post(path, body)
        assert_http_error(r, "SERVICE_UNAVAILABLE")
        assert list(artifacts.iterdir()) == []  # nothing written, no sub-directory created
        assert staged(engine.storage) == []
        artifacts.chmod(0o750)
        staging = engine.storage / storage_module.STAGING
        staging.mkdir(mode=0o700, exist_ok=True)
        staging.chmod(0o755)
        r = engine.post(path, body)
        assert_http_error(r, "SERVICE_UNAVAILABLE")
        assert [p for p in artifacts.rglob("*") if p.is_file()] == []
        assert list(staging.iterdir()) == []
        # a group-writable destination directory (inside a correct namespace and with a correct
        # staging directory, so that only this check can refuse) is refused as well
        staging.chmod(0o700)
        folder = artifacts / prep["preparation_id"]
        folder.mkdir(mode=0o700, exist_ok=True)
        folder.chmod(0o770)
        assert_http_error(engine.post(path, body), "SERVICE_UNAVAILABLE")
        assert list(folder.iterdir()) == []
        assert list(staging.iterdir()) == []
        folder.chmod(0o750)
        # the deployment problem fixed: the SAME completion reconciles (completed, not exported)
        ok = engine.post(path, body)
        assert ok.status_code == 200, ok.text
        assert (engine.storage / ok.json()["artifact"]["artifact_ref"]).is_file()


def test_rev01_a_modified_destination_is_never_overwritten_and_export_reconciles(
    tmp_path: Path, pki: LabPki
) -> None:
    with api(tmp_path) as engine:
        path, body, _, _ = completed(engine, pki)
        first = engine.post(path, body)
        assert first.status_code == 200, first.text
        target = engine.storage / first.json()["artifact"]["artifact_ref"]
        original = target.read_bytes()
        target.write_bytes(b"tampered by someone else")
        r = engine.post(path, body)
        assert_http_error(r, "INTERNAL_ERROR")
        assert target.read_bytes() == b"tampered by someone else"  # never overwritten
        assert staged(engine.storage) == []
        target.unlink()
        again = engine.post(path, body)  # completed but not exported: re-exported
        assert again.status_code == 200, again.text
        assert again.json() == first.json()
        assert target.read_bytes() == original


def test_rev01_created_directories_are_0750_and_staging_0700(
    tmp_path: Path, pki: LabPki, umask022: None
) -> None:
    with api(tmp_path) as engine:
        path, body, _, _ = completed(engine, pki)
        ok = engine.post(path, body)
        assert ok.status_code == 200
        target = engine.storage / ok.json()["artifact"]["artifact_ref"]
        assert stat.S_IMODE((engine.storage / "artifacts").stat().st_mode) == 0o750
        assert stat.S_IMODE(target.parent.stat().st_mode) == 0o750
        assert stat.S_IMODE((engine.storage / storage_module.STAGING).stat().st_mode) == 0o700
        assert stat.S_IMODE(target.stat().st_mode) & 0o027 == 0  # no write for group, nothing for others
        assert staged(engine.storage) == []


# =============================================================== REV-02: HTTPS on health routes
def test_rev02_production_health_requires_https(tmp_path: Path) -> None:
    env = http_env(tmp_path, ENGINE_PROFILE="production", ENGINE_TRUSTED_PROXIES="10.0.0.1")
    service(env)
    with running(env) as engine:
        for path in ("/health/live", "/health/ready"):
            assert_http_error(engine.raw("GET", path), "FORBIDDEN")
            assert_http_error(engine.raw("GET", path, scheme="http"), "FORBIDDEN")
        live = engine.raw("GET", "/health/live", scheme="https")
        ready = engine.raw("GET", "/health/ready", scheme="https")
        assert (live.status_code, live.json()) == (200, {"status": "ok"})
        assert ready.status_code == 200
        assert_p0(p0_registry(), "Readiness", ready.json())
        assert_http_error(engine.raw("GET", "/v1/policies", headers=engine.auth), "FORBIDDEN")


# =============================================================== REV-03: idempotency reservation
CRASH_BEFORE_BINDING = """
import json, os, signal, sys
payload = json.loads(open(sys.argv[1]).read())
sys.path.insert(0, payload["tests"])
from support import normative
normative.install_from_env(payload["env"])
from support.http import running
from signport_engine.persistence.sqlite import SqlitePreparationRepository as Repo

def die(self, current):
    os.kill(os.getpid(), signal.SIGKILL)   # the preparation is durable; the binding is not written

Repo.idempotency_mark_bound = die
with running(payload["env"]) as engine:
    r = engine.post(payload["path"], payload["body"], {"Idempotency-Key": payload["key"]})
print("SURVIVED", r.status_code)
"""


def crash_between_effect_and_binding(
    tmp_path: Path, env: dict[str, str], body: dict[str, Any], key: str = KEY
) -> None:
    payload = tmp_path / "payload.json"
    payload.write_text(
        json.dumps({"env": env, "tests": TESTS_DIR, "path": PREPARATIONS, "body": body, "key": key})
    )
    child(tmp_path, CRASH_BEFORE_BINDING, str(payload))


def prepared_env(tmp_path: Path, pki: LabPki) -> tuple[dict[str, str], dict[str, Any]]:
    env = http_env(tmp_path)
    service(env)
    storage = Path(env["ENGINE_STORAGE_DIR"])
    pdf = synthetic_pdf()
    ref = f"documents/{uuid.uuid4()}/original.pdf"
    (storage / ref).parent.mkdir(parents=True)
    (storage / ref).write_bytes(pdf)
    return env, preparation_body(pki, ref, hashlib.sha256(pdf).hexdigest())


def test_rev03_process_killed_between_effect_and_binding_is_reconciled(tmp_path: Path, pki: LabPki) -> None:
    env, body = prepared_env(tmp_path, pki)
    crash_between_effect_and_binding(tmp_path, env, body)
    assert count(env, "preparations") == 1
    assert rows(env, "SELECT state FROM idempotency_keys") == [("reserved",)]
    [(reserved_id,)] = rows(env, "SELECT resource_id FROM idempotency_keys")
    with running(env) as engine:  # a fresh process: the lease is still live, but the resource exists
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert r.status_code == 201, r.text
        assert r.json()["preparation_id"] == reserved_id
        again = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert again.json() == r.json()
    assert count(env, "preparations") == 1
    assert rows(env, "SELECT state FROM idempotency_keys") == [("bound",)]


def test_rev03_key_rotation_between_reservation_and_replay(tmp_path: Path, pki: LabPki) -> None:
    env, body = prepared_env(tmp_path, pki)
    crash_between_effect_and_binding(tmp_path, env, body)
    [(reserved_id,)] = rows(env, "SELECT resource_id FROM idempotency_keys")
    keyfile = tmp_path / "keys.json"
    keyfile.write_text(
        json.dumps(
            {
                "active_key_id": "k2",
                "keys": {env["ENGINE_STATE_KEY_ID"]: env["ENGINE_STATE_KEY"], "k2": new_key()},
            }
        )
    )
    keyfile.chmod(0o600)
    rotated = {k: v for k, v in env.items() if k not in {"ENGINE_STATE_KEY", "ENGINE_STATE_KEY_ID"}}
    rotated["ENGINE_STATE_KEY_FILE"] = str(keyfile)
    service(rotated)  # the operator syncs the new active key; the old reservation row stays under k1
    assert rows(env, "SELECT mac_key_id FROM idempotency_keys") == [("k1",)]
    with running(rotated) as engine:
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert r.status_code == 201, r.text
        assert r.json()["preparation_id"] == reserved_id
    assert count(env, "preparations") == 1


def reserve(
    env: dict[str, str],
    scope: str,
    body: dict[str, Any],
    *,
    lease_seconds: int,
    key: str = KEY,
    resource_id: str | None = None,
) -> str:
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    rid = resource_id or uuid7()
    record = IdempotencyRecord(
        scope=scope,
        key_sha256=hashlib.sha256(key.encode("ascii")).hexdigest(),
        request_sha256=canonical_sha256({"scope": scope, "body": body}),
        resource_id=rid,
        created_at=now - dt.timedelta(seconds=60),
        state="reserved",
        lease_until=now + dt.timedelta(seconds=lease_seconds),
    )
    _, owned = repository(env).idempotency_reserve(record, valid_after=now - dt.timedelta(days=1))
    assert owned
    return rid


def test_rev03_live_reservation_of_another_request_conflicts_without_any_effect(
    tmp_path: Path, pki: LabPki
) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        first = preparation_body(pki, ref, sha)
        reserve(engine.env, "create-preparation", first, lease_seconds=3600)
        other = {**first, "document_version_id": str(uuid.uuid4())}
        r = engine.post(PREPARATIONS, other, {"Idempotency-Key": KEY})
        assert_http_error(r, "IDEMPOTENCY_CONFLICT")
        # the same request while the owner's lease is live: in progress, no second effect
        r = engine.post(PREPARATIONS, first, {"Idempotency-Key": KEY})
        assert_http_error(r, "SERVICE_UNAVAILABLE")
        assert (count(engine.env, "preparations"), count(engine.env, "validations")) == (0, 0)
        # validations: same rules
        vbody = {"artifact_ref": ref, "expected_sha256": sha}
        reserve(engine.env, "create-validation", vbody, lease_seconds=3600, key="validation-key-00001")
        v = engine.post(
            "/v1/pdf/validations",
            {**vbody, "expected_sha256": "0" * 64},
            {"Idempotency-Key": "validation-key-00001"},
        )
        assert_http_error(v, "IDEMPOTENCY_CONFLICT")
        v = engine.post("/v1/pdf/validations", vbody, {"Idempotency-Key": "validation-key-00001"})
        assert_http_error(v, "SERVICE_UNAVAILABLE")
        assert count(engine.env, "validations") == 0


def meet_at_reservation(monkeypatch: pytest.MonkeyPatch, parties: int) -> None:
    barrier = threading.Barrier(parties)
    original = SqlitePreparationRepository.idempotency_reserve

    def meet(self: SqlitePreparationRepository, *a: Any, **kw: Any) -> Any:
        barrier.wait(30)
        return original(self, *a, **kw)

    monkeypatch.setattr(SqlitePreparationRepository, "idempotency_reserve", meet)


def post_all(engine: Api, path: str, bodies: list[dict[str, Any]], key: str = KEY) -> list[Any]:
    results: list[Any] = []

    def go(b: dict[str, Any]) -> None:
        results.append(engine.post(path, b, {"Idempotency-Key": key}))

    threads = [threading.Thread(target=go, args=(b,)) for b in bodies]
    for t in threads:
        t.start()
    for t in threads:
        t.join(90)
    assert len(results) == len(bodies)
    return results


def test_rev03_concurrent_first_uses_with_different_bodies_have_one_effect(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        bodies = [preparation_body(pki, ref, sha) for _ in range(4)]
        meet_at_reservation(monkeypatch, 4)
        results = post_all(engine, PREPARATIONS, bodies)
        monkeypatch.undo()
        assert sorted(r.status_code for r in results) == [201, 409, 409, 409]
        assert count(engine.env, "preparations") == 1
        assert count(engine.env, "idempotency_keys") == 1


def test_rev03_concurrent_validations_with_one_key_create_one_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = {"artifact_ref": ref, "expected_sha256": sha}
        meet_at_reservation(monkeypatch, 3)
        results = post_all(engine, "/v1/pdf/validations", [body] * 3)
        monkeypatch.undo()
        assert {r.status_code for r in results} <= {202, 503}
        winners = {r.json()["validation_id"] for r in results if r.status_code == 202}
        assert len(winners) == 1
        assert count(engine.env, "validations") == 1
        retry = engine.post("/v1/pdf/validations", body, {"Idempotency-Key": KEY})
        assert retry.status_code == 202
        assert {retry.json()["validation_id"]} == winners


def test_rev03_failed_first_use_releases_the_reservation(tmp_path: Path, pki: LabPki) -> None:
    """Asserted contract: a failed effect that produced nothing frees the key. The same request
    fails the same way (a fresh run, never 503 'in progress'); a different request with that key
    then runs (no conflict with the failed one) and is bound normally."""
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        bad = preparation_body(pki, ref, "1" * 64)
        for _ in range(2):
            r = engine.post(PREPARATIONS, bad, {"Idempotency-Key": KEY})
            assert_http_error(r, "DOCUMENT_HASH_MISMATCH")
        assert count(engine.env, "idempotency_keys") == 0
        good = preparation_body(pki, ref, sha)
        ok = engine.post(PREPARATIONS, good, {"Idempotency-Key": KEY})
        assert ok.status_code == 201, ok.text
        assert rows(engine.env, "SELECT state FROM idempotency_keys") == [("bound",)]
        assert engine.post(PREPARATIONS, good, {"Idempotency-Key": KEY}).json() == ok.json()
        assert_http_error(engine.post(PREPARATIONS, bad, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        assert count(engine.env, "preparations") == 1


def test_rev03_expired_lease_is_taken_over_with_the_reserved_resource_id(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        rid = reserve(engine.env, "create-preparation", body, lease_seconds=-30)
        assert count(engine.env, "preparations") == 0
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert r.status_code == 201, r.text
        assert r.json()["preparation_id"] == rid
        assert rows(engine.env, "SELECT state FROM idempotency_keys") == [("bound",)]
        assert count(engine.env, "preparations") == 1
        # and a live lease of a second key is NOT taken over
        other = preparation_body(pki, ref, sha)
        reserve(engine.env, "create-preparation", other, lease_seconds=600, key="review-key-00000002")
        busy = engine.post(PREPARATIONS, other, {"Idempotency-Key": "review-key-00000002"})
        assert_http_error(busy, "SERVICE_UNAVAILABLE")
        assert count(engine.env, "preparations") == 1


def test_rev03_a_failure_after_the_effect_keeps_the_reservation_of_the_existing_resource(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The effect is durable but the call fails (here: a 503 after the preparation was stored):
    the reservation must NOT be released (the resource exists), so another request with that key
    still conflicts and the identical retry replays the SAME preparation."""
    from signport_engine.service import PreparationService

    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        original = PreparationService.prepare

        async def prepare_then_fail(self: PreparationService, *a: Any, **kw: Any) -> Any:
            await original(self, *a, **kw)
            raise ApiError("SERVICE_UNAVAILABLE")

        monkeypatch.setattr(PreparationService, "prepare", prepare_then_fail)
        assert_http_error(engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY}), "SERVICE_UNAVAILABLE")
        monkeypatch.undo()
        assert rows(engine.env, "SELECT state FROM idempotency_keys") == [("reserved",)]
        other = {**body, "document_version_id": str(uuid.uuid4())}
        assert_http_error(engine.post(PREPARATIONS, other, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        assert count(engine.env, "preparations") == 1
        retry = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert retry.status_code == 201, retry.text
        assert count(engine.env, "preparations") == 1
        assert rows(engine.env, "SELECT state FROM idempotency_keys") == [("bound",)]


def test_rev03_a_completion_whose_export_failed_keeps_its_key_and_reconciles(
    tmp_path: Path, pki: LabPki
) -> None:
    with api(tmp_path) as engine:
        path, body, _, _ = completed(engine, pki)
        artifacts = engine.storage / "artifacts"
        artifacts.mkdir(mode=0o700)
        artifacts.chmod(0o770)  # the export is refused (503) after the completion is durable
        assert_http_error(engine.post(path, body, {"Idempotency-Key": KEY}), "SERVICE_UNAVAILABLE")
        assert rows(engine.env, "SELECT state FROM idempotency_keys") == [("reserved",)]
        other = {**body, "attempt_id": str(uuid.uuid4())}
        assert_http_error(engine.post(path, other, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        artifacts.chmod(0o750)
        ok = engine.post(path, body, {"Idempotency-Key": KEY})
        assert ok.status_code == 200, ok.text
        assert (engine.storage / ok.json()["artifact"]["artifact_ref"]).is_file()
        assert rows(engine.env, "SELECT state FROM idempotency_keys") == [("bound",)]


def test_rev03_a_stale_owner_never_releases_a_taken_over_reservation(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        scope = "create-preparation"
        reserve(engine.env, scope, body, lease_seconds=-30)
        repo = repository(engine.env)
        key_sha = hashlib.sha256(KEY.encode("ascii")).hexdigest()
        old = repo.idempotency_get(scope, key_sha, valid_after=dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        assert old is not None
        now = dt.datetime.now(dt.UTC).replace(microsecond=0)
        taken = repo.idempotency_take_over(old, lease_until=now + dt.timedelta(seconds=600), now=now)
        assert taken is not None
        assert taken.lease_until != old.lease_until
        repo.idempotency_release(old)  # the stale owner gives up: only its own reservation is freed
        assert count(engine.env, "idempotency_keys") == 1
        repo.idempotency_release(taken)  # the current owner may
        assert count(engine.env, "idempotency_keys") == 0


def test_rev03_a_stale_owner_binding_is_harmless(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        scope = "create-preparation"
        rid = reserve(engine.env, scope, body, lease_seconds=-30)
        repo = repository(engine.env)
        key_sha = hashlib.sha256(KEY.encode("ascii")).hexdigest()
        old = repo.idempotency_get(scope, key_sha, valid_after=dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        assert old is not None
        now = dt.datetime.now(dt.UTC).replace(microsecond=0)
        assert repo.idempotency_take_over(old, lease_until=now + dt.timedelta(seconds=600), now=now)
        repo.idempotency_mark_bound(old)  # same request and resource: the binding is still correct
        assert rows(engine.env, "SELECT state, resource_id FROM idempotency_keys") == [("bound", rid)]


def test_rev03_a_takeover_colliding_with_a_live_intent_keeps_the_reservation(
    tmp_path: Path, pki: LabPki
) -> None:
    clock = FakeClock()
    with api(tmp_path, clock=clock) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha, minutes=10)
        rid = reserve(engine.env, "create-preparation", body, lease_seconds=-30)
        db = Path(engine.env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
        with contextlib.closing(sqlite3.connect(db)) as conn, conn:  # an earlier owner's / orphan intent
            conn.execute(
                "INSERT INTO blob_intents VALUES (?, ?)", (f"prepared/{rid}.bin", "2026-01-01T00:00:00Z")
            )
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert_http_error(r, "SERVICE_UNAVAILABLE")  # in use: never a 500, never a second resource
        assert rows(engine.env, "SELECT state, resource_id FROM idempotency_keys") == [("reserved", rid)]
        assert count(engine.env, "preparations") == 0
        with contextlib.closing(sqlite3.connect(db)) as conn, conn:  # the E4 orphan cleanup removes it
            conn.execute("DELETE FROM blob_intents WHERE path = ?", (f"prepared/{rid}.bin",))
        clock.advance(400)  # beyond the lease the failed takeover set
        ok = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert ok.status_code == 201, ok.text
        assert ok.json()["preparation_id"] == rid


def test_rev03_response_lost_after_durable_completion_replays_the_same_artifact(
    tmp_path: Path, pki: LabPki
) -> None:
    with api(tmp_path) as engine:
        path, body, _, _ = completed(engine, pki)
        first = engine.post(path, body, {"Idempotency-Key": KEY})
        assert first.status_code == 200, first.text
        target = engine.storage / first.json()["artifact"]["artifact_ref"]
        before = (target.read_bytes(), target.stat().st_mtime_ns, target.stat().st_ino)
        again = engine.post(path, body, {"Idempotency-Key": KEY})  # the client never saw the first answer
        assert again.status_code == 200
        assert again.json() == first.json()
        assert (target.read_bytes(), target.stat().st_mtime_ns, target.stat().st_ino) == before
        assert_http_error(
            engine.post(path, {**body, "attempt_id": str(uuid.uuid4())}, {"Idempotency-Key": KEY}),
            "IDEMPOTENCY_CONFLICT",
        )


def test_rev03_draft_v4_idempotency_table_is_refused_at_startup(tmp_path: Path) -> None:
    env = http_env(tmp_path)
    service(env)
    db = Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
    with contextlib.closing(sqlite3.connect(db)) as conn, conn:
        conn.executescript(
            """
            DROP TABLE idempotency_keys;
            CREATE TABLE idempotency_keys (
              scope TEXT NOT NULL, key_sha256 TEXT NOT NULL, request_sha256 TEXT NOT NULL,
              resource_id TEXT NOT NULL, created_at TEXT NOT NULL, mac_key_id TEXT NOT NULL,
              row_mac BLOB NOT NULL, PRIMARY KEY (scope, key_sha256)) STRICT;
            """
        )
    with pytest.raises(RuntimeError, match="startup failed"), running(env):
        pass
    with pytest.raises(Exception, match="draft schema v4"):
        service(env)


# =============================================================== REV-04: bounded, cancellation-safe run()
def runtime(tmp_path: Path, **extra: str) -> EngineRuntime:
    env = http_env(tmp_path, **extra)
    return EngineRuntime(env)


class Gate:
    """A blocking operation that signals when it runs and finishes only when released."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.release = threading.Event()
        self.finished = False

    def operation(self) -> str:
        self.started.set()
        assert self.release.wait(60)
        self.finished = True
        return "done"


async def wait_started(gate: Gate) -> None:
    assert await asyncio.to_thread(gate.started.wait, 30)


async def expect_unavailable(rt: EngineRuntime) -> None:
    with pytest.raises(ApiError) as caught:
        await rt.run(lambda: "never")
    assert caught.value.code == "SERVICE_UNAVAILABLE"


def test_rev04_native_cancellation_waits_for_the_worker_and_keeps_the_slot(tmp_path: Path) -> None:
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="200")
    gate = Gate()

    async def scenario() -> None:
        task = asyncio.create_task(rt.run(gate.operation))
        await wait_started(gate)
        task.cancel()
        await expect_unavailable(rt)  # the slot is still held by the running worker
        assert not task.done()  # the cancellation is deferred until the worker finishes
        gate.release.set()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert gate.finished  # the operation ran to completion before the cancel surfaced
        assert await rt.run(lambda: "after") == "after"  # slot released now

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


def test_rev04_anyio_cancel_scope_waits_for_the_worker_and_keeps_the_slot(tmp_path: Path) -> None:
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="200")
    gate = Gate()
    exited: list[bool] = []
    box: list[anyio.CancelScope] = []

    async def target() -> None:
        with anyio.CancelScope() as scope:
            box.append(scope)
            await rt.run(gate.operation)
        exited.append(gate.finished)  # the scope exits only after the worker finished

    async def scenario() -> None:
        task = asyncio.create_task(target())
        await wait_started(gate)
        box[0].cancel()
        await expect_unavailable(rt)
        assert not task.done()
        gate.release.set()
        await task
        assert exited == [True]
        assert await rt.run(lambda: "after") == "after"

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


def test_rev04_anyio_deadline_around_a_slow_worker_does_not_spin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    waits = {"n": 0}
    real_wait = asyncio.wait

    async def counting_wait(*a: Any, **kw: Any) -> Any:
        waits["n"] += 1  # one per (re)entry of the wait loop in run(): a spin makes thousands
        return await real_wait(*a, **kw)

    monkeypatch.setattr(asyncio, "wait", counting_wait)
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="200")
    gate = Gate()
    exited: list[tuple[bool, bool]] = []

    async def target() -> None:
        with anyio.move_on_after(0.05) as scope:
            await rt.run(gate.operation)
        exited.append((scope.cancelled_caught, gate.finished))

    async def scenario() -> None:
        task = asyncio.create_task(target())
        await wait_started(gate)
        await asyncio.sleep(0.5)  # the deadline expired 0.45 s ago while the worker still runs
        assert waits["n"] <= 5, f"run() re-entered its wait {waits['n']} times: the loop is spinning"
        assert not task.done()
        await expect_unavailable(rt)  # the slot is held until the worker is done
        gate.release.set()
        await task
        assert [finished for _, finished in exited] == [True]  # the scope exits after the worker
        assert await rt.run(lambda: "after") == "after"

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


def test_rev04_a_cancellation_arriving_when_the_worker_is_done_is_still_raised(tmp_path: Path) -> None:
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1")
    gate = Gate()
    done = threading.Event()

    def operation() -> str:
        result = gate.operation()
        done.set()
        return result

    async def scenario() -> None:
        task = asyncio.create_task(rt.run(operation))
        await wait_started(gate)
        gate.release.set()
        assert done.wait(30)  # synchronous: the loop has not yet seen the worker finish
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert gate.finished
        assert await rt.run(lambda: "after") == "after"

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


def test_rev04_worker_exception_propagates_and_releases_the_slot(tmp_path: Path) -> None:
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="200")

    def boom() -> None:
        raise ValueError("synthetic failure")

    async def scenario() -> None:
        for _ in range(3):  # a leaked slot would turn the second attempt into a 503
            with pytest.raises(ValueError, match="synthetic failure"):
                await rt.run(boom)
        assert await rt.run(lambda: 7) == 7

    try:
        asyncio.run(scenario())
    finally:
        rt.close()


def test_rev04_waiters_are_bounded_and_the_overflow_is_refused_at_once(tmp_path: Path) -> None:
    rt = runtime(
        tmp_path,
        ENGINE_HTTP_MAX_CONCURRENCY="1",
        ENGINE_HTTP_MAX_QUEUE="1",
        ENGINE_HTTP_QUEUE_TIMEOUT_MS="60000",
    )
    gate = Gate()

    async def scenario() -> None:
        running_task = asyncio.create_task(rt.run(gate.operation))
        await wait_started(gate)
        waiter = asyncio.create_task(rt.run(lambda: "waited"))
        for _ in range(50):  # let the waiter register (event-loop turns, not wall time)
            if rt._waiting == 1:  # pyright: ignore[reportPrivateUsage]
                break
            await asyncio.sleep(0)
        assert rt._waiting == 1  # pyright: ignore[reportPrivateUsage]
        # beyond the bound: refused immediately although the queue timeout is a minute
        await expect_unavailable(rt)
        await expect_unavailable(rt)
        assert not waiter.done()
        gate.release.set()
        assert await running_task == "done"
        assert await waiter == "waited"
        assert rt._waiting == 0  # pyright: ignore[reportPrivateUsage]

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


def test_rev04_zero_queue_still_serves_a_free_slot_and_refuses_waiters(tmp_path: Path) -> None:
    rt = runtime(
        tmp_path,
        ENGINE_HTTP_MAX_CONCURRENCY="1",
        ENGINE_HTTP_MAX_QUEUE="0",
        ENGINE_HTTP_QUEUE_TIMEOUT_MS="60000",
    )
    gate = Gate()

    async def scenario() -> None:
        assert await rt.run(lambda: "free slot") == "free slot"
        running_task = asyncio.create_task(rt.run(gate.operation))
        await wait_started(gate)
        await expect_unavailable(rt)
        gate.release.set()
        await running_task

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


def test_rev04_close_waits_for_a_running_operation(tmp_path: Path) -> None:
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1")
    gate = Gate()

    async def scenario() -> None:
        task = asyncio.create_task(rt.run(gate.operation))
        await wait_started(gate)
        closing = asyncio.create_task(asyncio.to_thread(rt.close))
        done, _ = await asyncio.wait({closing}, timeout=0.3)  # bounded negative check
        assert not done, "close() returned while an operation was still running"
        gate.release.set()
        await closing
        assert gate.finished  # close() returned only after the worker finished
        assert await task == "done"

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()


# =============================================================== REV-05: page tree and strict JSON
Shape = Callable[[PdfFileWriter, Any, Callable[[Any], Any], Callable[..., Any]], tuple[list[Any], int]]


def tree_pdf(shape: Shape) -> bytes:
    writer = PdfFileWriter(stream_xrefs=False)
    root_ref = writer.root.raw_get("/Pages")
    root = root_ref.get_object()

    def page(parent: Any) -> Any:
        return writer.add_object(
            generic.DictionaryObject(
                {
                    pdf_name("/Type"): pdf_name("/Page"),
                    pdf_name("/Parent"): parent,
                    pdf_name("/MediaBox"): generic.ArrayObject(
                        [generic.NumberObject(v) for v in (0, 0, 595, 842)]
                    ),
                }
            )
        )

    def node(parent: Any, kids: Callable[[Any], list[Any]], total: int) -> Any:
        d = generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Pages"),
                pdf_name("/Parent"): parent,
                pdf_name("/Count"): generic.NumberObject(total),
            }
        )
        ref = writer.add_object(d)
        d[pdf_name("/Kids")] = generic.ArrayObject(kids(ref))
        return ref

    kids, total = shape(writer, root_ref, page, node)
    root[pdf_name("/Kids")] = generic.ArrayObject(kids)  # pyright: ignore[reportIndexIssue]
    root[pdf_name("/Count")] = generic.NumberObject(total)  # pyright: ignore[reportIndexIssue]
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def many_kids(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    return [p(r) for _ in range(MAX_PDF_PAGES + 1)], 1  # /Count lies: 1


def big_count(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    return [p(r)], MAX_PDF_PAGES + 1  # a small tree declaring too many pages


def count_mismatch(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    return [p(r), p(r)], 5


def cycle(w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]) -> tuple[list[Any], int]:
    return [p(r), r], 1  # the root lists itself among its kids


def too_deep(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    def level(depth: int) -> Callable[[Any], list[Any]]:
        if depth == MAX_PAGE_TREE_DEPTH + 6:
            return lambda ref: [p(ref)]
        return lambda ref: [n(ref, level(depth + 1), 1)]

    return level(0)(r), 1


def shared_page(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    page = p(r)
    return [page, page], 2


def three_levels(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    def leaves(ref: Any) -> list[Any]:
        return [p(ref) for _ in range(5)]

    def middle(ref: Any) -> list[Any]:
        return [n(ref, leaves, 5) for _ in range(2)]

    return [n(r, middle, 10) for _ in range(5)], 50  # 5 x 2 x 5 = 50 pages


def empty_nodes(
    w: PdfFileWriter, r: Any, p: Callable[[Any], Any], n: Callable[..., Any]
) -> tuple[list[Any], int]:
    """No leaf at all (declared 0 = actual 0) but more intermediate nodes than the traversal bound."""
    return [n(r, lambda ref: [], 0) for _ in range(MAX_PAGE_TREE_NODES + 50)], 0  # pyright: ignore[reportUnknownLambdaType]


REFUSED: list[tuple[str, Shape, str]] = [
    ("empty /Pages nodes beyond the node bound", empty_nodes, "too many page tree nodes"),
    ("1001 page kids with /Count 1", many_kids, "too many pages"),
    ("/Count 1001 over a small tree", big_count, "too many pages"),
    ("declared count differs from the tree", count_mismatch, "malformed"),
    ("cycle in /Kids", cycle, "malformed"),
    ("depth beyond the bound", too_deep, "too many page tree nodes"),
    ("a page referenced twice", shared_page, "malformed"),
]


@pytest.mark.parametrize(("name", "shape", "why"), REFUSED, ids=[r[0] for r in REFUSED])
def test_rev05_adversarial_page_trees_are_refused(
    tmp_path: Path, pki: LabPki, name: str, shape: Shape, why: str
) -> None:
    pdf = tree_pdf(shape)
    with pytest.raises(PriorSignatureError, match=why):
        _reader(pdf)
    with api(tmp_path) as engine:
        ref, sha = engine.store(pdf)
        r = engine.post(PREPARATIONS, preparation_body(pki, ref, sha))
        assert_http_error(r, "DOCUMENT_INVALID")
        v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
        # validation refuses as well: a structural limit is 413, a malformed tree 422 or a report
        # that is not 'valid' (never a 'valid' decision and never a 500)
        assert v.status_code in {202, 413, 422}, v.text
        if v.status_code == 202:
            report = engine.get(f"/v1/pdf/validations/{v.json()['validation_id']}").json()
            assert report["decision"] != "valid"
            assert report["signatures"] == []
        else:
            assert_http_error(v, "PAYLOAD_TOO_LARGE" if v.status_code == 413 else "DOCUMENT_INVALID")


def test_rev05_a_normal_multilevel_tree_is_still_accepted(tmp_path: Path, pki: LabPki) -> None:
    pdf = tree_pdf(three_levels)
    assert _reader(pdf) is not None
    with api(tmp_path) as engine:
        ref, sha = engine.store(pdf)
        ok = engine.post(PREPARATIONS, preparation_body(pki, ref, sha))
        assert ok.status_code == 201, ok.text
        v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
        assert v.status_code == 202, v.text


def raw_json(engine: Api, text: str, extra: list[tuple[str, str]] | None = None) -> Any:
    raw = text.encode("utf-8")
    headers = [*engine.auth, ("content-type", "application/json"), ("content-length", str(len(raw)))]
    return engine.raw("POST", PREPARATIONS, headers=[*headers, *(extra or [])], body=raw)


def test_rev05_json_edge_cases_are_422_or_413_never_500(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        good = preparation_body(pki, ref, sha)
        # an escaped lone surrogate (valid JSON text, unencodable string)
        for field in ("storage_ref", "document_version_id", "policy"):
            r = engine.post(PREPARATIONS, {**good, field: "\ud800"})
            assert_http_error(r, "VALIDATION_FAILED")
        assert_http_error(engine.post(PREPARATIONS, {**good, "\ud800": 1}), "VALIDATION_FAILED")
        assert_http_error(engine.post(PREPARATIONS, {**good, "x": ["\udfff"]}), "VALIDATION_FAILED")
        # a number that overflows to infinity, in a known and in an unknown field
        text = json.dumps(good)
        for broken in (text[:-1] + ', "limit": 1e999}', text[:-1] + ', "limit": -1e999}'):
            r = raw_json(engine, broken)
            assert_http_error(r, "VALIDATION_FAILED")
            assert "not strict JSON" in r.text
        assert_http_error(raw_json(engine, text.replace(f'"{good["policy"]}"', "1e999")), "VALIDATION_FAILED")
        # NaN / Infinity literals and a top-level value that is not an object: rejected by the
        # strict reader itself (not left to the schema)
        for literal in ("NaN", "Infinity", "-Infinity"):
            r = raw_json(engine, text[:-1] + f', "limit": {literal}}}')
            assert_http_error(r, "VALIDATION_FAILED")
            assert "not strict JSON" in r.text
        for top in ("[]", '"text"', "1", "null", "true"):
            r = raw_json(engine, top)
            assert_http_error(r, "VALIDATION_FAILED")
            assert "not a JSON object" in r.text
        # duplicate Content-Encoding headers (even two identities)
        r = raw_json(engine, text, [("content-encoding", "identity"), ("content-encoding", "identity")])
        assert_http_error(r, "VALIDATION_FAILED")
        # a Content-Length of 30 digits is a size problem, not a parse crash
        huge = engine.raw(
            "POST",
            PREPARATIONS,
            headers=[*engine.auth, ("content-type", "application/json"), ("content-length", "9" * 30)],
            body=b"{}",
        )
        assert_http_error(huge, "PAYLOAD_TOO_LARGE")
        assert engine.post(PREPARATIONS, good).status_code == 201  # and the plain request still works


# =============================================================== REV-06: readiness and LPA
def private_normative(tmp_path: Path, pki: LabPki) -> dict[str, str]:
    """A private copy of the synthetic bundles (the session copy must never be altered)."""
    built = normative.build(pki, tmp_path / "norm")
    return {k: v for k, v in built.env.items() if k.startswith("ENGINE_")}


def checks(engine: Api) -> dict[str, str]:
    r = engine.raw("GET", "/health/ready")
    return {**r.json()["checks"], "http": str(r.status_code)}


def test_rev06_policy_bundle_altered_or_removed_after_startup_is_not_ready(
    tmp_path: Path, pki: LabPki
) -> None:
    extra = private_normative(tmp_path, pki)
    with api(tmp_path, **extra) as engine:  # pyright: ignore[reportArgumentType]
        assert checks(engine) == {"storage": "ok", "trust_bundle": "ok", "state_store": "ok", "http": "200"}
        folder = Path(extra["ENGINE_POLICY_BUNDLE_DIR"])
        victim = sorted(p for p in folder.rglob("*") if p.is_file())[0]
        original = victim.read_bytes()
        victim.write_bytes(original + b"\x00")
        assert checks(engine) == {
            "storage": "ok",
            "trust_bundle": "failing",
            "state_store": "ok",
            "http": "503",
        }
        victim.write_bytes(original)
        assert checks(engine)["http"] == "200"
        victim.unlink()
        assert checks(engine) == {
            "storage": "ok",
            "trust_bundle": "failing",
            "state_store": "ok",
            "http": "503",
        }
        victim.write_bytes(original)
        folder.rename(folder.with_name("policies-gone"))
        assert checks(engine)["trust_bundle"] == "failing"
        folder.with_name("policies-gone").rename(folder)
        assert checks(engine)["http"] == "200"


def test_rev06_a_different_valid_bundle_in_place_is_not_ready(tmp_path: Path, pki: LabPki) -> None:
    import shutil

    extra = private_normative(tmp_path, pki)
    other = normative.build(pki, tmp_path / "other", lpa_days=90)  # a valid bundle, another manifest
    with api(tmp_path, **extra) as engine:  # pyright: ignore[reportArgumentType]
        assert checks(engine)["http"] == "200"
        for key in ("ENGINE_POLICY_BUNDLE_DIR", "ENGINE_TRUST_BUNDLE_DIR"):
            folder = Path(extra[key])
            if key == "ENGINE_TRUST_BUNDLE_DIR":
                continue  # the trust bundle is identical by construction; policies differ (LPA horizon)
            backup = folder.with_name(folder.name + "-orig")
            folder.rename(backup)
            shutil.copytree(other.env[key], folder)
            assert checks(engine) == {
                "storage": "ok",
                "trust_bundle": "failing",
                "state_store": "ok",
                "http": "503",
            }
            shutil.rmtree(folder)
            backup.rename(folder)
            assert checks(engine)["http"] == "200"


def test_rev06_trust_bundle_altered_or_removed_after_startup_is_not_ready(
    tmp_path: Path, pki: LabPki
) -> None:
    extra = private_normative(tmp_path, pki)
    with api(tmp_path, **extra) as engine:  # pyright: ignore[reportArgumentType]
        assert checks(engine)["http"] == "200"
        folder = Path(extra["ENGINE_TRUST_BUNDLE_DIR"])
        victim = sorted(p for p in folder.rglob("*") if p.is_file())[0]
        original = victim.read_bytes()
        victim.write_bytes(original + b"\x00")
        assert checks(engine) == {
            "storage": "ok",
            "trust_bundle": "failing",
            "state_store": "ok",
            "http": "503",
        }
        victim.write_bytes(original)
        assert checks(engine)["http"] == "200"
        folder.rename(folder.with_name("trust-gone"))
        assert checks(engine)["trust_bundle"] == "failing"
        folder.with_name("trust-gone").rename(folder)
        assert checks(engine)["http"] == "200"


def test_rev06_tampered_key_catalog_or_checkpoint_is_not_ready(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        assert checks(engine)["http"] == "200"
        [(catalog,)] = rows(engine.env, "SELECT value FROM engine_meta WHERE key = 'key_catalog'")
        db = Path(engine.env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
        tampered = (
            catalog[:-2] + ("A" if catalog[-2] != "A" else "B") + catalog[-1]
            if isinstance(catalog, str)
            else None
        )
        assert tampered is not None
        assert tampered != catalog
        with contextlib.closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE engine_meta SET value = ? WHERE key = 'key_catalog'", (tampered,))
        assert checks(engine) == {
            "storage": "ok",
            "trust_bundle": "ok",
            "state_store": "failing",
            "http": "503",
        }
        with contextlib.closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE engine_meta SET value = ? WHERE key = 'key_catalog'", (catalog,))
        assert checks(engine)["http"] == "200"
        assert engine.raw("GET", "/health/live").status_code == 200


def test_rev06_an_expired_accepted_lpa_refuses_generation_but_not_readiness_or_validation(
    tmp_path: Path, pki: LabPki
) -> None:
    clock = FakeClock()
    with api(tmp_path, clock=clock) as engine:
        ref, sha = engine.store(synthetic_pdf())

        def body() -> dict[str, Any]:
            expires = (clock.now() + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return preparation_body(pki, ref, sha, expires_at=expires)

        assert engine.post(PREPARATIONS, body()).status_code == 201
        clock.advance(61 * 86400)  # beyond the LPA nextUpdate (60 days in the synthetic bundle)
        assert checks(engine)["http"] == "200"  # readiness is about pinned artifacts, not freshness
        refused = engine.post(PREPARATIONS, body())
        assert refused.status_code in {422, 503}
        assert refused.json()["code"] in {"UNSUPPORTED_POLICY", "SERVICE_UNAVAILABLE"}
        assert_http_error(refused, refused.json()["code"])
        assert count(engine.env, "preparations") == 1  # no new effect
        v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
        assert v.status_code == 202, v.text
        assert engine.get(f"/v1/pdf/validations/{v.json()['validation_id']}").status_code == 200
        from support.http import b64

        info = engine.post("/v1/certificates/inspect", {"certificate_der_b64": b64(pki.signer.der)})
        assert info.status_code == 200, info.text
        valid = engine.post(
            "/v1/certificates/validate",
            {
                "certificate_der_b64": b64(pki.signer.der),
                "chain_der_b64": [b64(pki.intermediate.der), b64(pki.root.der)],
                "validation_time": clock.now().strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )
        assert valid.status_code == 200, valid.text
        assert engine.get("/v1/policies").status_code == 200


# =============================================================== E9-R2-01: staging race and durability
def test_r2_01_recovery_between_creation_and_first_lock_never_removes_the_live_file(
    tmp_path: Path, umask022: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exporter is suspended right after creating its temporary, before locking it. Recovery
    must wait (staging lock) instead of seeing an unlocked file and unlinking it."""
    import fcntl

    root = tmp_path / "root"
    root.mkdir()
    reached, proceed = threading.Event(), threading.Event()
    real_flock = fcntl.flock
    exporter: list[threading.Thread] = []

    def gated_flock(fd: int, op: int) -> None:
        if (
            threading.current_thread() in exporter
            and op & fcntl.LOCK_EX
            and stat.S_ISREG(os.fstat(fd).st_mode)
            and not reached.is_set()
        ):
            reached.set()  # the temporary exists; its own lock is not taken yet
            assert proceed.wait(60)
        real_flock(fd, op)

    monkeypatch.setattr(fcntl, "flock", gated_flock)
    errors: list[BaseException] = []
    recovered: list[int] = []

    def export() -> None:
        try:
            SharedStorage(root, max_bytes=10**6).export(ARTIFACT, b"in flight")
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    def recover() -> None:
        recovered.append(SharedStorage(root, max_bytes=10**6).recover_staging())

    thread = threading.Thread(target=export)
    exporter.append(thread)
    thread.start()
    recovery = threading.Thread(target=recover)
    try:
        assert reached.wait(30)
        assert len(staged(root)) == 1
        recovery.start()
        recovery.join(0.5)  # bounded negative check: recovery waits for the create-then-lock step
        assert recovery.is_alive(), "recovery ran while a temporary was created but not yet locked"
        assert len(staged(root)) == 1
    finally:
        proceed.set()
        thread.join(60)
        if recovery.ident is not None:
            recovery.join(60)
    assert errors == []
    assert recovered == [0]
    assert (root / ARTIFACT).read_bytes() == b"in flight"
    assert staged(root) == []


EXPORT_DIES_BEFORE_ITS_LOCK = """
import fcntl, os, signal, stat, sys
from pathlib import Path
from signport_engine.api.storage import SharedStorage
real = fcntl.flock
def flock(fd, op):
    if op & fcntl.LOCK_EX and stat.S_ISREG(os.fstat(fd).st_mode):
        os.kill(os.getpid(), signal.SIGKILL)   # created, never locked
    real(fd, op)
fcntl.flock = flock
SharedStorage(Path(sys.argv[1]), max_bytes=10**7).export(sys.argv[2], b"synthetic artifact bytes")
"""


def test_r2_01_exporter_killed_between_creation_and_lock_is_cleaned(tmp_path: Path, umask022: None) -> None:
    root = tmp_path / "root"
    root.mkdir()
    child(tmp_path, EXPORT_DIES_BEFORE_ITS_LOCK, str(root), ARTIFACT)
    assert len(staged(root)) == 1  # the crashed exporter's (still empty) temporary
    assert SharedStorage(root, max_bytes=10**6).recover_staging() == 1
    assert staged(root) == []
    assert not (root / ARTIFACT).exists()


def test_r2_01_locking_failure_fails_closed(
    tmp_path: Path, umask022: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    import fcntl

    root = tmp_path / "root"
    root.mkdir()
    real_flock = fcntl.flock

    def broken(fd: int, op: int) -> None:
        if op & fcntl.LOCK_EX and stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno_nolck(), "no locks available")
        real_flock(fd, op)

    monkeypatch.setattr(fcntl, "flock", broken)
    with pytest.raises(ApiError) as caught:
        SharedStorage(root, max_bytes=10**6).export(ARTIFACT, b"never published")
    assert caught.value.code == "SERVICE_UNAVAILABLE"
    assert staged(root) == []
    assert not (root / ARTIFACT).exists()
    # recovery cannot lock the staging directory: it removes nothing and reports it
    (root / storage_module.STAGING / f"host.1.{'0' * 32}.tmp").write_bytes(b"x")

    def no_dir_lock(fd: int, op: int) -> None:
        raise OSError(errno_nolck(), "no locks available")

    monkeypatch.setattr(fcntl, "flock", no_dir_lock)
    assert SharedStorage(root, max_bytes=10**6).recover_staging() == 0
    assert len(staged(root)) == 1


def errno_nolck() -> int:
    import errno

    return errno.ENOLCK


def fsynced_inodes(monkeypatch: pytest.MonkeyPatch) -> list[tuple[int, int]]:
    seen: list[tuple[int, int]] = []
    real = os.fsync

    def recording(fd: int) -> None:
        info = os.fstat(fd)
        seen.append((info.st_dev, info.st_ino))
        real(fd)

    monkeypatch.setattr(os, "fsync", recording)
    return seen


def inode(path: Path) -> tuple[int, int]:
    info = path.stat()
    return info.st_dev, info.st_ino


def test_r2_01_export_and_identical_replay_are_durable_and_a_conflict_is_never_overwritten(
    tmp_path: Path, umask022: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "root"
    root.mkdir()
    storage = SharedStorage(root, max_bytes=10**6)
    target = root / ARTIFACT
    chain = [root, root / "artifacts", target.parent]
    seen = fsynced_inodes(monkeypatch)
    storage.export(ARTIFACT, b"delivered")
    assert {inode(p) for p in chain} <= set(seen)  # every directory entry on the path
    assert inode(root / storage_module.STAGING) in seen  # the temporary's removal
    # a replay (the crash fell between the link and the directory fsync) re-establishes it
    seen.clear()
    storage.export(ARTIFACT, b"delivered")
    assert {inode(p) for p in chain} <= set(seen)
    assert staged(root) == []
    # a different destination is never overwritten
    before = (target.read_bytes(), target.stat().st_ino)
    with pytest.raises(Exception, match="different file"):
        storage.export(ARTIFACT, b"tampered!")
    assert (target.read_bytes(), target.stat().st_ino) == before
    assert staged(root) == []


# =============================================================== E9-R2-02: unresolved reservations
def old_record(
    env: dict[str, str],
    scope: str,
    body: dict[str, Any],
    *,
    age_seconds: int,
    lease_seconds: int,
    state: str = "reserved",
    key: str = KEY,
) -> IdempotencyRecord:
    """A reservation (or binding) created ``age_seconds`` ago: past the retention when the age
    exceeds ENGINE_IDEMPOTENCY_RETENTION_SECONDS (default and minimum: 1 day / 1 hour)."""
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    record = IdempotencyRecord(
        scope=scope,
        key_sha256=hashlib.sha256(key.encode("ascii")).hexdigest(),
        request_sha256=canonical_sha256({"scope": scope, "body": body}),
        resource_id=uuid7(),
        created_at=now - dt.timedelta(seconds=age_seconds),
        state="reserved",
        lease_until=now + dt.timedelta(seconds=lease_seconds),
    )
    repo = repository(env)
    _, owned = repo.idempotency_reserve(record, valid_after=now - dt.timedelta(days=365))
    assert owned
    if state == "bound":
        repo.idempotency_mark_bound(record)
        record = dataclasses_replace(record, state="bound")
    return record


def dataclasses_replace(record: IdempotencyRecord, **changes: Any) -> IdempotencyRecord:
    import dataclasses

    return dataclasses.replace(record, **changes)


# ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600" below: the smallest supported retention


def test_r2_02_retention_elapsed_while_the_original_is_suspended_never_replaces_its_identity(
    tmp_path: Path, pki: LabPki
) -> None:
    with api(tmp_path, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600") as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        # the original reserved 2 h ago and is still running (its lease is live)
        original = old_record(engine.env, "create-preparation", body, age_seconds=7200, lease_seconds=600)
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert_http_error(r, "SERVICE_UNAVAILABLE")  # in progress, not a fresh operation
        other = {**body, "document_version_id": str(uuid.uuid4())}
        assert_http_error(engine.post(PREPARATIONS, other, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        assert count(engine.env, "preparations") == 0
        assert rows(engine.env, "SELECT state, resource_id FROM idempotency_keys") == [
            ("reserved", original.resource_id)
        ]


def test_r2_02_retry_after_retention_takes_over_with_the_original_resource_identity(
    tmp_path: Path, pki: LabPki
) -> None:
    with api(tmp_path, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600") as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        original = old_record(engine.env, "create-preparation", body, age_seconds=7200, lease_seconds=-30)
        other = {**body, "document_version_id": str(uuid.uuid4())}
        assert_http_error(engine.post(PREPARATIONS, other, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        assert count(engine.env, "preparations") == 0
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert r.status_code == 201, r.text
        assert r.json()["preparation_id"] == original.resource_id
        assert count(engine.env, "preparations") == 1


def test_r2_02_a_failed_takeover_keeps_the_reservation_and_its_identity(tmp_path: Path, pki: LabPki) -> None:
    """After a takeover the earlier owner may still produce the resource under the reserved id:
    the retry's failure must not free the key (a later request would reserve a new id)."""
    with api(tmp_path, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600") as engine:
        ref, _ = engine.store(synthetic_pdf())
        bad = preparation_body(pki, ref, "1" * 64)
        original = old_record(engine.env, "create-preparation", bad, age_seconds=7200, lease_seconds=-30)
        assert_http_error(engine.post(PREPARATIONS, bad, {"Idempotency-Key": KEY}), "DOCUMENT_HASH_MISMATCH")
        assert rows(engine.env, "SELECT state, resource_id FROM idempotency_keys") == [
            ("reserved", original.resource_id)
        ]
        other = {**bad, "document_version_id": str(uuid.uuid4())}
        assert_http_error(engine.post(PREPARATIONS, other, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        assert count(engine.env, "preparations") == 0


def test_r2_02_cleanup_keeps_unresolved_reservations_and_retires_expired_bindings(
    tmp_path: Path, pki: LabPki
) -> None:
    env = http_env(tmp_path, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600")
    svc = service(env)
    body = {"synthetic": "request"}
    unresolved = old_record(
        env, "create-preparation", body, age_seconds=7200, lease_seconds=-30, key="k-unresolved-0001"
    )
    old_record(
        env,
        "create-preparation",
        body,
        age_seconds=7200,
        lease_seconds=-30,
        state="bound",
        key="k-bound-old-00001",
    )
    fresh = old_record(
        env,
        "create-preparation",
        body,
        age_seconds=60,
        lease_seconds=-30,
        state="bound",
        key="k-bound-new-00001",
    )
    stats = svc.cleanup()
    assert stats["idempotency_purged"] == 1
    assert sorted(rows(env, "SELECT state, resource_id FROM idempotency_keys")) == sorted(
        [("reserved", unresolved.resource_id), ("bound", fresh.resource_id)]
    )
    repo = repository(env)
    cutoff = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=3600)
    assert repo.idempotency_get(unresolved.scope, unresolved.key_sha256, valid_after=cutoff) == unresolved


def test_r2_02_an_expired_binding_is_a_new_operation_after_its_retention(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600") as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        old = old_record(
            engine.env, "create-preparation", body, age_seconds=7200, lease_seconds=-30, state="bound"
        )
        repo = repository(engine.env)
        cutoff = dt.datetime.now(dt.UTC) - dt.timedelta(seconds=3600)
        assert repo.idempotency_get(old.scope, old.key_sha256, valid_after=cutoff) is None
        other = {**body, "document_version_id": str(uuid.uuid4())}
        r = engine.post(PREPARATIONS, other, {"Idempotency-Key": KEY})  # retention is documented
        assert r.status_code == 201, r.text
        assert r.json()["preparation_id"] != old.resource_id


def test_r2_02_key_rotation_preserves_unresolved_reservations(tmp_path: Path, pki: LabPki) -> None:
    env = http_env(tmp_path, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600")
    service(env)
    storage = Path(env["ENGINE_STORAGE_DIR"])
    pdf = synthetic_pdf()
    ref = f"documents/{uuid.uuid4()}/original.pdf"
    (storage / ref).parent.mkdir(parents=True)
    (storage / ref).write_bytes(pdf)
    body = preparation_body(pki, ref, hashlib.sha256(pdf).hexdigest())
    original = old_record(env, "create-preparation", body, age_seconds=7200, lease_seconds=-30)
    keyfile = tmp_path / "keys.json"
    keyfile.write_text(
        json.dumps(
            {
                "active_key_id": "k2",
                "keys": {env["ENGINE_STATE_KEY_ID"]: env["ENGINE_STATE_KEY"], "k2": new_key()},
            }
        )
    )
    keyfile.chmod(0o600)
    rotated = {k: v for k, v in env.items() if k not in {"ENGINE_STATE_KEY", "ENGINE_STATE_KEY_ID"}}
    rotated["ENGINE_STATE_KEY_FILE"] = str(keyfile)
    svc = service(rotated)
    svc.rewrap()
    svc.cleanup()
    assert rows(env, "SELECT state, resource_id, mac_key_id FROM idempotency_keys") == [
        ("reserved", original.resource_id, "k2")
    ]
    with running(rotated) as engine:
        r = engine.post(PREPARATIONS, body, {"Idempotency-Key": KEY})
        assert r.status_code == 201, r.text
        assert r.json()["preparation_id"] == original.resource_id


# =============================================================== E9-R2-03: honest shutdown
def test_r2_03_close_never_abandons_a_blocked_worker_nor_releases_its_slot(tmp_path: Path) -> None:
    """The uvicorn graceful timeout does not interrupt threads: close() (lifespan end) waits for
    a blocked worker as long as it runs, and its slot stays held meanwhile. Only an external
    SIGKILL bounds shutdown (the persistent recovery covers it, see the SIGKILL tests above)."""
    rt = runtime(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_MAX_QUEUE="0")
    gate = Gate()

    async def scenario() -> None:
        task = asyncio.create_task(rt.run(gate.operation))
        await wait_started(gate)
        closing = asyncio.create_task(asyncio.to_thread(rt.close))
        done, _ = await asyncio.wait({closing}, timeout=1.0)
        assert not done, "close() returned while a worker was still blocked"
        await expect_unavailable(rt)  # the slot is still held: nothing else is admitted
        assert not gate.finished
        gate.release.set()
        await closing
        assert gate.finished
        assert await task == "done"

    try:
        asyncio.run(scenario())
    finally:
        gate.release.set()
        rt.close()
