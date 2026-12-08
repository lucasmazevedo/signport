# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5b: migration v1 -> v2 on a database produced by the PREVIOUS Engine (E3-E4, ``9dfa036``).

The legacy Engine is extracted from Git and run in a subprocess to build a realistic v1 data
directory: pending, completed and cancelled preparations, a signed artifact, authenticated
event chains, a key rotation (rewrap) and a retired key whose material is no longer configured.
"""

import contextlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from conftest import ENGINE_ROOT, REPO_ROOT, run
from support.engine import INSTANCE_ID, SimulatedCrash, new_key, service
from support.revocation import no_network

from signport_engine.errors import ConfigurationError, EngineError, ErrorCode
from signport_engine.persistence.repository import PreparationStatus
from signport_engine.persistence.sqlite import MIGRATIONS, SqlitePreparationRepository
from signport_engine.validation.checks import Decision
from signport_engine.validation.service import ValidationService
from signport_engine.validation.trust import TrustStore

LATEST = len(MIGRATIONS)  # the latest schema version of this Engine (4 since E9)

LEGACY_COMMIT = "9dfa036a36f4475d71b0dbb30d485d978286eafb"  # P1 E3-E4, last release of schema v1
pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network

_LEGACY_SCRIPT = r"""
import asyncio, base64, json, sys
import signport_engine
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.service import open_engine

mode, env = sys.argv[1], json.loads(sys.argv[2])
assert "/legacy/" in signport_engine.__file__, signport_engine.__file__
if mode == "open":
    try:
        open_engine(env)
        print(json.dumps({"opened": True}))
    except BaseException as exc:
        print(json.dumps({"opened": False, "error": type(exc).__name__}))
    sys.exit(0)
if mode == "stale":  # started BEFORE the migration, then asked to work AFTER it
    from support.pdfs import synthetic_pdf
    from support.pki import build_lab_pki
    pki, pdf = build_lab_pki(), synthetic_pdf()
    svc = open_engine(env)
    print("ready", flush=True)
    sys.stdin.readline()
    try:
        asyncio.run(svc.prepare(pdf, document_version_id="01936f3c-0000-7000-8000-000000000007",
                                expected_document_sha256=sha256_hex(pdf), certificate_der=pki.signer.der,
                                chain_der=pki.chain_der, policy="icpbr-pades-rb"))
        print(json.dumps({"prepared": True}))
    except BaseException as exc:
        code = str(getattr(exc, "code", ""))
        print(json.dumps({"prepared": False, "error": type(exc).__name__, "code": code}))
    sys.exit(0)

from support.pdfs import synthetic_pdf
from support.pki import build_lab_pki
pki, pdf = build_lab_pki(), synthetic_pdf()
DOC, ATTEMPT = "01936f3c-0000-7000-8000-000000000007", "01936f3c-0000-7000-8000-000000000004"

def prepare(svc):
    return asyncio.run(svc.prepare(
        pdf, document_version_id=DOC, expected_document_sha256=sha256_hex(pdf),
        certificate_der=pki.signer.der, chain_der=pki.chain_der, policy="icpbr-pades-rb",
    ))

old = open_engine(dict(env, ENGINE_STATE_KEY_FILE=env["K1_FILE"]))
pending, done, cancelled = prepare(old), prepare(old), prepare(old)
sig = pki.signer.key.sign(base64.b64decode(done.signed_attributes_digest_b64), padding.PKCS1v15(),
                          utils.Prehashed(hashes.SHA256()))
completed = asyncio.run(old.complete(done.record.preparation_id, attempt_id=ATTEMPT, signature=sig,
                                     signature_algorithm="RSA_PKCS1_V1_5",
                                     certificate_sha256=done.record.certificate_sha256)).record
old.cancel(cancelled.record.preparation_id)
rotated = open_engine(dict(env, ENGINE_STATE_KEY_FILE=env["K12_FILE"]))
rotated.rewrap()
rotated.retire_key("k1")
late = prepare(rotated)
print(json.dumps({
    "pending": pending.record.preparation_id, "late": late.record.preparation_id,
    "completed": completed.preparation_id, "cancelled": cancelled.record.preparation_id,
    "artifact_ref": completed.artifact_ref, "artifact_sha256": completed.artifact_sha256,
    "root_der": base64.b64encode(pki.root.der).decode(),
}))
"""


def _legacy_source(tmp: Path) -> Path:
    present = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "cat-file", "-e", f"{LEGACY_COMMIT}^{{commit}}"], capture_output=True
    )
    if present.returncode != 0:
        if os.environ.get("SIGNPORT_REQUIRE_LEGACY_ENGINE") == "1":
            pytest.fail(f"legacy Engine commit {LEGACY_COMMIT} is not available (fetch full history)")
        pytest.skip("legacy Engine commit not available in this clone")
    archive = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "archive", "--format=tar", LEGACY_COMMIT, "apps/engine/src"],
        capture_output=True,
        check=True,
    ).stdout
    target = tmp / "legacy"
    target.mkdir()
    archive_path = tmp / "legacy.tar"
    archive_path.write_bytes(archive)
    with tarfile.open(archive_path) as tar:
        tar.extractall(target, filter="data")
    return target / "apps" / "engine" / "src"


def _run_legacy(src: Path, mode: str, env: dict[str, str]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, "-c", _LEGACY_SCRIPT, mode, json.dumps(env)],
        env={**os.environ, "PYTHONPATH": os.pathsep.join([str(src), str(ENGINE_ROOT / "tests")])},
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return json.loads(proc.stdout.strip().splitlines()[-1])


def _keyfile(path: Path, active: str, keys: dict[str, str]) -> str:
    path.write_text(json.dumps({"active_key_id": active, "keys": keys}))
    path.chmod(0o600)
    return str(path)


@pytest.fixture(scope="module")
def legacy(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    tmp = tmp_path_factory.mktemp("legacy-engine")
    src = _legacy_source(tmp)
    k1, k2 = new_key(), new_key()
    keys = tmp / "keys"
    keys.mkdir()
    env = {
        "ENGINE_DATA_DIR": str(tmp / "data"),
        "ENGINE_INSTANCE_ID": INSTANCE_ID,
        "K1_FILE": _keyfile(keys / "k1.json", "k1", {"k1": k1}),
        "K12_FILE": _keyfile(keys / "k12.json", "k2", {"k1": k1, "k2": k2}),
    }
    out = _run_legacy(src, "build", env)
    return {"src": src, "data": tmp / "data", "k2": k2, "keys": keys, "out": out}


@pytest.fixture
def copy(legacy: dict[str, Any], tmp_path: Path) -> dict[str, str]:
    """A private copy of the legacy data directory, opened with only k2 (k1 is retired)."""
    data = tmp_path / "data"
    shutil.copytree(legacy["data"], data)
    keys = tmp_path / "keys"
    keys.mkdir()
    return {
        "ENGINE_DATA_DIR": str(data),
        "ENGINE_INSTANCE_ID": INSTANCE_ID,
        "ENGINE_STATE_KEY_FILE": _keyfile(keys / "k2.json", "k2", {"k2": legacy["k2"]}),
    }


@contextlib.contextmanager
def db(env: dict[str, str]) -> Generator[sqlite3.Connection]:
    conn = sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")
    try:
        yield conn
    finally:
        conn.close()


def snapshot(env: dict[str, str]) -> dict[str, Any]:
    with db(env) as conn:

        def q(sql: str) -> list[Any]:
            return sorted(conn.execute(sql).fetchall())

        catalog = json.loads(
            conn.execute("SELECT value FROM engine_meta WHERE key = 'key_catalog'").fetchone()[0]
        )
        return {
            "version": conn.execute("SELECT max(version) FROM schema_migrations").fetchone()[0],
            "preparations": q("SELECT * FROM preparations"),
            "events": q("SELECT * FROM preparation_events"),
            "registry": q("SELECT * FROM key_registry"),
            "counters": q("SELECT * FROM nonce_counters"),
            "catalog": catalog["doc"],
        }


def test_legacy_database_is_v1(copy: dict[str, str]) -> None:
    before = snapshot(copy)
    assert before["version"] == 1
    assert before["catalog"]["v"] == 1
    assert {r[0]: r[3] is not None for r in before["registry"]} == {"k1": True, "k2": False}  # k1 retired
    assert len(before["preparations"]) == 4
    assert len(before["events"]) >= 7


def test_migration_preserves_every_e3_e4_guarantee(
    copy: dict[str, str], legacy: dict[str, Any], tmp_path: Path
) -> None:
    before = snapshot(copy)
    engine = service(copy)  # migration v2 runs here, under the exclusive maintenance lock
    after = snapshot(copy)
    # v2 (E5b), v3 (E7b.2 publication authorizations) and v4 (E9 idempotency keys) together
    assert after["version"] == LATEST
    assert after["preparations"] == before["preparations"]  # rows and their MACs untouched
    assert after["events"] == before["events"]  # authenticated chains untouched
    assert after["registry"] == before["registry"]  # history (retired k1) untouched
    assert set(before["counters"]) <= set(after["counters"])  # existing counters never reset or rewound
    added = set(after["counters"]) - set(before["counters"])
    assert [(r[0], r[1], r[2]) for r in added] == [("k2", "validation-report", 0)]  # only configured keys
    assert after["catalog"]["v"] == 4  # current format (2 at E5b, 3 at E7b.1, 4 with the R02 checkpoint)
    assert after["catalog"]["g"] == before["catalog"]["g"] + 1  # running processes must restart
    assert after["catalog"]["i"] == before["catalog"]["i"] == INSTANCE_ID
    state = engine.repository.registry_state()
    assert state.keys["k1"] is not None
    assert state.active_key_id == "k2"
    out = legacy["out"]
    for pid in (out["pending"], out["late"], out["completed"], out["cancelled"]):
        engine.get(pid)  # MACs and event chains verify
    assert engine.get(out["completed"]).record.status is PreparationStatus.COMPLETED
    assert engine.get(out["cancelled"]).record.status is PreparationStatus.CANCELLED
    signed = engine.read_artifact(out["completed"])
    assert engine.cancel(out["pending"]).status is PreparationStatus.CANCELLED
    import base64
    import hashlib

    assert hashlib.sha256(signed).hexdigest() == out["artifact_sha256"]
    root = base64.b64decode(out["root_der"])
    trust = _trust_for(tmp_path, root)
    report = run(
        ValidationService(engine, trust).validate_artifact(
            out["artifact_ref"], expected_sha256=out["artifact_sha256"]
        )
    )
    assert report.decision is Decision.INDETERMINATE  # no revocation evidence supplied: never valid
    assert service(copy).repository.registry_state().generation == after["catalog"]["g"]  # idempotent


def _trust_for(tmp_path: Path, root_der: bytes) -> TrustStore:
    import hashlib

    from signport_engine.validation.trust import load_trust_bundle

    directory = tmp_path / "trust"
    directory.mkdir()
    (directory / "root-1.der").write_bytes(root_der)
    manifest = json.dumps(
        {
            "format": 1,
            "bundle_id": "synthetic-test",
            "version": "legacy-1",
            "certificates": [{"file": "root-1.der", "sha256": hashlib.sha256(root_der).hexdigest()}],
        }
    ).encode()
    (directory / "manifest.json").write_bytes(manifest)
    return load_trust_bundle(directory, expected_manifest_sha256=hashlib.sha256(manifest).hexdigest())


def test_previous_engine_refuses_a_migrated_database(copy: dict[str, str], legacy: dict[str, Any]) -> None:
    service(copy)
    result = _run_legacy(legacy["src"], "open", copy)
    # the E3-E4 Engine has no schema-version check: it refuses the unknown catalog label (format 4)
    assert result == {"opened": False, "error": "StateIntegrityError"}


def test_newer_schema_is_refused(copy: dict[str, str]) -> None:
    service(copy)
    with db(copy) as conn:
        conn.execute("INSERT INTO schema_migrations VALUES (?, '2030-01-01T00:00:00Z')", (LATEST + 1,))
        conn.commit()
    with pytest.raises(ConfigurationError, match="newer than this Engine"):
        service(copy)


@pytest.mark.parametrize("failure", ["crash", "error"])
def test_failure_while_updating_the_catalog_rolls_back_everything(
    copy: dict[str, str], legacy: dict[str, Any], monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    """The catalog upgrade runs in the SAME transaction as the DDL: a crash (before the commit)
    or an error while writing the catalog leaves the v1 schema and catalog untouched, which the
    previous Engine may legitimately keep using."""
    before = snapshot(copy)

    def broken(*_a: object, **_k: object) -> None:
        raise SimulatedCrash("catalog") if failure == "crash" else RuntimeError("catalog write failed")

    with monkeypatch.context() as m:
        m.setattr(SqlitePreparationRepository, "_write_catalog", broken)
        with pytest.raises((SimulatedCrash, RuntimeError)):
            service(copy)
    assert snapshot(copy) == before
    with db(copy) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name = 'validations'").fetchone() is None
    assert _run_legacy(legacy["src"], "open", copy) == {"opened": True}  # still a valid v1 database
    service(copy)
    after = snapshot(copy)
    assert (after["version"], after["catalog"]["v"]) == (LATEST, 4)


def test_crash_after_the_commit_leaves_a_complete_v2(
    copy: dict[str, str], legacy: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    before = snapshot(copy)

    def crash(*_a: object, **_k: object) -> bool:
        raise SimulatedCrash("after commit")

    with monkeypatch.context() as m:  # the migration committed; the process dies right after
        m.setattr(SqlitePreparationRepository, "verify_key_registry", crash)
        with pytest.raises(SimulatedCrash):
            service(copy)
    mid = snapshot(copy)
    assert (mid["version"], mid["catalog"]["v"]) == (LATEST, 4)
    assert mid["catalog"]["g"] == before["catalog"]["g"] + 1
    assert mid["preparations"] == before["preparations"]
    assert set(before["counters"]) < set(mid["counters"])
    assert _run_legacy(legacy["src"], "open", copy) == {"opened": False, "error": "StateIntegrityError"}
    service(copy)
    assert snapshot(copy) == mid  # nothing left to do, nothing redone


def test_previous_engine_already_running_cannot_operate_after_migration(
    copy: dict[str, str], legacy: dict[str, Any]
) -> None:
    proc = subprocess.Popen(
        [sys.executable, "-c", _LEGACY_SCRIPT, "stale", json.dumps(copy)],
        env={**os.environ, "PYTHONPATH": os.pathsep.join([str(legacy["src"]), str(ENGINE_ROOT / "tests")])},
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        assert proc.stdin is not None
        assert proc.stdout.readline().strip() == "ready"  # the previous Engine is up on schema v1
        service(copy)  # migration v2 while it is running (it holds no lock while idle)
        proc.stdin.write("go\n")
        proc.stdin.flush()
        out, err = proc.communicate(timeout=300)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    result = json.loads(out.strip().splitlines()[-1])
    assert result["prepared"] is False, err[-2000:]
    assert (result["error"], result["code"]) == ("EngineError", "INTERNAL_ERROR")  # catalog unverifiable
    with db(copy) as conn:
        assert conn.execute("SELECT count(*) FROM preparations").fetchone()[0] == 4  # nothing written


def test_failed_migration_transaction_leaves_schema_v1(
    copy: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    import signport_engine.persistence.sqlite as sqlite_module

    before = snapshot(copy)
    broken = (*sqlite_module.MIGRATIONS[:1], "CREATE TABLE validations (x TEXT) STRICT; THIS IS NOT SQL")
    with monkeypatch.context() as m:
        m.setattr(sqlite_module, "MIGRATIONS", broken)
        with pytest.raises(EngineError) as err:
            service(copy)
        assert err.value.code in (ErrorCode.SERVICE_UNAVAILABLE, ErrorCode.INTERNAL_ERROR)
    mid = snapshot(copy)
    assert mid == before  # rolled back as a whole: no partial table, version still 1
    with db(copy) as conn:
        assert conn.execute("SELECT name FROM sqlite_master WHERE name = 'validations'").fetchone() is None
    service(copy)
    assert snapshot(copy)["version"] == LATEST


def test_migration_never_runs_while_the_maintenance_lock_is_shared(copy: dict[str, str]) -> None:
    """A process in the middle of a normal operation holds the shared lock: the migration
    (exclusive) must wait and, past the bounded wait, refuse without touching the schema."""
    from signport_engine.locking import MaintenanceLock

    held = MaintenanceLock(Path(copy["ENGINE_DATA_DIR"]), timeout_seconds=1)
    with held.shared():
        with pytest.raises(EngineError) as err:
            service(copy | {"ENGINE_LOCK_TIMEOUT_MS": "200"})
        assert err.value.code is ErrorCode.SERVICE_UNAVAILABLE
        assert snapshot(copy)["version"] == 1
    service(copy)
    assert snapshot(copy)["version"] == LATEST
