# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9 hardening regressions: ECMA patterns, maintenance lock, key freshness, provisioning,
storage errors and export cleanup, client disconnects."""

import contextlib
import datetime as dt
import json
import logging
import os
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest
from support.engine import FakeClock, new_key, service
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

from signport_engine.api import storage as storage_module
from signport_engine.config import EngineSettings
from signport_engine.locking import MaintenanceLock


def prep_for(engine: Api, pki: LabPki, **kw: Any) -> dict[str, Any]:
    ref, sha = engine.store(synthetic_pdf())
    r = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha, **kw))
    assert r.status_code == 201, r.text
    return r.json()  # type: ignore[no-any-return]


# ---------------------------------------------------------------- ECMA patterns: no trailing newline
def test_trailing_newline_in_identifiers_is_422_not_500(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        good = preparation_body(pki, ref, sha)
        for field, value in (
            ("document_version_id", good["document_version_id"] + "\n"),
            ("document_sha256", sha + "\n"),
            ("storage_ref", ref + "\n"),
        ):
            r = engine.post("/v1/pdf/preparations", {**good, field: value})
            assert_http_error(r, "VALIDATION_FAILED")
        prep = prep_for(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        done = completion_body(pki, prep)
        for field in ("attempt_id", "certificate_sha256"):
            assert_http_error(engine.post(path, {**done, field: done[field] + "\n"}), "VALIDATION_FAILED")
        assert_http_error(
            engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha + "\n"}),
            "VALIDATION_FAILED",
        )
        assert_http_error(
            engine.post(
                "/v1/pdf/validations",
                {"artifact_ref": ref, "expected_sha256": sha, "expected_certificate_sha256": sha + "\n"},
            ),
            "VALIDATION_FAILED",
        )
        for suffix in ("\n", "%0A"):
            assert_http_error(
                engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}{suffix}"), "VALIDATION_FAILED"
            )
            assert_http_error(engine.get(f"/v1/pdf/validations/{uuid.uuid4()}{suffix}"), "VALIDATION_FAILED")
        r = engine.get("/v1/policies", {"X-Correlation-Id": str(uuid.uuid4()) + "\n"})
        assert_http_error(r, "VALIDATION_FAILED")
        assert engine.post(path, done).status_code == 200  # untouched by the refusals


# ---------------------------------------------------------------- maintenance lock and retention
def test_idempotent_requests_respect_the_maintenance_lock(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path, ENGINE_LOCK_TIMEOUT_MS="200") as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        lock = MaintenanceLock(Path(engine.env["ENGINE_DATA_DIR"]), timeout_seconds=1)
        with lock.exclusive():
            r = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "k" * 20})
            assert_http_error(r, "SERVICE_UNAVAILABLE")
            assert r.json()["retryable"] is True
        ok = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "k" * 20})
        assert ok.status_code == 201
        with lock.exclusive():  # a replay (binding lookup only) is guarded as well
            r = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "k" * 20})
            assert_http_error(r, "SERVICE_UNAVAILABLE")
        assert engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "k" * 20}).json() == ok.json()


def test_idempotency_reservation_is_guarded_by_the_maintenance_lock(tmp_path: Path, pki: LabPki) -> None:
    """E9-REV-03: the key is reserved BEFORE any effect and that write is under the shared
    lock: with maintenance holding the lock at reservation time there is no effect at all."""
    with api(tmp_path, ENGINE_LOCK_TIMEOUT_MS="200") as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        lock = MaintenanceLock(Path(engine.env["ENGINE_DATA_DIR"]), timeout_seconds=1)
        with lock.exclusive():
            r = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "b" * 20})
            assert_http_error(r, "SERVICE_UNAVAILABLE")
        db = Path(engine.env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
        with contextlib.closing(sqlite3.connect(db)) as conn:
            assert conn.execute("SELECT count(*) FROM idempotency_keys").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM preparations").fetchone()[0] == 0
        assert engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "b" * 20}).status_code == 201


def test_idempotency_bind_is_guarded_by_the_maintenance_lock(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Maintenance that starts between the effect and the bind write blocks the write (503);
    the reservation stays, and the retry reconciles the SAME preparation (no second effect)."""
    from signport_engine.service import PreparationService

    with api(tmp_path, ENGINE_LOCK_TIMEOUT_MS="200") as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        lock = MaintenanceLock(Path(engine.env["ENGINE_DATA_DIR"]), timeout_seconds=1)
        held = lock.exclusive()
        entered = {"n": 0}
        original = PreparationService.prepare

        async def prepare_then_maintenance(self: PreparationService, *a: Any, **kw: Any) -> Any:
            result = await original(self, *a, **kw)  # the preparation is durable...
            held.__enter__()  # ...and maintenance starts before the binding write
            entered["n"] += 1
            return result

        monkeypatch.setattr(PreparationService, "prepare", prepare_then_maintenance)
        try:
            r = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "b" * 20})
            assert_http_error(r, "SERVICE_UNAVAILABLE")
        finally:
            if entered["n"]:
                held.__exit__(None, None, None)
        monkeypatch.undo()
        assert entered["n"] == 1
        db = Path(engine.env["ENGINE_DATA_DIR"]) / "engine.sqlite3"
        with contextlib.closing(sqlite3.connect(db)) as conn:
            assert conn.execute("SELECT state FROM idempotency_keys").fetchall() == [("reserved",)]
            assert conn.execute("SELECT count(*) FROM preparations").fetchone()[0] == 1
        retry = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": "b" * 20})
        assert retry.status_code == 201, retry.text
        with contextlib.closing(sqlite3.connect(db)) as conn:
            assert conn.execute("SELECT state FROM idempotency_keys").fetchall() == [("bound",)]
            assert conn.execute("SELECT count(*) FROM preparations").fetchone()[0] == 1


@pytest.mark.parametrize(
    "window",
    [
        None,
        (),
        (dt.datetime.now(dt.UTC),),
        [dt.datetime.now(dt.UTC)] * 2,
        (dt.datetime.now(dt.UTC),) * 3,
        {"a": 1, "b": 2},
        "ab",
    ],
)
def test_decision_window_structure_is_a_type_error(window: object) -> None:
    from signport_engine.persistence.sqlite import _check_window  # pyright: ignore[reportPrivateUsage]

    with pytest.raises(TypeError):
        _check_window(window)
    naive = dt.datetime(2026, 1, 1)
    with pytest.raises(TypeError):
        _check_window((naive, "x"))
    with pytest.raises(ValueError, match="timezone-aware"):
        _check_window((naive, dt.datetime.now(dt.UTC)))
    _check_window((dt.datetime.now(dt.UTC),) * 2)  # empty is well formed (a temporal refusal later)


def test_expired_bindings_are_new_operations(tmp_path: Path, pki: LabPki) -> None:
    clock = FakeClock()
    with api(tmp_path, clock=clock, ENGINE_IDEMPOTENCY_RETENTION_SECONDS="3600") as engine:
        ref, sha = engine.store(synthetic_pdf())

        def body(**kw: Any) -> dict[str, Any]:
            expires = (clock.now() + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return preparation_body(pki, ref, sha, expires_at=expires, **kw)

        key = {"Idempotency-Key": "retention-key-000001"}
        first = engine.post("/v1/pdf/preparations", body(), key)
        assert first.status_code == 201
        clock.advance(3599)
        within = engine.post(
            "/v1/pdf/preparations", {**body(), "document_version_id": str(uuid.uuid4())}, key
        )
        assert_http_error(within, "IDEMPOTENCY_CONFLICT")
        clock.advance(2)  # now older than the retention
        fresh = engine.post("/v1/pdf/preparations", {**body(), "document_version_id": str(uuid.uuid4())}, key)
        assert fresh.status_code == 201, fresh.text
        assert fresh.json()["preparation_id"] != first.json()["preparation_id"]
        # the rebound key replays the new resource
        again = engine.post(
            "/v1/pdf/preparations",
            {**body(), "document_version_id": fresh.json()["document_version_id"]},
            key,
        )
        assert again.status_code == 201
        assert again.json()["preparation_id"] == fresh.json()["preparation_id"]


# ---------------------------------------------------------------- readiness vs another keyring
def test_readiness_fails_when_another_process_rotated_the_keys(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        assert engine.raw("GET", "/health/ready").status_code == 200
        old_id, old_key = engine.env["ENGINE_STATE_KEY_ID"], engine.env["ENGINE_STATE_KEY"]
        keyfile = tmp_path / "keys.json"
        keyfile.write_text(json.dumps({"active_key_id": "k2", "keys": {old_id: old_key, "k2": new_key()}}))
        rotated = {
            k: v for k, v in engine.env.items() if k not in {"ENGINE_STATE_KEY", "ENGINE_STATE_KEY_ID"}
        }
        rotated["ENGINE_STATE_KEY_FILE"] = str(keyfile)
        keyfile.chmod(0o600)
        service(rotated)  # the operator's process syncs the new active key into the catalog
        r = engine.raw("GET", "/health/ready")
        assert r.status_code == 503
        assert r.json()["checks"] == {"storage": "ok", "trust_bundle": "ok", "state_store": "failing"}
        assert engine.raw("GET", "/health/live").status_code == 200


# ---------------------------------------------------------------- provisioning
def unprovisioned(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = http_env(tmp_path, **extra)
    for name in ("ENGINE_POLICY_BUNDLE_DIR", "ENGINE_POLICY_BUNDLE_SHA256"):
        env.pop(name, None)
    return env


def test_without_a_policy_bundle_nothing_is_announced(tmp_path: Path, pki: LabPki) -> None:
    with running(unprovisioned(tmp_path)) as engine:
        assert engine.get("/v1/policies").json() == {"policies": []}
        assert engine.get("/v1/capabilities").json()["policies"] == []
        ref, sha = engine.store(synthetic_pdf())
        r = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha))
        assert r.status_code in {422, 503}
        assert r.json()["code"] in {
            "UNSUPPORTED_POLICY",
            "SERVICE_UNAVAILABLE",
        }


def test_production_refuses_to_start_without_the_policy_bundle(tmp_path: Path) -> None:
    env = unprovisioned(tmp_path, ENGINE_PROFILE="production", ENGINE_TRUSTED_PROXIES="10.0.0.1")
    with pytest.raises(RuntimeError, match="startup failed"), running(env):
        pass
    with running(
        http_env(tmp_path / "ok", ENGINE_PROFILE="production", ENGINE_TRUSTED_PROXIES="10.0.0.1")
        if (tmp_path / "ok").mkdir() is None
        else {}
    ) as engine:
        assert engine.raw("GET", "/v1/policies", headers=engine.auth, scheme="https").status_code == 200


def test_storage_and_data_directories_must_be_disjoint(tmp_path: Path) -> None:
    from signport_engine.api.config import HttpSettings
    from signport_engine.errors import ConfigurationError

    env = http_env(tmp_path)
    data = Path(env["ENGINE_DATA_DIR"])
    data.mkdir(exist_ok=True)
    inner = data / "shared"
    inner.mkdir()
    with pytest.raises(ConfigurationError, match="disjoint"):
        HttpSettings.from_env({**env, "ENGINE_STORAGE_DIR": str(inner)})  # storage inside data
    outer = tmp_path / "outer"
    (outer / "engine-data").mkdir(parents=True)
    with pytest.raises(ConfigurationError, match="disjoint"):
        HttpSettings.from_env(
            {**env, "ENGINE_STORAGE_DIR": str(outer), "ENGINE_DATA_DIR": str(outer / "engine-data")}
        )
    link = tmp_path / "alias-inner"
    link.symlink_to(inner)
    with pytest.raises(ConfigurationError, match="disjoint"):
        HttpSettings.from_env({**env, "ENGINE_STORAGE_DIR": str(link)})
    HttpSettings.from_env(env)  # siblings are fine


# ---------------------------------------------------------------- storage errors
def test_permission_errors_are_503_and_long_names_are_422(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        body = preparation_body(pki, *engine.store(synthetic_pdf()))
        locked, sha = engine.store(synthetic_pdf(), "locked.pdf")
        os.chmod(engine.storage / locked, 0o000)
        try:
            assert_http_error(
                engine.post("/v1/pdf/preparations", {**body, "storage_ref": locked, "document_sha256": sha}),
                "SERVICE_UNAVAILABLE",
            )
            assert_http_error(
                engine.post("/v1/pdf/validations", {"artifact_ref": locked, "expected_sha256": sha}),
                "SERVICE_UNAVAILABLE",
            )
        finally:
            os.chmod(engine.storage / locked, 0o640)
        (engine.storage / "noaccess").mkdir()
        (engine.storage / "noaccess" / "x.pdf").write_bytes(b"x")
        os.chmod(engine.storage / "noaccess", 0o000)
        try:
            assert_http_error(
                engine.post("/v1/pdf/preparations", {**body, "storage_ref": "noaccess/x.pdf"}),
                "SERVICE_UNAVAILABLE",
            )
        finally:
            os.chmod(engine.storage / "noaccess", 0o750)  # noqa: S103
        assert_http_error(
            engine.post("/v1/pdf/preparations", {**body, "storage_ref": "a" * 300}), "STORAGE_REF_INVALID"
        )
        assert_http_error(
            engine.post("/v1/pdf/preparations", {**body, "storage_ref": "d/" + "a" * 300 + ".pdf"}),
            "STORAGE_REF_INVALID",
        )


def leftovers(folder: Path) -> list[str]:
    return sorted(p.name for p in folder.iterdir() if p.name.startswith(".tmp-"))


def test_export_never_blocks_on_a_planted_fifo_and_leaves_no_temp(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        prep = prep_for(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        body = completion_body(pki, prep)
        first = engine.post(path, body)
        assert first.status_code == 200
        artifact = engine.storage / first.json()["artifact"]["artifact_ref"]
        good = artifact.read_bytes()
        for plant in ("fifo", "other-bytes", "symlink", "dir"):
            if artifact.is_symlink() or artifact.exists():
                artifact.unlink()
            if plant == "fifo":
                os.mkfifo(artifact)
            elif plant == "other-bytes":
                artifact.write_bytes(b"x" * len(good))
            elif plant == "symlink":
                artifact.symlink_to(tmp_path / "elsewhere")
            else:
                artifact.mkdir()
            out: list[Any] = []
            worker = threading.Thread(target=lambda out=out: out.append(engine.post(path, body)), daemon=True)  # pyright: ignore[reportUnknownLambdaType]
            worker.start()
            worker.join(30)
            assert not worker.is_alive(), f"export blocked on {plant}"
            r = out[0]
            assert r.status_code in {500, 503}, (plant, r.text)
            assert r.json()["code"] in {"INTERNAL_ERROR", "SERVICE_UNAVAILABLE"}
            assert leftovers(artifact.parent) == [], plant
            if artifact.is_dir() and not artifact.is_symlink():
                artifact.rmdir()
        assert engine.post(path, body).status_code == 200  # the honest retry repairs the delivery
        assert artifact.read_bytes() == good
        assert leftovers(artifact.parent) == []


def test_write_fault_during_export_is_503_without_temp_and_retry_repairs(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path) as engine:
        prep = prep_for(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        body = completion_body(pki, prep)
        real_write = os.write
        fired: list[int] = []

        def faulty(fd: int, data: Any) -> int:
            if not fired and threading.current_thread() is not threading.main_thread() and len(data) > 1000:
                fired.append(fd)
                raise OSError(28, "No space left on device (injected)")
            return real_write(fd, data)

        monkeypatch.setattr(storage_module.os, "write", faulty)
        r = engine.post(path, body)
        monkeypatch.undo()
        assert fired
        assert r.status_code == 503
        assert_http_error(r, "SERVICE_UNAVAILABLE")
        folder = engine.storage / "artifacts" / prep["preparation_id"]
        assert leftovers(folder) == []
        assert [p.name for p in folder.iterdir()] == []
        ok = engine.post(path, body)
        assert ok.status_code == 200
        assert (engine.storage / ok.json()["artifact"]["artifact_ref"]).is_file()


def and_status(r: Any) -> int:
    return int(r.status_code)


# ---------------------------------------------------------------- client disconnects
def test_client_disconnect_while_reading_is_not_an_internal_error(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with api(tmp_path) as engine:
        engine.raw(
            "POST",
            "/v1/pdf/preparations",
            headers=[*engine.auth, ("content-type", "application/json"), ("content-length", "1000")],
            body=[b'{"policy": '],
            incomplete_body=True,
            disconnect_after_body=True,
        )
        assert engine.get("/v1/capabilities").status_code == 200  # still serving
    assert not [r for r in caplog.records if r.levelno >= logging.ERROR], [
        r.getMessage() for r in caplog.records
    ]
    assert EngineSettings  # imported for the settings type used by sibling tests
