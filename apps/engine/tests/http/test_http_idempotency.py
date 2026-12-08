# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9: Idempotency-Key bindings (persistent, authenticated, request-bound) and retry semantics."""

import contextlib
import hashlib
import json
import sqlite3
import threading
import uuid
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from support.http import (
    Api,
    api,
    assert_http_error,
    b64,
    completion_body,
    http_env,
    preparation_body,
    running,
    uncached_readiness,  # noqa: F401  # pyright: ignore[reportUnusedImport]
)
from support.pdfs import synthetic_pdf
from support.pki import LabPki
from support.reports import assert_p0, p0_registry

from signport_engine.persistence.sqlite import SqlitePreparationRepository

KEY = "idem-key-0000000001"


@contextlib.contextmanager
def db(engine: Api) -> Generator[sqlite3.Connection]:
    conn = sqlite3.connect(Path(engine.env["ENGINE_DATA_DIR"]) / "engine.sqlite3", timeout=10)
    try:
        with conn:  # commit
            yield conn
    finally:
        conn.close()


def counts(engine: Api, table: str, where: str = "1") -> int:
    with db(engine) as conn:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}").fetchone()[0])  # noqa: S608


def prepare(engine: Api, pki: LabPki, key: str | None = None, **changes: Any) -> Any:
    ref, sha = engine.store(synthetic_pdf())
    body = preparation_body(pki, ref, sha, **changes)
    return body, engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": key} if key else None)


# ---------------------------------------------------------------- key format
def test_invalid_idempotency_keys_are_422_on_all_three_posts(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        done = completion_body(
            pki, {"signed_attributes_digest_b64": b64(b"\0" * 32), "certificate_sha256": "0" * 64}
        )
        targets = [
            ("/v1/pdf/preparations", body),
            (f"/v1/pdf/preparations/{uuid.uuid4()}/complete", done),
            ("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha}),
        ]
        for path, payload in targets:
            raw = json.dumps(payload).encode()
            base = [*engine.auth, ("content-type", "application/json"), ("content-length", str(len(raw)))]
            for bad in (
                "short",
                "a" * 15,
                "a" * 129,
                "bad key with spaces",
                "key/with/slash12345",
                "chave-ção-123456789",
                "key;DROP TABLE x;--",
                "",
                "a" * 16 + "\n",
                "\t" + "a" * 16,
            ):
                r = engine.raw("POST", path, headers=[*base, ("idempotency-key", bad)], body=raw)
                error = assert_http_error(r, "VALIDATION_FAILED")
                assert error["details"] == [{"pointer": "/headers/idempotency-key", "reason": "invalid"}]
                assert bad.strip() == "" or bad not in r.text
            twice = engine.raw(
                "POST", path, headers=[*base, ("idempotency-key", KEY), ("idempotency-key", KEY)], body=raw
            )
            assert_http_error(twice, "VALIDATION_FAILED")
        for good in ("a" * 16, "A" * 128, "0123456789-_abcdefXYZ"):
            r = engine.post(
                "/v1/pdf/validations",
                {"artifact_ref": ref, "expected_sha256": sha},
                {"Idempotency-Key": good},
            )
            assert r.status_code == 202, good
        assert counts(engine, "preparations") == 0  # nothing ran for a refused key


# ---------------------------------------------------------------- preparations
def test_same_key_and_body_replays_the_same_preparation(tmp_path: Path, pki: LabPki) -> None:
    registry = p0_registry()
    with api(tmp_path) as engine:
        body, first = prepare(engine, pki, KEY)
        assert first.status_code == 201
        again = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY})
        assert again.status_code == 201
        assert again.json() == first.json()
        assert_p0(registry, "Preparation", again.json())
        assert counts(engine, "preparations") == 1
        # key order and whitespace of the JSON do not matter: the canonical request is bound
        reordered = json.dumps(dict(reversed(list(body.items()))), indent=3).encode()
        r = engine.raw(
            "POST",
            "/v1/pdf/preparations",
            body=reordered,
            headers=[*engine.auth, ("content-type", "application/json"), ("idempotency-key", KEY)],
        )
        assert r.status_code == 201
        assert r.json() == first.json()
        assert counts(engine, "preparations") == 1
        # without a key every call is a new preparation
        engine.post("/v1/pdf/preparations", body)
        assert counts(engine, "preparations") == 2


def test_same_key_different_body_conflicts_before_any_effect(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        body, first = prepare(engine, pki, KEY)
        assert first.status_code == 201
        assert counts(engine, "preparations") == 1
        for changed in (
            {**body, "document_version_id": str(uuid.uuid4())},
            {**body, "expires_at": "2099-01-01T00:00:00Z"},
            {
                **body,
                "storage_ref": "documents/other.pdf",
            },  # not even a readable ref: the conflict comes first
        ):
            r = engine.post("/v1/pdf/preparations", changed, {"Idempotency-Key": KEY})
            assert_http_error(r, "IDEMPOTENCY_CONFLICT")
        assert counts(engine, "preparations") == 1
        # the conflicting request did not rebind the key
        assert engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY}).json() == first.json()
        # a failed first use does not bind the key
        bad_key = "idem-key-failed-000001"
        r = engine.post(
            "/v1/pdf/preparations", {**body, "document_sha256": "1" * 64}, {"Idempotency-Key": bad_key}
        )
        assert_http_error(r, "DOCUMENT_HASH_MISMATCH")
        assert counts(engine, "idempotency_keys") == 1
        assert engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": bad_key}).status_code == 201


def test_concurrent_first_uses_converge_on_the_first_binding(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = preparation_body(pki, ref, sha)
        barrier = threading.Barrier(2)
        original = SqlitePreparationRepository.idempotency_get

        def meet(self: SqlitePreparationRepository, scope: str, key_sha256: str, **kw: Any) -> Any:
            found = original(self, scope, key_sha256, **kw)
            barrier.wait(30)  # both requests have seen "no binding" before either produces
            return found

        monkeypatch.setattr(SqlitePreparationRepository, "idempotency_get", meet)
        results: list[Any] = []

        def call() -> None:
            results.append(engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY}))

        threads = [threading.Thread(target=call) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        monkeypatch.undo()
        assert [r.status_code for r in results] == [201, 201]
        ids = {r.json()["preparation_id"] for r in results}
        assert len(ids) == 1, "the loser must answer with the bound preparation, not its own"
        assert counts(engine, "preparations") == 2
        assert counts(engine, "preparations", "status = 'prepared'") == 1  # the loser's was discarded
        assert counts(engine, "preparations", "status = 'cancelled'") == 1
        [bound] = ids
        assert engine.get(f"/v1/pdf/preparations/{bound}").json()["status"] == "prepared"


def test_concurrent_first_uses_with_different_bodies_conflict(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        bodies = [preparation_body(pki, ref, sha), preparation_body(pki, ref, sha)]
        barrier = threading.Barrier(2)
        original = SqlitePreparationRepository.idempotency_get

        def meet(self: SqlitePreparationRepository, scope: str, key_sha256: str, **kw: Any) -> Any:
            found = original(self, scope, key_sha256, **kw)
            barrier.wait(30)
            return found

        monkeypatch.setattr(SqlitePreparationRepository, "idempotency_get", meet)
        results: list[Any] = []
        threads = [
            threading.Thread(
                target=lambda b=b: results.append(  # pyright: ignore[reportUnknownLambdaType]
                    engine.post("/v1/pdf/preparations", b, {"Idempotency-Key": KEY})
                )
            )
            for b in bodies
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        monkeypatch.undo()
        assert sorted(r.status_code for r in results) == [201, 409]
        loser = next(r for r in results if r.status_code == 409)
        assert_http_error(loser, "IDEMPOTENCY_CONFLICT")
        assert (
            counts(engine, "preparations", "status = 'prepared'") == 1
        )  # the loser's resource was discarded


# ---------------------------------------------------------------- completion
def prepared(engine: Api, pki: LabPki) -> dict[str, Any]:
    _, r = prepare(engine, pki)
    assert r.status_code == 201
    return r.json()  # type: ignore[no-any-return]


def test_complete_with_key_replays_the_same_artifact(tmp_path: Path, pki: LabPki) -> None:
    registry = p0_registry()
    with api(tmp_path) as engine:
        prep = prepared(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        body = completion_body(pki, prep)
        first = engine.post(path, body, {"Idempotency-Key": KEY})
        assert first.status_code == 200, first.text
        assert_p0(registry, "CompletePreparationResponse", first.json())
        artifact = engine.storage / first.json()["artifact"]["artifact_ref"]
        snapshot = (artifact.read_bytes(), artifact.stat().st_mtime_ns, artifact.stat().st_ino)
        again = engine.post(path, body, {"Idempotency-Key": KEY})
        assert again.status_code == 200
        assert again.json() == first.json()
        assert (artifact.read_bytes(), artifact.stat().st_mtime_ns, artifact.stat().st_ino) == snapshot
        assert hashlib.sha256(snapshot[0]).hexdigest() == first.json()["artifact"]["sha256"]
        assert [p.name for p in artifact.parent.iterdir()] == [artifact.name]  # no leftover temp file
        # the same key with another attempt/signature is a different request
        other = completion_body(pki, prep)
        assert_http_error(engine.post(path, other, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT")
        assert (
            engine.post(path, {**body, "attempt_id": str(uuid.uuid4())}, {"Idempotency-Key": KEY}).status_code
            == 409
        )
        # the same key on another preparation's complete path is another scope
        # (not a conflict, no effect on this one)
        assert counts(engine, "idempotency_keys", "scope LIKE 'complete:%'") == 1


def test_lost_response_is_reconciled_by_retrying_without_a_key(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        prep = prepared(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        body = completion_body(pki, prep)
        first = engine.post(path, body)
        assert first.status_code == 200
        artifact = engine.storage / first.json()["artifact"]["artifact_ref"]
        content = artifact.read_bytes()
        retry = engine.post(path, body)
        assert retry.status_code == 200
        assert retry.json() == first.json()
        keyed = engine.post(
            path, body, {"Idempotency-Key": KEY}
        )  # a key added to the retry: still the same result
        assert keyed.status_code == 200
        assert keyed.json() == first.json()
        assert artifact.read_bytes() == content
        # the artifact export is repaired when the Hub-side file was lost (idempotent export)
        artifact.unlink()
        again = engine.post(path, body)
        assert again.status_code == 200
        assert artifact.read_bytes() == content
        # a different attempt after completion is refused, the artifact is untouched
        refused = engine.post(path, completion_body(pki, prep))
        assert refused.status_code in {409, 410}
        assert artifact.read_bytes() == content


def test_a_different_file_at_the_artifact_ref_is_never_overwritten(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        prep = prepared(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        body = completion_body(pki, prep)
        first = engine.post(path, body)
        artifact = engine.storage / first.json()["artifact"]["artifact_ref"]
        content = artifact.read_bytes()
        artifact.write_bytes(b"tampered by someone else")
        r = engine.post(path, body)
        assert_http_error(r, "INTERNAL_ERROR")  # integrity error, fail closed
        assert artifact.read_bytes() == b"tampered by someone else"
        artifact.write_bytes(content)
        assert engine.post(path, body).status_code == 200


def test_concurrent_completions_produce_one_artifact(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        prep = prepared(engine, pki)
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        body = completion_body(pki, prep)
        barrier = threading.Barrier(4)
        results: list[Any] = []

        def call(key: str | None) -> None:
            barrier.wait(30)
            results.append(engine.post(path, body, {"Idempotency-Key": key} if key else None))

        threads = [threading.Thread(target=call, args=(k,)) for k in (None, None, KEY, KEY)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        assert len(results) == 4
        assert [r.status_code for r in results] == [200] * 4, [r.text for r in results]
        assert len({r.text for r in results}) == 1
        folder = engine.storage / "artifacts" / prep["preparation_id"]
        assert len(list(folder.iterdir())) == 1
        assert counts(engine, "preparations", "status = 'completed'") == 1


# ---------------------------------------------------------------- validations
def test_validation_keys(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        body = {"artifact_ref": ref, "expected_sha256": sha}
        first = engine.post("/v1/pdf/validations", body, {"Idempotency-Key": KEY})
        assert first.status_code == 202, first.text
        again = engine.post("/v1/pdf/validations", body, {"Idempotency-Key": KEY})
        assert again.status_code == 202
        assert again.json() == first.json()
        assert counts(engine, "validations") == 1
        changed = {**body, "expected_policy": "icpbr-pades-rb"}
        assert_http_error(
            engine.post("/v1/pdf/validations", changed, {"Idempotency-Key": KEY}), "IDEMPOTENCY_CONFLICT"
        )
        assert counts(engine, "validations") == 1
        # without a key, each call is its own report
        a, b = (engine.post("/v1/pdf/validations", body) for _ in range(2))
        assert a.json()["validation_id"] != b.json()["validation_id"]
        assert counts(engine, "validations") == 3


def test_same_key_in_different_scopes_is_independent(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        body, prep = prepare(engine, pki, KEY)
        ref = body["storage_ref"]
        val = engine.post(
            "/v1/pdf/validations",
            {"artifact_ref": ref, "expected_sha256": body["document_sha256"]},
            {"Idempotency-Key": KEY},
        )
        assert prep.status_code == 201
        assert val.status_code == 202
        assert counts(engine, "idempotency_keys") == 2
        assert engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY}).json() == prep.json()
        again = engine.post(
            "/v1/pdf/validations",
            {"artifact_ref": ref, "expected_sha256": body["document_sha256"]},
            {"Idempotency-Key": KEY},
        )
        assert again.json() == val.json()
        # complete:<id> of two preparations is two scopes as well
        p1, p2 = prepared(engine, pki), prepared(engine, pki)
        for p in (p1, p2):
            r = engine.post(
                f"/v1/pdf/preparations/{p['preparation_id']}/complete",
                completion_body(pki, p),
                {"Idempotency-Key": KEY},
            )
            assert r.status_code == 200, r.text
        assert counts(engine, "idempotency_keys") == 4


# ---------------------------------------------------------------- persistence and integrity
def test_bindings_survive_a_restart(tmp_path: Path, pki: LabPki) -> None:
    env = http_env(tmp_path)
    from support.engine import service

    service(env)
    with running(env) as first_run:
        body, first = prepare(first_run, pki, KEY)
        ref, sha = body["storage_ref"], body["document_sha256"]
        v1 = first_run.post(
            "/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha}, {"Idempotency-Key": KEY}
        )
        assert first.status_code == 201
        assert v1.status_code == 202
    with running(env) as second_run:
        replay = second_run.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY})
        assert replay.status_code == 201
        assert replay.json() == first.json()
        v2 = second_run.post(
            "/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha}, {"Idempotency-Key": KEY}
        )
        assert v2.json() == v1.json()
        assert counts(second_run, "preparations") == 1
        assert counts(second_run, "validations") == 1
        conflict = second_run.post(
            "/v1/pdf/preparations",
            {**body, "document_version_id": str(uuid.uuid4())},
            {"Idempotency-Key": KEY},
        )
        assert_http_error(conflict, "IDEMPOTENCY_CONFLICT")


@pytest.mark.parametrize("column", ["resource_id", "request_sha256", "scope", "created_at"])
def test_tampered_binding_rows_fail_closed(tmp_path: Path, pki: LabPki, column: str) -> None:
    with api(tmp_path) as engine:
        body, first = prepare(engine, pki, KEY)
        assert first.status_code == 201
        fake = {
            "resource_id": str(uuid.uuid4()),
            "request_sha256": "0" * 64,
            "scope": "create-preparation",
            "created_at": "2001-01-01T00:00:00Z",
        }[column]
        with db(engine) as conn:
            if (
                column == "scope"
            ):  # re-scope the row to a scope the request will not use: it must not be found
                conn.execute("UPDATE idempotency_keys SET scope = 'create-validation'")
            else:
                conn.execute(f"UPDATE idempotency_keys SET {column} = ?", (fake,))  # noqa: S608
        before = counts(engine, "preparations")
        r = engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY})
        if column == "scope":
            assert r.status_code == 201  # unrelated scope: simply a first use of this scope
        else:
            error = assert_http_error(r, "INTERNAL_ERROR")
            assert "authentication" not in json.dumps(error)
            assert counts(engine, "preparations") == before  # nothing ran after the tampered read


def test_tampered_row_mac_and_key_id_fail_closed(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        body, first = prepare(engine, pki, KEY)
        with db(engine) as conn:
            conn.execute("UPDATE idempotency_keys SET row_mac = ?", (b"\0" * 32,))
        assert_http_error(
            engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY}), "INTERNAL_ERROR"
        )
        with db(engine) as conn:
            conn.execute("UPDATE idempotency_keys SET mac_key_id = 'unknown-key'")
        assert_http_error(
            engine.post("/v1/pdf/preparations", body, {"Idempotency-Key": KEY}), "INTERNAL_ERROR"
        )
    assert first.status_code == 201
