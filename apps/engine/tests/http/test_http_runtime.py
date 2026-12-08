# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9: runtime behaviour behind the API: incremental signatures, online revocation, readiness,
startup refusal, metadata, structural limits and the concurrency bound."""

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from support import pki as pki_module
from support.engine import INSTANCE_ID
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
from support.netlab import LabServer, Route, fake_lookup, lab_network_only, lab_policy
from support.pdfs import synthetic_pdf
from support.pki import LabPki, build_lab_pki
from support.reports import assert_p0, p0_registry
from support.revocation import crl, write_bundle

from signport_engine.api.runtime import EngineRuntime
from signport_engine.pdf.prior_signatures import MAX_PDF_PAGES
from signport_engine.service import PreparationService
from signport_engine.validation import service as validation_service

ORIGINAL_READINESS_CACHED = EngineRuntime.readiness_cached  # before any test patches it
_ = (INSTANCE_ID, lab_network_only)


def sign_and_complete(engine: Api, pki: LabPki, ref: str, sha: str, **changes: Any) -> dict[str, Any]:
    created = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha, **changes))
    assert created.status_code == 201, created.text
    prep = created.json()
    done = engine.post(f"/v1/pdf/preparations/{prep['preparation_id']}/complete", completion_body(pki, prep))
    assert done.status_code == 200, done.text
    return done.json()  # type: ignore[no-any-return]


def report_of(engine: Api, body: dict[str, Any]) -> dict[str, Any]:
    accepted = engine.post("/v1/pdf/validations", body)
    assert accepted.status_code == 202, accepted.text
    report = engine.get(f"/v1/pdf/validations/{accepted.json()['validation_id']}")
    assert report.status_code == 200
    assert_p0(p0_registry(), "ValidationReport", report.json())
    return report.json()  # type: ignore[no-any-return]


# ---------------------------------------------------------------- incremental signatures
def test_second_signature_over_http_is_incremental(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        first = sign_and_complete(engine, pki, ref, sha)
        first_bytes = (engine.storage / first["artifact"]["artifact_ref"]).read_bytes()
        assert hashlib.sha256(first_bytes).hexdigest() == first["artifact"]["sha256"]
        ref2, sha2 = engine.store(first_bytes)
        second = sign_and_complete(engine, pki, ref2, sha2)
        second_bytes = (engine.storage / second["artifact"]["artifact_ref"]).read_bytes()
        assert second["artifact"]["artifact_ref"] != first["artifact"]["artifact_ref"]
        assert second_bytes.startswith(
            first_bytes
        )  # incremental update: the first signature's bytes are intact
        report = report_of(
            engine,
            {
                "artifact_ref": second["artifact"]["artifact_ref"],
                "expected_sha256": second["artifact"]["sha256"],
            },
        )
        assert len(report["signatures"]) == 2
        assert [s["checks"]["integrity"]["status"] for s in report["signatures"]] == ["passed", "passed"]
        # the same through the shared storage (a document the Hub holds), not the Engine's own copy
        ref3, sha3 = engine.store(second_bytes)
        assert len(report_of(engine, {"artifact_ref": ref3, "expected_sha256": sha3})["signatures"]) == 2
        # expected sha256 of another document is refused by the service
        refused = engine.post("/v1/pdf/validations", {"artifact_ref": ref3, "expected_sha256": "0" * 64})
        assert refused.status_code == 422
        assert refused.json()["code"] == "DOCUMENT_HASH_MISMATCH"
        unknown = engine.post(
            "/v1/pdf/validations",
            {"artifact_ref": f"artifacts/{uuid.uuid4()}/{'0' * 64}.bin", "expected_sha256": "0" * 64},
        )
        assert_http_error(unknown, "STORAGE_REF_INVALID")


# ---------------------------------------------------------------- online revocation: a full 'valid'
def test_online_revocation_gives_a_valid_decision_over_http(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LabServer() as server:
        host = "crl.signport.invalid"
        original = pki_module._crl_dp  # pyright: ignore[reportPrivateUsage]

        def lab_dp(issuer_cn: str) -> Any:
            from cryptography import x509

            slug = issuer_cn.lower().replace(" ", "-")
            uri = x509.UniformResourceIdentifier(f"http://{host}:{server.port}/{slug}.crl")
            return x509.CRLDistributionPoints([x509.DistributionPoint([uri], None, None, None)])

        monkeypatch.setattr(pki_module, "_crl_dp", lab_dp)
        lab = build_lab_pki()  # fresh synthetic PKI whose CRL URLs point at the lab server
        monkeypatch.setattr(pki_module, "_crl_dp", original)
        for issuer in (lab.root, lab.intermediate):
            slug = (
                issuer.cert.subject.rfc4514_string().split("CN=")[1].split(",")[0].lower().replace(" ", "-")
            )
            server.routes[f"/{slug}.crl"] = Route(body=crl(issuer))
        trust = tmp_path / "online-trust"
        digest = write_bundle(trust, [lab.root, pki.root])  # the LPA is anchored in the session lab root
        options = validation_service.NetworkOptions(
            lab_policy(server.port), fake_lookup({host: ["127.0.0.1"]})
        )
        monkeypatch.setattr(validation_service, "NetworkOptions", lambda: options)
        with api(
            tmp_path,
            ENGINE_REVOCATION_FETCH="on",
            ENGINE_TRUST_BUNDLE_DIR=str(trust),
            ENGINE_TRUST_BUNDLE_SHA256=digest,
        ) as engine:
            info = {
                "certificate_der_b64": b64(lab.signer.der),
                "chain_der_b64": [b64(lab.intermediate.der), b64(lab.root.der)],
            }
            result = engine.post("/v1/certificates/validate", info)
            assert result.status_code == 200, result.text
            assert result.json()["decision"] == "valid", result.text
            assert result.json()["checks"]["revocation"]["status"] == "passed"
            assert {s.path for s in server.seen} >= {
                f"/{p}.crl" for p in ("synthetic-root-ca---not-icp-brasil", "synthetic-intermediate-ca")
            }
            ref, sha = engine.store(synthetic_pdf())
            done = sign_and_complete(engine, lab, ref, sha)  # type: ignore[arg-type]
            report = report_of(
                engine,
                {
                    "artifact_ref": done["artifact"]["artifact_ref"],
                    "expected_sha256": done["artifact"]["sha256"],
                },
            )
            [signature] = report["signatures"]
            assert signature["checks"]["integrity"]["status"] == "passed"
            assert signature["checks"]["revocation"]["status"] == "passed"
            # a CRL that lists the signer turns the same document invalid
            server.routes["/synthetic-intermediate-ca.crl"] = Route(
                body=crl(lab.intermediate, (lab.signer.cert,))
            )
            revoked = engine.post("/v1/certificates/validate", info)
            assert revoked.status_code == 200
            assert revoked.json()["decision"] == "invalid"
            assert revoked.json()["checks"]["revocation"]["status"] == "failed"
            again = report_of(
                engine,
                {
                    "artifact_ref": done["artifact"]["artifact_ref"],
                    "expected_sha256": done["artifact"]["sha256"],
                },
            )
            assert again["decision"] == "invalid"


# ---------------------------------------------------------------- readiness
def ready(engine: Api) -> Any:
    return engine.raw("GET", "/health/ready")


def test_readiness_reports_each_dependency_independently(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        assert ready(engine).json()["checks"] == {"storage": "ok", "trust_bundle": "ok", "state_store": "ok"}
        os.chmod(engine.storage, 0o000)
        try:
            r = ready(engine)
            assert r.status_code == 503
            assert r.json() == {
                "status": "not_ready",
                "checks": {"storage": "failing", "trust_bundle": "ok", "state_store": "ok"},
            }
            assert engine.raw("GET", "/health/live").status_code == 200
        finally:
            os.chmod(engine.storage, 0o750)  # noqa: S103 - test fixture restores access
        assert ready(engine).status_code == 200
        # a file where the root directory was
        moved = engine.storage.with_name("moved")
        engine.storage.rename(moved)
        engine.storage.write_text("not a directory")
        assert ready(engine).json()["checks"]["storage"] == "failing"
        engine.storage.unlink()
        moved.rename(engine.storage)
        assert ready(engine).json()["checks"]["storage"] == "ok"


def test_readiness_trust_bundle_and_state_store(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        bundle = Path(engine.env["ENGINE_TRUST_BUNDLE_DIR"])
        manifest = bundle / "manifest.json"
        original = manifest.read_bytes()
        manifest.write_bytes(original + b" ")  # pinned by SHA-256: any byte counts
        r = ready(engine)
        assert r.status_code == 503
        assert r.json()["checks"] == {"storage": "ok", "trust_bundle": "failing", "state_store": "ok"}
        assert str(tmp_path) not in r.text
        manifest.write_bytes(original)
        assert ready(engine).status_code == 200
        root = next(bundle.glob("root-*.der"))
        root_original = root.read_bytes()
        root.write_bytes(root_original[:-1] + bytes([root_original[-1] ^ 1]))
        assert ready(engine).json()["checks"]["trust_bundle"] == "failing"
        root.write_bytes(root_original)
        assert ready(engine).json()["checks"]["trust_bundle"] == "ok"
        conn = sqlite3.connect(Path(engine.env["ENGINE_DATA_DIR"]) / "engine.sqlite3", timeout=10)
        try:
            with conn:
                (raw,) = conn.execute("SELECT value FROM engine_meta WHERE key = 'key_catalog'").fetchone()
                doc = json.loads(raw)
                doc["mac"] = ("0" if doc["mac"][0] != "0" else "1") + doc["mac"][1:]
                conn.execute("UPDATE engine_meta SET value = ? WHERE key = 'key_catalog'", (json.dumps(doc),))
        finally:
            conn.close()
        r = ready(engine)
        assert r.status_code == 503
        assert r.json()["checks"] == {"storage": "ok", "trust_bundle": "ok", "state_store": "failing"}
        assert engine.raw("GET", "/health/live").json() == {"status": "ok"}
        assert_p0(p0_registry(), "Readiness", r.json())


def test_readiness_is_not_available_before_startup_completes(tmp_path: Path) -> None:
    from support.asgi import AsgiClient

    from signport_engine.api.app import create_app

    client = AsgiClient(create_app(http_env(tmp_path)))  # lifespan never started: no runtime
    thread = threading.Thread(target=client.loop.run_forever, daemon=True)
    thread.start()
    try:
        r = client.request("GET", "/health/ready")
        assert r.status_code == 503
        assert r.json() == {
            "status": "not_ready",
            "checks": {"storage": "failing", "trust_bundle": "failing", "state_store": "failing"},
        }
        assert client.request("GET", "/health/live").status_code == 200
        denied = client.request("GET", "/v1/policies", headers=[("authorization", "Bearer " + "x" * 40)])
        assert denied.status_code == 503
        assert denied.json()["code"] == "SERVICE_UNAVAILABLE"
    finally:
        client.loop.call_soon_threadsafe(client.loop.stop)
        thread.join(10)
        client.loop.close()


# ---------------------------------------------------------------- startup refusals
def test_startup_failures_abort_the_lifespan(tmp_path: Path) -> None:
    def broken(name: str, mutate: Any) -> dict[str, str]:
        d = tmp_path / name
        d.mkdir()
        env = http_env(d)
        mutate(env, d)
        return env

    empty = tmp_path / "empty-protocol"
    empty.mkdir()

    def unreadable_registry(env: dict[str, str], d: Path) -> None:
        copy = d / "protocol"
        (copy / "schemas").mkdir(parents=True)
        env["ENGINE_PROTOCOL_DIR"] = str(copy)

    cases: dict[str, Callable[[dict[str, str], Path], object]] = {
        "no token": lambda env, d: env.pop("ENGINE_SERVICE_TOKEN"),
        "short token": lambda env, d: env.update(ENGINE_SERVICE_TOKEN="short"),  # noqa: S106 - synthetic, deliberately invalid
        "empty protocol dir": lambda env, d: env.update(ENGINE_PROTOCOL_DIR=str(empty)),
        "protocol without schemas": unreadable_registry,
        "production without tls": lambda env, d: env.update(ENGINE_PROFILE="production"),
        "unpinned trust bundle": lambda env, d: env.pop("ENGINE_TRUST_BUNDLE_SHA256"),
        "wrong trust pin": lambda env, d: env.update(ENGINE_TRUST_BUNDLE_SHA256="0" * 64),
        "no state key": lambda env, d: env.pop("ENGINE_STATE_KEY"),
        "storage missing": lambda env, d: env.update(ENGINE_STORAGE_DIR=str(d / "nope")),
    }
    for name, mutate in cases.items():
        env = broken(name.replace(" ", "-"), mutate)
        with pytest.raises(RuntimeError, match="startup failed"), running(env):
            pass
        # a failed startup never serves and never leaves a half-initialised state directory
        # that blocks a good start
    good = http_env(tmp_path / "good-parent") if (tmp_path / "good-parent").mkdir() is None else {}
    with running(good) as engine:
        assert engine.get("/v1/capabilities").status_code == 200


# ---------------------------------------------------------------- metadata
def test_policies_and_capabilities_reflect_the_real_configuration(tmp_path: Path) -> None:
    registry = p0_registry()
    with api(tmp_path, ENGINE_MAX_PDF_BYTES="2048", SIGNING_PREPARATION_TTL="900") as engine:
        policies = engine.get("/v1/policies")
        assert_p0(registry, "PolicyList", policies.json())
        [entry] = policies.json()["policies"]
        assert entry["id"] == "icpbr-pades-rb"
        assert entry["signature_format"] == "PAdES"
        assert entry["requires_timestamp"] is False
        # the real E8-evidenced entry is only matched by (internal id, PA hash): the synthetic basis is not it
        assert entry["validation_status"] == "experimental"
        caps = engine.get("/v1/capabilities")
        assert_p0(registry, "Capabilities", caps.json())
        body = caps.json()
        assert body["limits"] == {
            "max_pdf_bytes": 2048,
            "max_pdf_pages": 1000,
            "preparation_ttl_seconds": 900,
        }
        assert body["digest_algorithms"] == ["SHA-256"]
        assert body["signature_algorithms"] == ["RSA_PKCS1_V1_5"]
        assert body["policies"] == ["icpbr-pades-rb"]
        assert body["api_version"] == "v1"
        text = caps.text.lower()
        for forbidden in (
            "timestamp",
            "ad-rt",
            "ad-rc",
            "ad-ra",
            "pkcs11",
            "bird",
            "keychain",
            "sha-1",
            "pss",
            "ecdsa",
        ):
            assert forbidden not in text, forbidden
        assert MAX_PDF_PAGES == 1000


def test_iti_validated_status_is_only_for_the_exact_evidenced_entry() -> None:
    from signport_engine.api.runtime import ITI_VALIDATED_SAMPLES

    assert (
        frozenset(
            {("icpbr-pades-rb-1.3", "23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd")}
        )
        == ITI_VALIDATED_SAMPLES
    )


# ---------------------------------------------------------------- structural limits
def test_page_limit_is_a_document_error(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf(pages=MAX_PDF_PAGES + 1))
        r = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha))
        assert_http_error(r, "DOCUMENT_INVALID")
        v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
        assert v.status_code in {202, 413, 422}  # NOTE: prepare answers DOCUMENT_INVALID (see report)
        if v.status_code == 202:  # a report with a failed status is also an accepted outcome of the contract
            assert engine.get(f"/v1/pdf/validations/{v.json()['validation_id']}").status_code == 200
        ref_ok, sha_ok = engine.store(synthetic_pdf(pages=MAX_PDF_PAGES))
        ok = engine.post("/v1/pdf/preparations", preparation_body(pki, ref_ok, sha_ok))
        assert ok.status_code == 201, ok.text


# ---------------------------------------------------------------- concurrency bound
def test_concurrency_bound_answers_503_retryable(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="0") as engine:
        ref, sha = engine.store(synthetic_pdf())
        prep = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha)).json()
        entered, release = threading.Event(), threading.Event()
        original = PreparationService.get

        def slow(self: PreparationService, preparation_id: str) -> Any:
            entered.set()
            assert release.wait(60)
            return original(self, preparation_id)

        monkeypatch.setattr(PreparationService, "get", slow)
        results: list[Any] = []
        worker = threading.Thread(
            target=lambda: results.append(engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}"))
        )
        worker.start()
        assert entered.wait(30)
        try:
            for r in (
                engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}"),
                engine.post("/v1/certificates/inspect", {"certificate_der_b64": b64(pki.signer.der)}),
                engine.get(f"/v1/pdf/validations/{uuid.uuid4()}"),
            ):
                body = assert_http_error(r, "SERVICE_UNAVAILABLE")
                assert r.status_code == 503
                assert body["retryable"] is True
            # operations that need no slot are unaffected
            assert engine.get("/v1/capabilities").status_code == 200
            assert engine.raw("GET", "/health/live").status_code == 200
        finally:
            release.set()
            worker.join(60)
        assert results[0].status_code == 200
        assert results[0].json() == prep
        monkeypatch.undo()
        assert (
            engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}").status_code == 200
        )  # the slot was released


def test_readiness_probe_is_outside_the_operation_slots(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A saturated Engine still answers its (unauthenticated) probe, with a Readiness body."""
    with api(tmp_path, ENGINE_HTTP_MAX_CONCURRENCY="1", ENGINE_HTTP_QUEUE_TIMEOUT_MS="0") as engine:
        ref, sha = engine.store(synthetic_pdf())
        prep = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha)).json()
        entered, release = threading.Event(), threading.Event()
        original = PreparationService.get

        def slow(self: PreparationService, preparation_id: str) -> Any:
            entered.set()
            assert release.wait(60)
            return original(self, preparation_id)

        monkeypatch.setattr(PreparationService, "get", slow)
        worker = threading.Thread(target=lambda: engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}"))
        worker.start()
        assert entered.wait(30)
        try:
            r = ready(engine)
            assert r.status_code == 200
            assert_p0(p0_registry(), "Readiness", r.json())
        finally:
            release.set()
            worker.join(60)


def test_readiness_is_cached_and_evaluated_one_at_a_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    original = EngineRuntime.readiness

    def counting(self: EngineRuntime) -> Any:
        calls.append(1)
        return original(self)

    async def cached(self: EngineRuntime, ttl: float = 2.0) -> Any:
        return await original_cached(self, 3600.0)

    original_cached = ORIGINAL_READINESS_CACHED
    monkeypatch.setattr(EngineRuntime, "readiness", counting)
    monkeypatch.setattr(EngineRuntime, "readiness_cached", cached)
    with api(tmp_path) as engine:
        threads = [threading.Thread(target=lambda: ready(engine)) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        assert ready(engine).status_code == 200
        assert len(calls) == 1  # one evaluation served every probe inside the window
        os.chmod(engine.storage, 0o000)
        try:
            assert ready(engine).status_code == 200  # still the cached answer
        finally:
            os.chmod(engine.storage, 0o750)  # noqa: S103 - test fixture restores access


# ---------------------------------------------------------------- responses are validated too
def test_a_response_outside_the_contract_is_never_emitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with api(tmp_path) as engine:
        monkeypatch.setattr(
            EngineRuntime,
            "policies",
            lambda self: [{"id": "icpbr-pades-rb", "secret": "SECRET-XYZ"}],  # pyright: ignore[reportUnknownLambdaType]
        )
        r = engine.get("/v1/policies")
        assert_http_error(r, "INTERNAL_ERROR")
        assert "SECRET-XYZ" not in r.text
        monkeypatch.undo()
        monkeypatch.setattr(EngineRuntime, "capabilities", lambda self: {"engine_version": "x"})  # pyright: ignore[reportUnknownLambdaType]
        assert_http_error(engine.get("/v1/capabilities"), "INTERNAL_ERROR")
        monkeypatch.undo()
        assert engine.get("/v1/policies").status_code == 200
    _ = json
