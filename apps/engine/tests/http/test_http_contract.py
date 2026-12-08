# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9: the HTTP surface equals the P0 contract (routes, request fixtures, responses, errors)."""

import copy
import json
import re
import uuid
from pathlib import Path
from typing import Any

import pytest
from conftest import PROTOCOL_ROOT
from support.http import (
    api,
    assert_http_error,
    preparation_body,
    uncached_readiness,  # noqa: F401  # pyright: ignore[reportUnusedImport]
)
from support.pdfs import synthetic_pdf
from support.pki import LabPki
from support.reports import assert_p0, p0_registry

from signport_engine.api.app import ROUTES

OPENAPI = PROTOCOL_ROOT / "openapi" / "engine.v1.yaml"
FIXTURES = PROTOCOL_ROOT / "fixtures" / "v1" / "engine"
ZERO = "00000000-0000-4000-8000-000000000000"


def openapi_routes() -> set[tuple[str, str]]:
    """(METHOD, path) pairs of the P0 OpenAPI ``paths`` (PyYAML is not a dependency)."""
    routes: set[tuple[str, str]] = set()
    in_paths, current = False, ""
    for line in OPENAPI.read_text().splitlines():
        if re.fullmatch(r"[a-z]\w*:.*", line):
            in_paths = line.startswith("paths:")
            continue
        if not in_paths:
            continue
        if match := re.fullmatch(r"  (/\S*):", line):
            current = match.group(1)
        elif match := re.fullmatch(r"    (get|post|put|patch|delete|head|options):", line):
            routes.add((match.group(1).upper(), current))
    return routes


def apply_patch(doc: Any, ops: list[dict[str, Any]]) -> Any:
    out = copy.deepcopy(doc)
    for op in ops:
        tokens = [t.replace("~1", "/").replace("~0", "~") for t in op["path"].split("/")[1:]]
        *parents, last = tokens
        parent = out
        for token in parents:
            parent = parent[int(token) if isinstance(parent, list) else token]
        if op["op"] == "remove":
            del parent[last]
        elif op["op"] == "add":
            parent[last] = copy.deepcopy(op["value"])
        else:
            assert op["op"] == "replace"
            assert last in parent
            parent[last] = copy.deepcopy(op["value"])
    return out


def cases(name: str) -> tuple[list[dict[str, Any]], list[tuple[str, dict[str, Any]]]]:
    doc = json.loads((FIXTURES / name).read_text())
    valid = [(c["name"], c["data"]) for c in doc["valid"]]
    invalid = [(c["name"], apply_patch(doc["valid"][c["base"]]["data"], c["patch"])) for c in doc["invalid"]]
    return valid, invalid  # type: ignore[return-value]


# ---------------------------------------------------------------- routes
def test_effective_routes_are_exactly_the_openapi_paths(tmp_path: Path) -> None:
    spec = openapi_routes()
    assert len(spec) == 12
    assert spec == {(m, p) for m, p in ROUTES}
    with api(tmp_path) as engine:
        for method, template in sorted(spec):
            path = template.replace("{preparation_id}", ZERO).replace("{validation_id}", ZERO)
            response = engine.raw(method, path, headers=engine.auth)
            assert response.status_code != 405
            if template.startswith("/health"):
                assert response.status_code in {200, 503}
            elif method == "POST":
                assert response.status_code == 422  # routed: the (missing) content-type is refused
            else:
                assert response.status_code in {200, 404}
        # Anything else of FastAPI's defaults is absent: no docs, no schema, no redirects.
        for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect", "/", "/v1"):
            assert engine.get(path).status_code == 404, path
        for path in (
            "/v1/policies/",
            "/v1/capabilities/",
            "/health/live/",
            "/v1/pdf/preparations/",
            "/v1/policies//",
            "//v1/policies",
        ):
            response = engine.get(path)
            assert response.status_code == 404, path
            assert "location" not in response.headers, path
            assert_http_error(response, "NOT_FOUND")
        for method in ("HEAD", "PUT", "PATCH", "OPTIONS"):
            for path in (
                "/v1/policies",
                "/v1/capabilities",
                f"/v1/pdf/preparations/{ZERO}",
                "/v1/pdf/validations",
            ):
                response = engine.raw(method, path, headers=engine.auth)
                assert response.status_code == 404, (method, path)
                if method != "HEAD":
                    assert_http_error(response, "NOT_FOUND")
        for method, path in (
            ("POST", "/v1/policies"),
            ("DELETE", "/v1/capabilities"),
            ("GET", "/v1/pdf/preparations"),
            ("PUT", "/health/live"),
            ("POST", "/health/ready"),
        ):
            assert_http_error(engine.raw(method, path, headers=engine.auth), "NOT_FOUND")


def test_unauthenticated_v1_is_401_even_for_unknown_routes_and_methods(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        for method, path in (
            ("GET", "/v1/nothing"),
            ("PUT", "/v1/policies"),
            ("GET", "/v1/policies/"),
            ("GET", "/v1"),
            ("POST", "/v1/pdf/preparations"),
            ("GET", "/v1/docs"),
            ("GET", f"/v1/pdf/preparations/{ZERO}"),
        ):
            assert_http_error(engine.raw(method, path), "UNAUTHENTICATED")
        # outside /v1 nothing is enumerated nor protected
        assert_http_error(engine.raw("GET", "/docs"), "NOT_FOUND")


# ---------------------------------------------------------------- P0 fixtures
@pytest.mark.parametrize(
    ("fixture", "route"),
    [
        ("create-preparation.cases.json", "/v1/pdf/preparations"),
        ("complete-preparation.cases.json", f"/v1/pdf/preparations/{ZERO}/complete"),
    ],
)
def test_p0_request_fixtures(tmp_path: Path, fixture: str, route: str) -> None:
    valid, invalid = cases(fixture)
    assert valid
    assert invalid
    with api(tmp_path) as engine:
        for name, body in invalid:
            response = engine.post(route, body)
            error = assert_http_error(response, "VALIDATION_FAILED")
            assert error["details"], name
            for detail in error["details"]:
                assert set(detail) == {"pointer", "reason"}
            # the submitted value is never echoed (the SSRF URL, the injected certificate, ...)
            assert "evil.example" not in response.text
            assert "pdf_b64" not in response.text.replace("/pdf_b64", "")
        for name, body in valid:
            response = engine.post(route, body)
            # schema-valid: whatever happens next is a domain error, never a schema rejection
            assert response.status_code != 201
            assert response.json()["code"] != "VALIDATION_FAILED", (name, response.text)
            assert_http_error(response, response.json()["code"])


def test_create_preparation_fixture_valid_reaches_the_domain(tmp_path: Path) -> None:
    valid, _ = cases("create-preparation.cases.json")
    [(_, body)] = valid
    with api(tmp_path) as engine:
        assert_http_error(engine.post("/v1/pdf/preparations", body), "STORAGE_REF_INVALID")


def test_other_request_schemas_reject_invalid_bodies(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        for path, body in (
            ("/v1/pdf/validations", {"artifact_ref": "artifacts/x", "expected_sha256": "zz"}),
            ("/v1/pdf/validations", {}),
            ("/v1/certificates/inspect", {}),
            ("/v1/certificates/inspect", {"certificate_der_b64": 5}),
            ("/v1/certificates/validate", {"certificate_der_b64": "AA=="}),
            ("/v1/certificates/validate", {"certificate_der_b64": "AA==", "chain_der_b64": "AA=="}),
        ):
            assert_http_error(engine.post(path, body), "VALIDATION_FAILED")


# ---------------------------------------------------------------- errors and successes
def test_every_error_is_a_p0_http_error_with_registry_status(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        good = preparation_body(pki, ref, sha)
        checks = [
            (engine.raw("GET", "/v1/policies"), "UNAUTHENTICATED"),
            (engine.get(f"/v1/pdf/preparations/{uuid.uuid4()}"), "NOT_FOUND"),
            (engine.get(f"/v1/pdf/validations/{uuid.uuid4()}"), "NOT_FOUND"),
            (engine.delete(f"/v1/pdf/preparations/{uuid.uuid4()}"), "NOT_FOUND"),
            (engine.get("/v1/pdf/preparations/not-a-uuid"), "VALIDATION_FAILED"),
            (
                engine.post("/v1/pdf/preparations", {**good, "document_sha256": "0" * 64}),
                "DOCUMENT_HASH_MISMATCH",
            ),
            (
                engine.post("/v1/pdf/preparations", {**good, "storage_ref": "nope/x.pdf"}),
                "STORAGE_REF_INVALID",
            ),
            (engine.post("/v1/pdf/preparations", {**good, "unknown": 1}), "VALIDATION_FAILED"),
            (engine.post("/v1/pdf/preparations", good, {"Idempotency-Key": "short"}), "VALIDATION_FAILED"),
            (
                engine.post(
                    f"/v1/pdf/preparations/{uuid.uuid4()}/complete",
                    {
                        "attempt_id": str(uuid.uuid4()),
                        "signature_b64": "A" * 344,
                        "signature_algorithm": "RSA_PKCS1_V1_5",
                        "certificate_sha256": "0" * 64,
                    },
                ),
                "NOT_FOUND",
            ),
        ]
        for response, code in checks:
            assert_http_error(response, code)
        key = "k" * 20
        assert engine.post("/v1/pdf/preparations", good, {"Idempotency-Key": key}).status_code == 201
        assert_http_error(
            engine.post(
                "/v1/pdf/preparations",
                {**good, "document_version_id": str(uuid.uuid4())},
                {"Idempotency-Key": key},
            ),
            "IDEMPOTENCY_CONFLICT",
        )


def test_success_bodies_validate_against_the_p0_schemas(tmp_path: Path, pki: LabPki) -> None:
    registry = p0_registry()
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        created = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha))
        assert created.status_code == 201
        pid = created.json()["preparation_id"]
        cancelled = engine.delete(f"/v1/pdf/preparations/{pid}")
        assert cancelled.status_code == 200
        assert_p0(registry, "CancelPreparationResponse", cancelled.json())
        assert cancelled.json() == {"preparation_id": pid, "status": "cancelled"}
        again = engine.delete(f"/v1/pdf/preparations/{pid}")  # idempotent
        assert again.status_code == 200
        assert again.json() == cancelled.json()
        assert_p0(registry, "Preparation", engine.get(f"/v1/pdf/preparations/{pid}").json())
        info = engine.post("/v1/certificates/inspect", {"certificate_der_b64": completion_cert(pki)})
        assert info.status_code == 200, info.text
        assert_p0(registry, "CertificateInfo", info.json())
        validated = engine.post(
            "/v1/certificates/validate",
            {"certificate_der_b64": completion_cert(pki), "chain_der_b64": chain_b64(pki)},
        )
        assert validated.status_code == 200, validated.text
        assert_p0(registry, "CertificateValidation", validated.json())
        for response in (info, validated, cancelled):
            assert response.headers["x-correlation-id"]
            assert response.headers["cache-control"] == "no-store"
        assert engine.post("/v1/certificates/inspect", {"certificate_der_b64": "AAAA"}).status_code == 422


def completion_cert(pki: LabPki) -> str:
    from support.http import b64

    return b64(pki.signer.der)


def chain_b64(pki: LabPki) -> list[str]:
    from support.http import b64

    return [b64(pki.intermediate.der), b64(pki.root.der)]


def test_readiness_503_body_is_the_p0_readiness_and_never_leaks(tmp_path: Path) -> None:
    registry = p0_registry()
    with api(tmp_path) as engine:
        ok = engine.raw("GET", "/health/ready")
        assert ok.status_code == 200
        assert_p0(registry, "Readiness", ok.json())
        engine.storage.rename(engine.storage.with_name("gone"))
        bad = engine.raw("GET", "/health/ready")
        assert bad.status_code == 503
        assert_p0(registry, "Readiness", bad.json())
        assert bad.json() == {
            "status": "not_ready",
            "checks": {"storage": "failing", "trust_bundle": "ok", "state_store": "ok"},
        }
        assert str(tmp_path) not in bad.text
        assert bad.headers["x-correlation-id"]
        engine.storage.with_name("gone").rename(engine.storage)


def test_correlation_id_header_is_on_every_kind_of_response(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        for response in (
            engine.raw("GET", "/health/live"),
            engine.raw("GET", "/health/ready"),
            engine.get("/v1/policies"),
            engine.raw("GET", "/v1/policies"),
            engine.get("/nope"),
            engine.get("/v1/nope"),
        ):
            uuid.UUID(response.headers["x-correlation-id"])
            assert len(response.header_values("x-correlation-id")) == 1
