# SPDX-License-Identifier: AGPL-3.0-or-later
"""E10-REV-07: every error status a route actually produces is declared on that route in the P0
OpenAPI, and the body is a contract HttpError (assert_http_error validates it)."""

import re
import uuid
from pathlib import Path
from typing import Any

import pytest
from support.http import Api, api, assert_http_error, http_env, running

OPENAPI = Path(__file__).resolve().parents[4] / "packages" / "protocol" / "openapi" / "engine.v1.yaml"
PREP = "/v1/pdf/preparations"
ZERO = str(uuid.uuid4())  # a well-formed identifier of nothing


def declared() -> dict[tuple[str, str], set[str]]:
    out: dict[tuple[str, str], set[str]] = {}
    route, method, in_paths = "", "", False
    for line in OPENAPI.read_text().splitlines():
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


DECLARED = declared()


def check(response: Any, code: str, method: str, route: str) -> None:
    assert_http_error(response, code)
    assert str(response.status_code) in DECLARED[(method, route)], (method, route, response.status_code)


def test_413_on_every_body_limited_operation(tmp_path: Path) -> None:
    big = {"padding": "x" * (70 * 1024)}  # above the smallest ENGINE_HTTP_MAX_BODY_BYTES (64 KiB)
    with api(tmp_path, ENGINE_HTTP_MAX_BODY_BYTES=str(64 * 1024)) as engine:
        for route in (
            PREP,
            f"{PREP}/{{preparation_id}}/complete",
            "/v1/pdf/validations",
            "/v1/certificates/inspect",
            "/v1/certificates/validate",
        ):
            check(
                engine.post(route.replace("{preparation_id}", ZERO), big), "PAYLOAD_TOO_LARGE", "POST", route
            )


def test_422_on_malformed_path_identifiers(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        check(engine.get(f"{PREP}/not-a-uuid"), "VALIDATION_FAILED", "GET", f"{PREP}/{{preparation_id}}")
        check(
            engine.delete(f"{PREP}/not-a-uuid"), "VALIDATION_FAILED", "DELETE", f"{PREP}/{{preparation_id}}"
        )
        check(
            engine.get("/v1/pdf/validations/not-a-uuid"),
            "VALIDATION_FAILED",
            "GET",
            "/v1/pdf/validations/{validation_id}",
        )


@pytest.mark.parametrize(
    ("error", "code"), [(OSError, "SERVICE_UNAVAILABLE"), (RuntimeError, "INTERNAL_ERROR")]
)
def test_503_and_500_on_retrieval_and_deletion(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, error: type[Exception], code: str
) -> None:
    """A storage failure (e.g. the SQLite lock timeout surfaces as OSError) is 503; anything
    unexpected is a sanitized 500."""
    from signport_engine.service import PreparationService
    from signport_engine.validation.service import ValidationService

    def broken(*_a: Any, **_k: Any) -> Any:
        raise error("synthetic failure")

    with api(tmp_path) as engine:
        monkeypatch.setattr(PreparationService, "get", broken)
        monkeypatch.setattr(PreparationService, "cancel", broken)
        monkeypatch.setattr(ValidationService, "get", broken)
        check(engine.get(f"{PREP}/{ZERO}"), code, "GET", f"{PREP}/{{preparation_id}}")
        check(engine.delete(f"{PREP}/{ZERO}"), code, "DELETE", f"{PREP}/{{preparation_id}}")
        check(engine.get(f"/v1/pdf/validations/{ZERO}"), code, "GET", "/v1/pdf/validations/{validation_id}")


def test_500_on_metadata_routes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from signport_engine.api.runtime import EngineRuntime

    def broken(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("synthetic failure")

    with api(tmp_path) as engine:
        monkeypatch.setattr(EngineRuntime, "policies", broken)
        monkeypatch.setattr(EngineRuntime, "capabilities", broken)
        check(engine.get("/v1/policies"), "INTERNAL_ERROR", "GET", "/v1/policies")
        check(engine.get("/v1/capabilities"), "INTERNAL_ERROR", "GET", "/v1/capabilities")


def test_403_on_every_route_when_production_receives_plain_http(tmp_path: Path) -> None:
    env = http_env(tmp_path, ENGINE_PROFILE="production", ENGINE_TRUSTED_PROXIES="10.0.0.1")
    from support.engine import service

    service(env)
    with running(env) as engine:
        for method, route in DECLARED:
            path = route.replace("{preparation_id}", ZERO).replace("{validation_id}", ZERO)
            response = _call(engine, method, path)
            check(response, "FORBIDDEN", method, route)


def _call(engine: Api, method: str, path: str) -> Any:
    if method == "GET":
        return engine.get(path)
    if method == "DELETE":
        return engine.delete(path)
    return engine.post(path, {})


def test_422_on_every_route_for_a_malformed_correlation_id(tmp_path: Path) -> None:
    """R2-03: the Guard refuses a malformed X-Correlation-Id before any route runs, health and
    metadata included; the semantics are unchanged (one UUID, otherwise VALIDATION_FAILED)."""
    with api(tmp_path) as engine:
        for method, route in DECLARED:
            path = route.replace("{preparation_id}", ZERO).replace("{validation_id}", ZERO)
            headers = [*engine.auth, ("x-correlation-id", "not-a-uuid")]
            response = engine.raw(method, path, headers=headers)
            check(response, "VALIDATION_FAILED", method, route)
            assert response.json()["details"] == [
                {"pointer": "/headers/x-correlation-id", "reason": "invalid"}
            ]


def test_the_audit_covers_all_twelve_routes() -> None:
    assert len(DECLARED) == 12
    for statuses in DECLARED.values():
        assert {"403", "422", "500"} <= statuses
