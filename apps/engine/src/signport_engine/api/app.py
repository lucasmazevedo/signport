# SPDX-License-Identifier: AGPL-3.0-or-later
"""The Engine HTTP API (P1 E9, ADR-0014): a thin FastAPI adapter over the E2-E8 services.

Exactly the 12 routes of ``packages/protocol/openapi/engine.v1.yaml``; no aliases, no
``/docs``, ``/redoc`` or ``/openapi.json`` (the P0 OpenAPI is the canonical description), no
trailing-slash redirects. Requests and responses are validated against the P0 JSON Schemas
(2020-12, resolved locally); every error is a P0 ``HttpError`` with the status and
``retryable`` of the canonical error registry, without stack traces or input values.

Order of the checks for every request: correlation id, transport (production: HTTPS as
reported by the ASGI server), service authentication (every /v1 path, known or not), route,
body limit, strict JSON, schema, then the Engine service. Health probes are unauthenticated
(P0 ``security: []``) and reveal no configuration.
"""

import contextvars
import hashlib
import hmac
import json
import logging
import math
import re
import time
import uuid
from collections.abc import AsyncGenerator, Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from typing import Any, cast

import anyio.to_thread
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from signport_engine.api.errors import MESSAGES, ApiError
from signport_engine.api.operations import canonical_sha256, code_of, idempotent, timestamp
from signport_engine.api.runtime import EngineRuntime
from signport_engine.clock import Clock
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.ids import UUID_RE, uuid7

log = logging.getLogger("signport_engine.http")
_correlation: contextvars.ContextVar[str] = contextvars.ContextVar("correlation_id", default="")
_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$")
_IDEMPOTENCY_KEY = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_JSON_TYPES = {"application/json", "application/json; charset=utf-8"}

ROUTES: tuple[tuple[str, str], ...] = (
    ("POST", "/v1/pdf/preparations"),
    ("GET", "/v1/pdf/preparations/{preparation_id}"),
    ("DELETE", "/v1/pdf/preparations/{preparation_id}"),
    ("POST", "/v1/pdf/preparations/{preparation_id}/complete"),
    ("POST", "/v1/pdf/validations"),
    ("GET", "/v1/pdf/validations/{validation_id}"),
    ("POST", "/v1/certificates/inspect"),
    ("POST", "/v1/certificates/validate"),
    ("GET", "/v1/policies"),
    ("GET", "/v1/capabilities"),
    ("GET", "/health/live"),
    ("GET", "/health/ready"),
)


# ------------------------------------------------------------------ responses
_FALLBACK = {
    "UNAUTHENTICATED": 401,
    "FORBIDDEN": 403,
    "NOT_FOUND": 404,
    "VALIDATION_FAILED": 422,
    "INTERNAL_ERROR": 500,
}


def _entry(runtime: "EngineRuntime | None", code: str) -> tuple[int, bool]:
    """(HTTP status, retryable) from the canonical registry; before the runtime exists (startup)
    only the generic codes can occur."""
    if runtime is not None and code in runtime.contract.errors:
        entry = runtime.contract.errors[code]
        return entry.http_status, entry.retryable
    return _FALLBACK.get(code, 503), code == "SERVICE_UNAVAILABLE"


def error_response(
    runtime: "EngineRuntime | None", code: str, correlation_id: str, details: tuple[dict[str, str], ...] = ()
) -> JSONResponse:
    status, retryable = _entry(runtime, code)
    body: dict[str, object] = {
        "code": code,
        "message": MESSAGES[code],
        "correlation_id": correlation_id,
        "retryable": retryable,
    }
    if details:
        body["details"] = list(details)[:50]
    return _json(status, body, correlation_id)


def _json(status: int, body: object, correlation_id: str) -> JSONResponse:
    return JSONResponse(
        body,
        status_code=status,
        headers={"X-Correlation-Id": correlation_id, "Cache-Control": "no-store"},
    )


_code_of = code_of


# ------------------------------------------------------------------ ASGI guard
class Guard:
    """Outermost ASGI layer: correlation id, transport check, logging and the last-resort
    mapping of any exception to a sanitized ``HttpError``."""

    def __init__(self, app: ASGIApp, runtime_ref: Callable[[], EngineRuntime | None]) -> None:
        self._app = app
        self._runtime = runtime_ref

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return
        started = time.monotonic()
        headers = [(k.decode("latin-1").lower(), v) for k, v in scope.get("headers", [])]
        supplied = [v for k, v in headers if k == "x-correlation-id"]
        correlation = str(uuid.uuid4())
        bad_correlation = False
        if supplied:
            value = supplied[0].decode("latin-1")
            if len(supplied) == 1 and UUID_RE.fullmatch(value):
                correlation = value
            else:
                bad_correlation = True
        token = _correlation.set(correlation)
        scope.setdefault("state", {})["correlation_id"] = correlation
        status_box: dict[str, Any] = {"status": 500, "code": "", "started": False}

        async def sending(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_box["status"] = message["status"]
                status_box["started"] = True
                raw = [(k, v) for k, v in message.get("headers", []) if k.lower() != b"x-correlation-id"]
                raw.append((b"x-correlation-id", correlation.encode("ascii")))
                message = {**message, "headers": raw}
            await send(message)

        try:
            runtime = self._runtime()
            if bad_correlation:
                raise ApiError(
                    "VALIDATION_FAILED", ({"pointer": "/headers/x-correlation-id", "reason": "invalid"},)
                )
            # EXC-01: production requires HTTPS on EVERY route, health probes included (P0
            # "security: []" means unauthenticated, not exempt from TLS). Probes use HTTPS.
            if runtime is not None and runtime.http.requires_https and scope.get("scheme") != "https":
                # The scheme comes from the ASGI server: TLS it terminated, or X-Forwarded-Proto
                # honoured only from ENGINE_TRUSTED_PROXIES. A configured https URL proves nothing.
                raise ApiError("FORBIDDEN")
            await self._app(scope, receive, sending)
        except Exception as exc:  # noqa: BLE001 - mapped to a sanitized HttpError below
            code = _code_of(exc)
            status_box["code"] = code
            if code == ErrorCode.INTERNAL_ERROR.value:
                log.error("internal failure", extra={"error_type": type(exc).__name__})
            if not status_box["started"]:  # a handler may already have answered (then re-raised)
                details = exc.details if isinstance(exc, ApiError) else ()
                await error_response(self._runtime(), code, correlation, details)(scope, receive, sending)
        finally:
            route = scope.get("route")
            log.info(
                "request",
                extra={
                    "correlation_id": correlation,
                    "method": scope.get("method"),
                    "route": getattr(route, "path", "<unmatched>"),
                    "status": status_box["status"],
                    "duration_ms": round((time.monotonic() - started) * 1000, 1),
                    "error_code": status_box["code"] or None,
                },
            )
            _correlation.reset(token)


# ------------------------------------------------------------------ request helpers
def authenticate(request: Request, runtime: EngineRuntime) -> None:
    """Exactly one ``Authorization: Bearer <token>``; constant-time comparison of digests."""
    values = request.headers.getlist("authorization")
    if len(values) != 1:
        raise ApiError("UNAUTHENTICATED")
    scheme, _, credential = values[0].partition(" ")
    if scheme.lower() != "bearer" or not credential or " " in credential.strip(" "):
        raise ApiError("UNAUTHENTICATED")
    given = hashlib.sha256(credential.strip(" ").encode("utf-8", "surrogateescape")).digest()
    if not hmac.compare_digest(given, runtime.token_sha256):
        raise ApiError("UNAUTHENTICATED")


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:  # json has already decoded escapes: "a" and "a" collide here
            raise ValueError("duplicate member")
        out[key] = value
    return out


def _no_constant(_: str) -> object:
    raise ValueError("non-finite number")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # "1e999" overflows to inf without being a NaN/Infinity literal
        raise ValueError("non-finite number")
    return value


def _no_surrogates(value: object, depth: int = 0) -> bool:
    """Escaped lone surrogates ("\\ud800") decode to unencodable strings: refuse them as input."""
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return True
    if isinstance(value, dict):
        items = cast(dict[str, object], value)
        return all(_no_surrogates(k, depth + 1) and _no_surrogates(v, depth + 1) for k, v in items.items())
    if isinstance(value, list):
        return all(_no_surrogates(v, depth + 1) for v in cast(list[object], value))
    return True


async def read_json(request: Request, runtime: EngineRuntime) -> dict[str, Any]:
    """Bounded read (actual bytes, not only Content-Length), then strict JSON: UTF-8, no
    duplicate members, no NaN/Infinity, an object at the top level."""
    limit = runtime.http.max_body_bytes
    content_type = request.headers.getlist("content-type")
    if len(content_type) != 1 or content_type[0].lower().replace(" ", "") not in {
        t.replace(" ", "") for t in _JSON_TYPES
    }:
        raise ApiError(
            "VALIDATION_FAILED", ({"pointer": "/headers/content-type", "reason": "not application/json"},)
        )
    encodings = request.headers.getlist("content-encoding")
    if len(encodings) > 1 or (encodings and encodings[0].lower() != "identity"):
        raise ApiError(
            "VALIDATION_FAILED", ({"pointer": "/headers/content-encoding", "reason": "not accepted"},)
        )
    declared = request.headers.getlist("content-length")
    if len(declared) > 1 or (declared and not declared[0].isdigit()):
        raise ApiError("VALIDATION_FAILED", ({"pointer": "/headers/content-length", "reason": "invalid"},))
    if declared and int(declared[0]) > limit:
        raise ApiError("PAYLOAD_TOO_LARGE")  # refused before reading anything
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:  # chunked or lying Content-Length: never buffer past the limit
            raise ApiError("PAYLOAD_TOO_LARGE")
        chunks.append(chunk)
    if declared and total != int(declared[0]):
        raise ApiError("VALIDATION_FAILED", ({"pointer": "/headers/content-length", "reason": "mismatch"},))
    return parse_json(b"".join(chunks))


def parse_json(raw: bytes) -> dict[str, Any]:
    """Strict JSON of a request body: UTF-8, no duplicate members, no NaN/Infinity or overflowing
    numbers, no lone surrogates, an object at the top level. Any violation is VALIDATION_FAILED
    (never a 500)."""
    try:
        doc = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_no_constant,
            parse_float=_finite_float,
        )
        if not _no_surrogates(doc):
            raise ValueError("lone surrogate")
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ApiError("VALIDATION_FAILED", ({"pointer": "", "reason": "not strict JSON"},)) from None
    if not isinstance(doc, dict):
        raise ApiError("VALIDATION_FAILED", ({"pointer": "", "reason": "not a JSON object"},))
    return cast(dict[str, Any], doc)


def check(runtime: EngineRuntime, name: str, instance: object) -> None:
    problems = runtime.contract.problems(name, instance)
    if problems:
        raise ApiError("VALIDATION_FAILED", tuple(problems))


def path_id(value: str, name: str) -> str:
    if not UUID_RE.fullmatch(value):
        raise ApiError("VALIDATION_FAILED", ({"pointer": f"/path/{name}", "reason": "violates 'pattern'"},))
    return value


def idempotency_key(request: Request) -> str | None:
    values = request.headers.getlist("idempotency-key")
    if not values:
        return None
    if len(values) != 1 or not _IDEMPOTENCY_KEY.fullmatch(values[0]):
        raise ApiError("VALIDATION_FAILED", ({"pointer": "/headers/idempotency-key", "reason": "invalid"},))
    return values[0]


# ------------------------------------------------------------------ application
def create_app(
    env: Mapping[str, str], *, clock: Clock | None = None, worker_command: Sequence[str] | None = None
) -> ASGIApp:
    """Build the ASGI application. The runtime is opened in the lifespan; a configuration or
    integrity failure aborts startup (uvicorn exits) instead of serving degraded requests.
    ``clock`` and ``worker_command`` are Python-level test hooks only (never configuration):
    an injected clock needs ``ENGINE_ISOLATION=inline``; a test worker command installs the
    synthetic normative basis before running the production worker."""
    holder: dict[str, EngineRuntime] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
        try:
            runtime = EngineRuntime(env, clock=clock, worker_command=worker_command)
        except Exception as error:
            # uvicorn receives a startup failure as traceback text, which the server withholds.
            kind = type(error).__name__
            if isinstance(error, EngineError):
                log.error("startup_failed", extra={"error_type": kind, "error_code": error.code})
            else:
                log.error("startup_failed", extra={"error_type": kind})
            raise
        holder["runtime"] = runtime
        log.info("runtime_initialized")  # not availability: the port is bound afterwards
        try:
            yield
        finally:
            holder.clear()
            await anyio.to_thread.run_sync(runtime.close)  # running operations finish and persist

    app = FastAPI(
        title="SignPort Engine",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        redirect_slashes=False,
        lifespan=lifespan,
    )

    def runtime() -> EngineRuntime:
        current = holder.get("runtime")
        if current is None:
            raise ApiError("SERVICE_UNAVAILABLE")
        return current

    def corr(request: Request) -> str:
        return cast(str, request.scope.get("state", {}).get("correlation_id", ""))

    def respond(request: Request, status: int, name: str, body: dict[str, object]) -> JSONResponse:
        rt = runtime()
        if not rt.contract.is_valid(name, body):  # never emit a body outside the contract
            log.error("response violates the contract", extra={"schema": name})
            raise ApiError("INTERNAL_ERROR")
        return _json(status, body, corr(request))

    async def protected(request: Request) -> EngineRuntime:
        rt = runtime()
        authenticate(request, rt)
        return rt

    async def handled(request: Request, exc: Exception) -> Response:
        code = _code_of(exc)
        if code == ErrorCode.INTERNAL_ERROR.value:
            log.error("internal failure", extra={"error_type": type(exc).__name__})
        details = exc.details if isinstance(exc, ApiError) else ()
        return error_response(holder.get("runtime"), code, corr(request), details)

    for kind in (ApiError, EngineError, StateIntegrityError, ConfigurationError, OSError, Exception):
        app.add_exception_handler(kind, handled)

    @app.exception_handler(StarletteHTTPException)
    async def not_found(request: Request, exc: StarletteHTTPException) -> Response:  # pyright: ignore[reportUnusedFunction]
        # Unknown path or method: authenticate first on /v1 (no route enumeration), then 404.
        # 405 is answered as 404 too: the contract has no method-level error and the route set
        # is not disclosed.
        rt = holder.get("runtime")
        if request.url.path == "/v1" or request.url.path.startswith("/v1/"):
            try:
                authenticate(request, runtime())
            except ApiError as denied:
                return error_response(rt, denied.code, corr(request))
        code = "NOT_FOUND" if exc.status_code in (404, 405) else "VALIDATION_FAILED"
        return error_response(rt, code, corr(request))

    # -------------------------------------------------------------- preparations
    @app.post("/v1/pdf/preparations")
    async def create_preparation(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        key = idempotency_key(request)
        body = await read_json(request, rt)
        check(rt, "CreatePreparationRequest", body)
        # E10.2: parsing of the certificate, the chain and the PDF happens in the isolated
        # worker; the resource id is chosen here, before the effect (reserved with the key)
        out = await rt.execute("create-preparation", {"body": body, "key": key, "resource_id": uuid7()})
        return respond(request, 201, "Preparation", out)

    @app.get("/v1/pdf/preparations/{preparation_id}")
    async def get_preparation(request: Request, preparation_id: str) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        pid = path_id(preparation_id, "preparation_id")
        out = await rt.run(lambda: rt.engine.get(pid).to_p0())
        return respond(request, 200, "Preparation", out)

    @app.delete("/v1/pdf/preparations/{preparation_id}")
    async def cancel_preparation(request: Request, preparation_id: str) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        pid = path_id(preparation_id, "preparation_id")
        record = await rt.run(lambda: rt.engine.cancel(pid))
        if record.status.value != "cancelled":  # unreachable: cancel refuses other outcomes
            raise ApiError("CONFLICT")
        return respond(
            request, 200, "CancelPreparationResponse", {"preparation_id": pid, "status": "cancelled"}
        )

    @app.post("/v1/pdf/preparations/{preparation_id}/complete")
    async def complete_preparation(request: Request, preparation_id: str) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        pid = path_id(preparation_id, "preparation_id")
        key = idempotency_key(request)
        body = await read_json(request, rt)
        check(rt, "CompletePreparationRequest", body)
        out = await rt.execute("complete-preparation", {"body": body, "key": key, "preparation_id": pid})
        return respond(request, 200, "CompletePreparationResponse", out)

    # -------------------------------------------------------------- validations
    @app.post("/v1/pdf/validations")
    async def create_validation(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        key = idempotency_key(request)
        body = await read_json(request, rt)
        check(rt, "CreateValidationRequest", body)
        out = await rt.execute("create-validation", {"body": body, "key": key, "resource_id": uuid7()})
        return respond(request, 202, "ValidationAccepted", out)

    @app.get("/v1/pdf/validations/{validation_id}")
    async def get_validation(request: Request, validation_id: str) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        vid = path_id(validation_id, "validation_id")
        out = await rt.run(lambda: rt.validation.get(vid).to_p0())
        return respond(request, 200, "ValidationReport", out)

    # -------------------------------------------------------------- certificates
    @app.post("/v1/certificates/inspect")
    async def inspect_certificate(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        body = await read_json(request, rt)
        check(rt, "InspectCertificateRequest", body)
        out = await rt.execute("inspect-certificate", {"body": body})
        return respond(request, 200, "CertificateInfo", out)

    @app.post("/v1/certificates/validate")
    async def validate_certificate(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        body = await read_json(request, rt)
        check(rt, "ValidateCertificateRequest", body)
        out = await rt.execute("validate-certificate", {"body": body})
        return respond(request, 200, "CertificateValidation", out)

    # -------------------------------------------------------------- metadata
    @app.get("/v1/policies")
    async def list_policies(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        return respond(request, 200, "PolicyList", {"policies": rt.policies()})

    @app.get("/v1/capabilities")
    async def get_capabilities(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        return respond(request, 200, "Capabilities", rt.capabilities())

    # -------------------------------------------------------------- health (unauthenticated)
    @app.get("/health/live")
    async def live(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        if holder.get("runtime") is None:  # liveness answers before/after the runtime exists
            return _json(200, {"status": "ok"}, corr(request))
        return respond(request, 200, "Liveness", {"status": "ok"})  # contract-checked too

    @app.get("/health/ready")
    async def ready(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = holder.get("runtime")
        if rt is None:
            body: dict[str, object] = {
                "status": "not_ready",
                "checks": {"storage": "failing", "trust_bundle": "failing", "state_store": "failing"},
            }
            return _json(503, body, corr(request))
        report = await rt.readiness_cached()
        return respond(request, 200 if report.ready else 503, "Readiness", report.to_p0())

    return Guard(app, lambda: holder.get("runtime"))


__all__ = ["ROUTES", "canonical_sha256", "create_app", "idempotent", "timestamp", "uuid7"]
