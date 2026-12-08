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

import base64
import binascii
import contextvars
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
import time
import uuid
from collections.abc import AsyncGenerator, Callable, Mapping
from contextlib import asynccontextmanager
from typing import Any, cast

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import ClientDisconnect
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from signport_engine.api.errors import MESSAGES, ApiError
from signport_engine.api.runtime import EngineRuntime
from signport_engine.api.storage import ARTIFACT_REF
from signport_engine.clock import Clock
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.ids import UUID_RE
from signport_engine.persistence.repository import IdempotencyRecord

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


def _code_of(exc: BaseException) -> str:
    if isinstance(exc, ClientDisconnect):
        return "VALIDATION_FAILED"  # the client is gone: nothing reaches it, nothing internal
    if isinstance(exc, ApiError):
        return exc.code
    if isinstance(exc, EngineError):
        return exc.code.value
    if isinstance(exc, ConfigurationError | OSError):
        return ErrorCode.SERVICE_UNAVAILABLE.value
    return ErrorCode.INTERNAL_ERROR.value  # StateIntegrityError and anything unexpected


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
            # Health probes are exempt: unauthenticated, no data, no credential (P0 security: []),
            # reachable only inside the private network, and orchestrators often probe over HTTP.
            probe = scope.get("path") in {"/health/live", "/health/ready"}
            if (
                runtime is not None
                and runtime.http.requires_https
                and scope.get("scheme") != "https"
                and not probe
            ):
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
    if request.headers.get("content-encoding", "identity").lower() != "identity":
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
    raw = b"".join(chunks)
    try:
        doc = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_reject_duplicates,
            parse_constant=_no_constant,
        )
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


def b64(value: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ApiError("VALIDATION_FAILED") from None


def timestamp(value: str) -> dt.datetime:
    if not _TIMESTAMP.fullmatch(value):
        raise ApiError("VALIDATION_FAILED")
    try:
        return dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ApiError("VALIDATION_FAILED") from None


def canonical_sha256(value: object) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ idempotency
def idempotent(
    runtime: EngineRuntime,
    key: str | None,
    scope: str,
    body: Mapping[str, Any],
    produce: Callable[[], str],
    replay: Callable[[str], dict[str, object]],
    *,
    discard: Callable[[str], None] | None = None,
) -> tuple[dict[str, object], bool]:
    """Blocking (worker thread). Returns (response body, replayed). A key is bound, persistently
    and atomically, to its scope (operation and path parameters) and the canonical request; the
    same key with a different request is IDEMPOTENCY_CONFLICT, before any effect. Two concurrent
    first uses both run; the first binding wins and the loser's own resource is discarded."""
    if key is None:
        resource = produce()
        return replay(resource), False
    repo = runtime.engine.repository
    key_sha = hashlib.sha256(key.encode("ascii")).hexdigest()
    request_sha = canonical_sha256({"scope": scope, "body": body})
    retention = dt.timedelta(seconds=runtime.engine.settings.idempotency_retention_seconds)
    # Same maintenance lock, keyring freshness check and error mapping as every operation.
    with runtime.engine.operation():
        existing = repo.idempotency_get(scope, key_sha, valid_after=runtime.now() - retention)
    if existing is not None:
        if not hmac.compare_digest(existing.request_sha256, request_sha):
            raise ApiError("IDEMPOTENCY_CONFLICT")
        return replay(existing.resource_id), True
    resource = produce()
    now = runtime.now().astimezone(dt.UTC)
    with runtime.engine.operation():
        bound = repo.idempotency_bind(
            IdempotencyRecord(scope, key_sha, request_sha, resource, now), valid_after=now - retention
        )
    if bound.resource_id != resource and discard is not None:  # a concurrent first use won
        discard(resource)
    if not hmac.compare_digest(bound.request_sha256, request_sha):
        raise ApiError("IDEMPOTENCY_CONFLICT")
    if bound.resource_id != resource:
        return replay(bound.resource_id), True
    return replay(resource), False


# ------------------------------------------------------------------ application
def create_app(env: Mapping[str, str], *, clock: Clock | None = None) -> ASGIApp:
    """Build the ASGI application. The runtime is opened in the lifespan; a configuration or
    integrity failure aborts startup (uvicorn exits) instead of serving degraded requests."""
    holder: dict[str, EngineRuntime] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
        holder["runtime"] = EngineRuntime(env, clock=clock)
        try:
            yield
        finally:
            holder.clear()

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
        certificate = b64(body["certificate_der_b64"])
        chain = tuple(b64(c) for c in body["chain_der_b64"])
        expires = timestamp(body["expires_at"])

        def produce() -> str:
            pdf = rt.storage.read(body["storage_ref"])
            view = rt.sync(
                lambda: rt.engine.prepare(
                    pdf,
                    document_version_id=body["document_version_id"],
                    expected_document_sha256=body["document_sha256"],
                    certificate_der=certificate,
                    chain_der=chain,
                    policy=body["policy"],
                    digest_algorithm=body["digest_algorithm"],
                    signature_algorithm=body["signature_algorithm"],
                    expires_at=expires,
                )
            )
            return cast(Any, view).record.preparation_id

        def discard(pid: str) -> None:
            rt.engine.cancel(pid)

        out, _ = await rt.run(
            lambda: idempotent(
                rt,
                key,
                "create-preparation",
                body,
                produce,
                lambda pid: rt.engine.get(pid).to_p0(),
                discard=discard,
            )
        )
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
        signature = b64(body["signature_b64"])

        def complete() -> dict[str, object]:
            # The E4/E6/E7b service does everything (binding, verification before the claim,
            # lease, CAS, fencing, normative re-authentication, durable authorization within
            # its decision window, publication, recovery); it is idempotent for the same
            # (preparation, attempt, signature), so a lost response is reconciled by retrying.
            result = cast(
                Any,
                rt.sync(
                    lambda: rt.engine.complete(
                        pid,
                        attempt_id=body["attempt_id"],
                        signature=signature,
                        signature_algorithm=body["signature_algorithm"],
                        certificate_sha256=body["certificate_sha256"],
                    )
                ),
            )
            out = cast(dict[str, Any], result.to_p0())
            # Delivery to the Hub: the decrypted artifact at its artifact_ref in the shared
            # storage (atomic, idempotent; the encrypted copy stays authoritative).
            rt.storage.export(out["artifact"]["artifact_ref"], rt.engine.read_artifact(pid))
            return out

        def produce() -> str:
            complete()
            return pid

        out, _ = await rt.run(
            lambda: idempotent(rt, key, f"complete:{pid}", body, produce, lambda _: complete())
        )
        return respond(request, 200, "CompletePreparationResponse", out)

    # -------------------------------------------------------------- validations
    @app.post("/v1/pdf/validations")
    async def create_validation(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        key = idempotency_key(request)
        body = await read_json(request, rt)
        check(rt, "CreateValidationRequest", body)
        ref: str = body["artifact_ref"]
        expected_sha256: str = body["expected_sha256"]
        expected_policy: str | None = body.get("expected_policy")
        expected_certificate: str | None = body.get("expected_certificate_sha256")

        def produce() -> str:
            if ARTIFACT_REF.fullmatch(ref):  # an artifact of this Engine: its encrypted copy
                try:
                    report = rt.sync(
                        lambda: rt.validation.validate_artifact(
                            ref,
                            expected_sha256=expected_sha256,
                            expected_policy=expected_policy,
                            expected_certificate_sha256=expected_certificate,
                        )
                    )
                except EngineError as exc:
                    if exc.code is ErrorCode.NOT_FOUND:
                        raise ApiError("STORAGE_REF_INVALID") from None
                    raise
            else:  # any other authorized key of the shared storage (bounded read)
                pdf = rt.storage.read(ref)
                report = rt.sync(
                    lambda: rt.validation.validate_pdf(
                        pdf,
                        expected_sha256=expected_sha256,
                        expected_policy=expected_policy,
                        expected_certificate_sha256=expected_certificate,
                    )
                )
            return cast(Any, report).validation_id

        def replay(vid: str) -> dict[str, object]:
            return {"validation_id": vid, "status": rt.validation.get(vid).status.value}

        out, _ = await rt.run(lambda: idempotent(rt, key, "create-validation", body, produce, replay))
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
        der = b64(body["certificate_der_b64"])
        out = await rt.run(lambda: rt.certificates.inspect(der))
        return respond(request, 200, "CertificateInfo", out)

    @app.post("/v1/certificates/validate")
    async def validate_certificate(request: Request) -> Response:  # pyright: ignore[reportUnusedFunction]
        rt = await protected(request)
        body = await read_json(request, rt)
        check(rt, "ValidateCertificateRequest", body)
        der = b64(body["certificate_der_b64"])
        chain = tuple(b64(c) for c in body["chain_der_b64"])
        moment = timestamp(body["validation_time"]) if "validation_time" in body else None
        out = await rt.run(
            lambda: cast(
                dict[str, object],
                rt.sync(lambda: rt.certificates.validate(der, chain, validation_time=moment)),
            )
        )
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
        return _json(200, {"status": "ok"}, corr(request))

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


__all__ = ["ROUTES", "create_app"]
