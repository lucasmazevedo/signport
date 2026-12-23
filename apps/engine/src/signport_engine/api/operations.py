# SPDX-License-Identifier: AGPL-3.0-or-later
"""Engine operations behind the HTTP routes (P1 E9; isolated in E10.2).

Every operation that parses untrusted input (PDFs, certificates, CMS, signatures) or runs
expensive cryptography is a function ``(services, payload) -> JSON body`` registered in
``OPERATIONS``. The payload is the request body already validated against the P0 schema plus
the values the route decided (idempotency key, resource id chosen before the effect, path ids):
plain JSON, so the same function runs either in an isolated worker process (production, see
``api/isolation.py`` and ``api/worker.py``) or, only in the ``test``/``development`` profiles,
in a thread of the HTTP process. There is no other path to these services from HTTP.

Reads of the Engine's own authenticated state (GET preparation/validation, cancel) parse no
untrusted document and stay in the HTTP process, under the same admission bound.
"""

import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
import logging
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from starlette.requests import ClientDisconnect

from signport_engine.api.errors import ApiError
from signport_engine.api.storage import ARTIFACT_REF, SharedStorage
from signport_engine.clock import Clock
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode
from signport_engine.persistence.repository import IdempotencyRecord
from signport_engine.service import PreparationService, open_engine
from signport_engine.validation.lab_evidence import load_lab_evidence, require_profile_matches_trust
from signport_engine.validation.policy import ICP_BRASIL_PROFILE
from signport_engine.validation.service import CertificateService, ValidationService
from signport_engine.validation.trust import TrustStore, load_trust_store_from_env

log = logging.getLogger("signport_engine.http")
_TIMESTAMP = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z$")


# ------------------------------------------------------------------ services
@dataclass
class Services:
    """The E2-E8 services one process uses (HTTP process or worker)."""

    engine: PreparationService
    trust: TrustStore
    validation: ValidationService
    certificates: CertificateService
    storage: SharedStorage

    def now(self) -> dt.datetime:
        return self.engine.clock.now()

    @staticmethod
    def sync(coroutine_factory: Callable[[], object]) -> object:
        """Run one async Engine call on a private event loop (worker thread or process)."""
        import asyncio

        return asyncio.run(coroutine_factory())  # type: ignore[arg-type]


def open_services(env: Mapping[str, str], *, storage_dir: Path, clock: Clock | None = None) -> Services:
    """Open the services fail closed (no silent key generation, no in-memory fallback, no reset
    of the authenticated catalog or the normative checkpoint: all inherited from ``open_engine``)."""
    engine = open_engine(env, clock=clock)
    trust = load_trust_store_from_env(env)  # mandatory and verified (fail closed)
    require_profile_matches_trust(env, trust)  # a laboratory bundle only in the test profile
    lab_evidence = load_lab_evidence(env, trust)  # None unless the laboratory profile is configured
    # Certificates are evaluated under the ICP-Brasil profile, the only profile this API signs
    # and validates for (E7c); trust only from the versioned bundle.
    return Services(
        engine=engine,
        trust=trust,
        validation=ValidationService(engine, trust, lab_evidence=lab_evidence),  # as open_validation (E5a)
        certificates=CertificateService(
            trust,
            engine.clock,
            profile=ICP_BRASIL_PROFILE,
            settings=engine.settings,
            lab_evidence=lab_evidence,
        ),
        storage=SharedStorage(storage_dir, max_bytes=engine.settings.max_pdf_bytes),
    )


# ------------------------------------------------------------------ value parsing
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


def code_of(exc: BaseException) -> str:
    """The P0 error code of a failure (never a message, a value or a stack trace)."""
    if isinstance(exc, ClientDisconnect):
        return "VALIDATION_FAILED"  # the client is gone: nothing reaches it, nothing internal
    if isinstance(exc, ApiError):
        return exc.code
    if isinstance(exc, EngineError):
        return exc.code.value
    if isinstance(exc, ConfigurationError | OSError):
        return ErrorCode.SERVICE_UNAVAILABLE.value
    return ErrorCode.INTERNAL_ERROR.value  # StateIntegrityError and anything unexpected


# ------------------------------------------------------------------ idempotency
def idempotent(
    runtime: Services,
    key: str | None,
    scope: str,
    body: Mapping[str, Any],
    resource_id: str,
    produce: Callable[[str], object],
    exists: Callable[[str], bool],
    replay: Callable[[str], dict[str, object]],
    *,
    concurrent_safe: bool = False,
) -> tuple[dict[str, object], bool]:
    """Blocking. Returns (response body, replayed).

    E9-REV-03. The key is RESERVED, persistently and atomically, BEFORE any effect: bound to its
    scope (operation and path parameters), the canonical request and the resource id chosen
    before the effect (``resource_id``). Hence:
    - a different request with the same key is IDEMPOTENCY_CONFLICT before any effect;
    - two first uses: one reservation wins, the other never runs its effect (conflict, or
      SERVICE_UNAVAILABLE while the winner's lease is live);
    - a retry after a crash (or a lost response) reconciles the SAME resource id: replayed when
      it exists, re-run with the same id when the original owner's lease expired (the
      repository refuses a second resource with that id, so nothing is ever duplicated);
    - E9-R2-02: an unresolved reservation is never replaced or purged by age (retention applies
      to bound records only), and only its original reserver frees it on failure.
    ``concurrent_safe``: the effect is itself idempotent for the same request (completion,
    E4), so a retry need not wait for the lease. Each repository call is a short transaction
    under ``engine.operation()``; no transaction spans the effect.
    E10.2: a worker killed at any point (deadline, CPU or memory limit) is a crash: the
    reservation stays and is reconciled exactly as above (the lease outlives the deadline).
    """
    if key is None:
        produce(resource_id)
        return replay(resource_id), False
    engine = runtime.engine
    repo = engine.repository
    settings = engine.settings
    now = runtime.now().astimezone(dt.UTC).replace(microsecond=0)
    lease = dt.timedelta(seconds=settings.idempotency_lease_seconds)
    valid_after = now - dt.timedelta(seconds=settings.idempotency_retention_seconds)
    mine = IdempotencyRecord(
        scope=scope,
        key_sha256=hashlib.sha256(key.encode("ascii")).hexdigest(),
        request_sha256=canonical_sha256({"scope": scope, "body": body}),
        resource_id=resource_id,
        created_at=now,
        state="reserved",
        lease_until=now + lease,
    )
    with engine.operation():
        current, owned = repo.idempotency_reserve(mine, valid_after=valid_after)
    if not owned:
        if not hmac.compare_digest(current.request_sha256, mine.request_sha256):
            raise ApiError("IDEMPOTENCY_CONFLICT")  # before any effect
        if current.state == "bound" or exists(current.resource_id):
            if current.state != "bound":
                with engine.operation():
                    repo.idempotency_mark_bound(current)
            return replay(current.resource_id), True
        if not concurrent_safe:
            if current.lease_until > now:
                raise ApiError("SERVICE_UNAVAILABLE")  # the original is (or may be) still running
            with engine.operation():
                taken = repo.idempotency_take_over(current, lease_until=now + lease, now=now)
            if taken is None:
                raise ApiError("SERVICE_UNAVAILABLE")  # another retry took it over first
            current = taken
    # E9-R2-02: only the ORIGINAL reserver may free the key on failure. After a takeover (or for
    # a concurrent retry) an earlier owner may still produce the resource under this id, so the
    # reservation is kept: its lease expires and a retry reconciles the same id. Freeing it would
    # let a later request reserve a new id and create a second resource.
    may_release = owned
    rid = current.resource_id
    try:
        produce(rid)
    except EngineError as exc:
        if exc.code is ErrorCode.CONFLICT:
            if not exists(rid):
                # the id is in use by another owner (still running, or a crash orphan until the
                # E4 orphan cleanup): keep the reservation, never start a second resource
                raise ApiError("SERVICE_UNAVAILABLE") from None
            # produced meanwhile (an earlier owner finishing late): reconcile it below
        else:
            if may_release:
                _release_unless_produced(runtime, current, exists)
            raise
    except BaseException:
        if may_release:
            _release_unless_produced(runtime, current, exists)
        raise
    with engine.operation():
        repo.idempotency_mark_bound(current)
    return replay(rid), not owned


def _release_unless_produced(
    runtime: Services, current: IdempotencyRecord, exists: Callable[[str], bool]
) -> None:
    """A failed effect that produced nothing frees its key (a retry runs again, e.g. after a
    transient 503); if the resource exists after all, the reservation stays (it is replayed)."""
    try:
        if exists(current.resource_id):
            return
        with runtime.engine.operation():
            runtime.engine.repository.idempotency_release(current)
    except Exception:  # noqa: BLE001 - best effort; the lease expiry is the fallback
        log.warning("idempotency reservation not released", extra={"error_type": "release"})


# ------------------------------------------------------------------ operations
def create_preparation(svc: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    body: dict[str, Any] = payload["body"]
    certificate = b64(body["certificate_der_b64"])
    chain = tuple(b64(c) for c in body["chain_der_b64"])
    expires = timestamp(body["expires_at"])

    def produce(pid: str) -> None:
        pdf = svc.storage.read(body["storage_ref"])
        svc.sync(
            lambda: svc.engine.prepare(
                pdf,
                document_version_id=body["document_version_id"],
                expected_document_sha256=body["document_sha256"],
                certificate_der=certificate,
                chain_der=chain,
                policy=body["policy"],
                digest_algorithm=body["digest_algorithm"],
                signature_algorithm=body["signature_algorithm"],
                expires_at=expires,
                preparation_id=pid,
            )
        )

    def exists(pid: str) -> bool:
        try:
            svc.engine.get(pid)
        except EngineError as exc:
            if exc.code is ErrorCode.NOT_FOUND:
                return False
            raise
        return True

    out, _ = idempotent(
        svc,
        payload["key"],
        "create-preparation",
        body,
        payload["resource_id"],  # chosen before the effect (reserved with the key)
        produce,
        exists,
        lambda pid: svc.engine.get(pid).to_p0(),
    )
    return out


def complete_preparation(svc: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    body: dict[str, Any] = payload["body"]
    pid: str = payload["preparation_id"]
    signature = b64(body["signature_b64"])

    def complete() -> dict[str, object]:
        # The E4/E6/E7b service does everything (binding, verification before the claim,
        # lease, CAS, fencing, normative re-authentication, durable authorization within
        # its decision window, publication, recovery); it is idempotent for the same
        # (preparation, attempt, signature), so a lost response is reconciled by retrying.
        result = cast(
            Any,
            svc.sync(
                lambda: svc.engine.complete(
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
        # storage (atomic, idempotent; the encrypted copy stays authoritative). The response
        # is only produced after the export is durable.
        svc.storage.export(out["artifact"]["artifact_ref"], svc.engine.read_artifact(pid))
        return out

    def completed(_: str) -> bool:
        return svc.engine.get(pid).record.status.value == "completed"

    out, _ = idempotent(
        svc,
        payload["key"],
        f"complete:{pid}",
        body,
        pid,
        lambda _: complete(),  # the effect (E4: idempotent for the same request)
        completed,
        lambda _: complete(),  # replay = the same idempotent call (no new effect)
        concurrent_safe=True,
    )
    return out


def create_validation(svc: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    body: dict[str, Any] = payload["body"]
    ref: str = body["artifact_ref"]
    expected_sha256: str = body["expected_sha256"]
    expected_policy: str | None = body.get("expected_policy")
    expected_certificate: str | None = body.get("expected_certificate_sha256")

    def produce(vid: str) -> None:
        if ARTIFACT_REF.fullmatch(ref):  # an artifact of this Engine: its encrypted copy
            try:
                svc.sync(
                    lambda: svc.validation.validate_artifact(
                        ref,
                        expected_sha256=expected_sha256,
                        expected_policy=expected_policy,
                        expected_certificate_sha256=expected_certificate,
                        validation_id=vid,
                    )
                )
            except EngineError as exc:
                if exc.code is ErrorCode.NOT_FOUND:
                    raise ApiError("STORAGE_REF_INVALID") from None
                raise
        else:  # any other authorized key of the shared storage (bounded read)
            pdf = svc.storage.read(ref)
            svc.sync(
                lambda: svc.validation.validate_pdf(
                    pdf,
                    expected_sha256=expected_sha256,
                    expected_policy=expected_policy,
                    expected_certificate_sha256=expected_certificate,
                    validation_id=vid,
                )
            )

    def exists(vid: str) -> bool:
        try:
            svc.engine.repository.get_validation(vid)
        except EngineError as exc:
            if exc.code is ErrorCode.NOT_FOUND:
                return False
            raise
        return True

    def replay(vid: str) -> dict[str, object]:
        return {"validation_id": vid, "status": svc.validation.get(vid).status.value}

    out, _ = idempotent(
        svc, payload["key"], "create-validation", body, payload["resource_id"], produce, exists, replay
    )
    return out


def inspect_certificate(svc: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    return svc.certificates.inspect(b64(payload["body"]["certificate_der_b64"]))


def validate_certificate(svc: Services, payload: Mapping[str, Any]) -> dict[str, object]:
    body: dict[str, Any] = payload["body"]
    der = b64(body["certificate_der_b64"])
    chain = tuple(b64(c) for c in body["chain_der_b64"])
    moment = timestamp(body["validation_time"]) if "validation_time" in body else None
    return cast(
        dict[str, object], svc.sync(lambda: svc.certificates.validate(der, chain, validation_time=moment))
    )


Operation = Callable[[Services, Mapping[str, Any]], dict[str, object]]

# The complete set of isolated operations (E10.2). The value of ``LIMIT_CODES`` is the P0 code
# answered when the operation exceeds its CPU or memory budget (a declared processing limit
# over the input, registry: "limits exceeded"); a wall-clock deadline is SERVICE_UNAVAILABLE.
OPERATIONS: dict[str, Operation] = {
    "create-preparation": create_preparation,
    "complete-preparation": complete_preparation,
    "create-validation": create_validation,
    "inspect-certificate": inspect_certificate,
    "validate-certificate": validate_certificate,
}
LIMIT_CODES: dict[str, str] = {
    "create-preparation": "DOCUMENT_INVALID",
    # E10 review M1: a completion killed by a limit may already have durable effects (claim,
    # publication authorization): never a final answer; the idempotent retry reconciles
    "complete-preparation": "SERVICE_UNAVAILABLE",
    "create-validation": "DOCUMENT_INVALID",
    "inspect-certificate": "CERTIFICATE_INVALID",
    "validate-certificate": "CERTIFICATE_INVALID",
}
