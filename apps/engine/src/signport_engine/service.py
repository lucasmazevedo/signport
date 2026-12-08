# SPDX-License-Identifier: AGPL-3.0-or-later
"""PreparationService: persistent preparation and finalization (P1 E3/E4, review REV-01..REV-14).

State machine: prepared -> completing -> completed | failed; prepared -> cancelled | expired.
- Everything is verified BEFORE any transition; an invalid signature never consumes a preparation.
- Idempotency binding = SHA-256 over (preparation, attempt, certificate, algorithms, signature hash).
- Fencing (REV-06): a claim yields (lease owner, state_version); only the live holder of that exact
  token may commit, and only while its lease is valid. Stale processes can neither commit nor
  replace results; their artifacts stay unreferenced until verified recovery or safe cleanup.
- Expiry (REV-09): a first signature at/after ``expires_at`` is rejected; a claim started in time may
  finish, be taken over or be recovered until ``expires_at + completion_grace``; then it fails.
- The artifact is published immutably on disk BEFORE ``completed`` is committed; completion is
  deterministic, so retries and recovery reproduce identical bytes. Recovery re-verifies the CMS
  semantically and the binding (REV-05) before adopting anything.
- ``completed`` means "signed and cryptographically bound", never "normatively valid": validation
  (E5/E7) and the Hub decide release.
- E7B2-R04 (ADR-0016): publication is decided once, by the live lease holder, under the shared
  lock: the normative context is re-authenticated, then a durable authenticated publication
  authorization naming the exact artifact is committed (linearization point), then the artifact
  is written durably, then ``completed`` is committed. Recovery reconciles an artifact only with
  the matching authorization, without re-deciding the normative context; it never signs again.
- E7b.2: ``icpbr-pades-rb`` means PAdES AD-RB of the registry's generation entry, nothing else.
  Preparation, completion and recovery consult the normative context at the current instant
  (accepted and authenticated LPA, active policy); a refusal never transitions a preparation
  and there is no generic fallback. v1 states (no policy binding) are refused with CONFLICT.
"""

import asyncio
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import os
import re
import socket
import time
import uuid
from collections.abc import Generator, Mapping
from dataclasses import dataclass

from cryptography import x509

from signport_engine.clock import Clock, SystemClock, from_rfc3339, to_rfc3339
from signport_engine.cms.bindings import verify_preparation_bindings, verify_signed_artifact
from signport_engine.cms.raw_signature import (
    SUPPORTED_DIGEST_ALGORITHM,
    SUPPORTED_SIGNATURE_ALGORITHM,
    require_supported_algorithms,
    verify_raw_rsa_signature,
)
from signport_engine.config import EngineSettings
from signport_engine.crypto.envelope import AadContext, EnvelopeCipher, EnvelopeKind, parse_envelope
from signport_engine.crypto.keys import Keyring, load_keyring
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.faults import FaultPoints, NoFaults
from signport_engine.ids import require_uuid, uuid7
from signport_engine.locking import MaintenanceLock
from signport_engine.pdf.adrb import complete_adrb_signature, prepare_adrb_signature
from signport_engine.pdf.byte_range import ByteRange
from signport_engine.pdf.external_signing import PreparedSignature, sha256_hex, signature_field_name
from signport_engine.pdf.policy_profile import SignatureExpectation, expectation_for
from signport_engine.persistence.repository import (
    TERMINAL,
    ArtifactInfo,
    ClaimKind,
    DecisionWindowElapsed,
    EngineRepository,
    FencingToken,
    PreparationRecord,
    PreparationStatus,
    PublicationAuthorization,
    ValidationRow,
)
from signport_engine.persistence.sqlite import SqlitePreparationRepository, pending_migrations
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance
from signport_engine.policies.icp_brasil.basis import current_basis
from signport_engine.policies.icp_brasil.binding import binding_for, check_state_policy
from signport_engine.policies.icp_brasil.registry import (
    SignaturePolicy,
    by_internal_id,
    generation_entry,
    registry_sha256,
)
from signport_engine.policies.icp_brasil.runtime import NormativeRuntime, refusal_error
from signport_engine.policies.icp_brasil.state import PolicyContext, completion_refusal, generation_refusal
from signport_engine.state.model import (
    DecodedState,
    PolicyBinding,
    decode_state_document,
    encode_state,
    is_compatible_pyhanko,
)
from signport_engine.storage.blobs import EncryptedBlobStore

SUPPORTED_POLICIES = frozenset({"icpbr-pades-rb"})  # P0 PolicyId values; each maps to a generation entry
_POLL_SECONDS = 0.05
_TMP_MIN_AGE_SECONDS = 300  # temp files are never referenced; only age protects in-flight writes
# Intents protect a prepared blob between its write and the row insert. Cleanup may only expire an
# intent after this fixed minimum age (independent of the configured orphan grace); create() also
# refuses to commit if its intent vanished, so a slow prepare can fail but never dangle (REV-07).
_INTENT_MIN_AGE_SECONDS = 3600
_MAX_REWRAP_ROUNDS = 10_000
_UUID7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


@dataclass(frozen=True, slots=True)
class PreparationView:
    record: PreparationRecord

    @property
    def signed_attributes_digest_b64(self) -> str:
        return self.record.signed_attributes_digest_b64

    def to_p0(self) -> dict[str, object]:
        """Body of P0 engine ``Preparation`` — valid in every state, also after cleanup (REV-12)."""
        r = self.record
        return {
            "preparation_id": r.preparation_id,
            "status": r.status.value,
            "document_version_id": r.document_version_id,
            "document_sha256": r.document_sha256,
            "byte_range_digest_b64": r.byte_range_digest_b64,
            "signed_attributes_digest_b64": r.signed_attributes_digest_b64,
            "digest_algorithm": r.digest_algorithm,
            "signature_algorithm": r.signature_algorithm,
            "certificate_sha256": r.certificate_sha256,
            "policy": r.policy,
            "created_at": to_rfc3339(r.created_at),
            "expires_at": to_rfc3339(r.expires_at),
        }


@dataclass(frozen=True, slots=True)
class CompletionResult:
    record: PreparationRecord

    def to_p0(self) -> dict[str, object]:
        """Body of P0 engine ``CompletePreparationResponse``."""
        r = self.record
        return {
            "preparation_id": r.preparation_id,
            "attempt_id": r.completion_attempt_id,
            "status": "completed",
            "artifact": {
                "artifact_ref": r.artifact_ref,
                "sha256": r.artifact_sha256,
                "size_bytes": r.artifact_size,
            },
        }


def completion_binding(
    preparation_id: str,
    attempt_id: str,
    certificate_sha256: str,
    digest_algorithm: str,
    signature_algorithm: str,
    signature: bytes,
) -> str:
    doc = {
        "v": 1,
        "preparation_id": preparation_id,
        "attempt_id": attempt_id,
        "certificate_sha256": certificate_sha256,
        "digest_algorithm": digest_algorithm,
        "signature_algorithm": signature_algorithm,
        "signature_sha256": hashlib.sha256(signature).hexdigest(),
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def validation_aad(instance_id: str, row: ValidationRow) -> AadContext:
    """AAD of a sealed validation report (E5b): installation, validation id and, through the
    envelope kind, the validation-report purpose; plus the document hash, execution status and
    creation time. A report cannot be moved to another validation, document or installation."""
    return AadContext(
        instance_id, row.validation_id, (row.artifact_sha256, row.status.value, to_rfc3339(row.created_at))
    )


@dataclass(frozen=True, slots=True)
class _Loaded:
    """A decrypted, policy-checked preparation state (v2 only, since E7b.2)."""

    prepared: PreparedSignature
    policy: SignaturePolicy
    binding: PolicyBinding
    expectation: SignatureExpectation


@contextlib.contextmanager
def _combined(*managers: contextlib.AbstractContextManager[None]) -> Generator[None]:
    with contextlib.ExitStack() as stack:
        for manager in managers:
            stack.enter_context(manager)
        yield


@contextlib.contextmanager
def _guard() -> Generator[None]:
    """Normalize errors at the service boundary (REV-14): no internal detail leaks to clients."""
    try:
        yield
    except StateIntegrityError:
        raise EngineError(ErrorCode.INTERNAL_ERROR, "Persisted state failed integrity checks.") from None
    except OSError:
        raise EngineError(ErrorCode.SERVICE_UNAVAILABLE, "Engine storage unavailable; retry later.") from None


class PreparationService:
    def __init__(
        self,
        settings: EngineSettings,
        repository: EngineRepository,
        cipher: EnvelopeCipher,
        blobs: EncryptedBlobStore,
        keyring: Keyring,
        lock: MaintenanceLock,
        *,
        clock: Clock | None = None,
        faults: FaultPoints | None = None,
        normative: NormativeRuntime | None = None,
    ) -> None:
        self._s = settings
        self._normative = normative or NormativeRuntime(None, None)
        self._repo = repository
        self._cipher = cipher
        self._blobs = blobs
        self._keyring = keyring
        self._lock = lock
        self._clock = clock or SystemClock()
        self._faults = faults or NoFaults()
        self._owner_prefix = f"{socket.gethostname()}:{os.getpid()}"
        with lock.shared():  # the generation this process was started against (REV-17)
            if not repository.verify_key_registry(keyring):
                raise EngineError(
                    ErrorCode.SERVICE_UNAVAILABLE, "Key registry changed during startup; retry."
                )
            self._generation = repository.registry_state().generation

    # ------------------------------------------------------------------ helpers
    def _require_current(self) -> None:
        """REV-16/REV-17: refuse a process whose keyring predates a registry change made elsewhere
        (new key, active key change, retirement). Detected by the authenticated generation and
        active key, independently of the set of key ids. Called with the maintenance lock held, so
        the registry cannot change until the operation ends. In-memory nonce blocks are dropped."""
        try:
            state = self._repo.registry_state()
        except ConfigurationError:  # catalog authenticated by a key this process does not have
            state = None
        if (
            state is None
            or state.generation != self._generation
            or state.active_key_id != self._keyring.active_key_id
        ):
            self._cipher.discard_reserved()
            raise EngineError(
                ErrorCode.SERVICE_UNAVAILABLE,
                "Engine keyring is outdated (key registry changed); restart with the current keyring.",
            )

    @contextlib.contextmanager
    def _shared(self) -> Generator[None]:
        """Normal operations: shared maintenance lock plus the freshness check, for the whole call."""
        with self._lock.shared():
            self._require_current()
            yield

    @contextlib.contextmanager
    def _exclusive(self) -> Generator[None]:
        """Maintenance (rewrap, retirement, restore recovery): exclusive lock plus the same check."""
        with self._lock.exclusive():
            self._require_current()
            yield

    def keyring_current(self) -> bool:
        """Readiness (E9): read-only, lock-free version of the REV-16/REV-17 freshness check; True
        when the authenticated registry still has this process's generation and active key."""
        try:
            state = self._repo.registry_state()
        except Exception:  # noqa: BLE001 - any failure means "not current"
            return False
        return state.generation == self._generation and state.active_key_id == self._keyring.active_key_id

    @property
    def normative_provisioned(self) -> bool:
        """E9: a policy bundle is provisioned (its LPA may still need acceptance or be outdated)."""
        return self._normative.bundle is not None

    def operation(self) -> contextlib.AbstractContextManager[None]:
        """Public entry for other Engine services (E5b validation): the same shared maintenance
        lock, keyring freshness check and error normalisation as every normal operation."""
        return _combined(_guard(), self._shared())

    @property
    def settings(self) -> EngineSettings:
        return self._s

    @property
    def repository(self) -> EngineRepository:
        return self._repo

    @property
    def cipher(self) -> EnvelopeCipher:
        return self._cipher

    @property
    def clock(self) -> Clock:
        return self._clock

    @property
    def normative(self) -> NormativeRuntime:
        """The provisioned normative runtime (E7c validation reads it; never writes)."""
        return self._normative

    def _owner(self) -> str:
        return f"{self._owner_prefix}:{uuid.uuid4().hex}"

    def _grace(self) -> dt.timedelta:
        return dt.timedelta(seconds=self._s.completion_grace_seconds)

    def _aad(self, preparation_id: str, *bindings: str) -> AadContext:
        return AadContext(self._s.instance_id, preparation_id, bindings)

    def _state_aad(self, r: PreparationRecord) -> AadContext:
        return self._aad(r.preparation_id, r.document_sha256, r.certificate_sha256, r.prepared_pdf_sha256)

    def _artifact_aad(self, r: PreparationRecord, artifact_sha256: str) -> AadContext:
        return self._aad(r.preparation_id, r.completion_binding or "", artifact_sha256)

    def _load_prepared(self, r: PreparationRecord) -> _Loaded:
        if r.state_envelope is None or r.prepared_blob is None:
            raise StateIntegrityError("preparation state was discarded")
        state = self._cipher.open(EnvelopeKind.PREPARATION_STATE, r.state_envelope, self._state_aad(r))
        pdf = self._blobs.get(
            r.prepared_blob, EnvelopeKind.PREPARED_PDF, self._aad(r.preparation_id, r.prepared_pdf_sha256)
        )
        decoded: DecodedState = decode_state_document(state, pdf)
        if not is_compatible_pyhanko(decoded.pyhanko_version):  # REV-14: never finish with another build
            raise EngineError(
                ErrorCode.CONFLICT, "Prepared by an incompatible Engine version; prepare again."
            )
        registry = current_basis().registry
        check_state_policy(r.policy, decoded, registry)  # v1 -> CONFLICT; v2 bound to the registry
        binding = decoded.policy
        policy = None if binding is None else by_internal_id(binding.policy_internal_id, registry)
        if binding is None or policy is None:  # unreachable after check_state_policy: fail closed
            raise StateIntegrityError("preparation state carries no usable policy binding")
        # The expected profile comes from the registry entry, never from the frozen bytes.
        return _Loaded(decoded.prepared, policy, binding, expectation_for(policy))

    async def _require_normative(self, loaded: _Loaded, now: dt.datetime) -> PolicyContext:
        """Completion and recovery: the policy must be usable NOW (accepted and authenticated LPA,
        policy active). A different but accepted LPA does not invalidate the preparation; an LPA
        older than the one the preparation was bound to means the accepted state went back."""
        context = await self._normative.context(self._repo, now)
        refusal = completion_refusal(loaded.policy, context, now)
        if refusal is not None:
            raise refusal_error(refusal, context_reason=None if context.available else context.reason)
        if context.lpa is None:  # unreachable when available: fail closed
            raise StateIntegrityError("normative context without an LPA")
        if from_rfc3339(loaded.binding.lpa_next_update) > context.lpa.next_update:
            raise StateIntegrityError("preparation is bound to an LPA newer than the accepted one")
        return context

    def _verify_for(
        self, r: PreparationRecord, loaded: _Loaded, *, cert: str, sig_alg: str, dig_alg: str
    ) -> ByteRange:
        prepared = loaded.prepared
        return verify_preparation_bindings(
            prepared,
            persisted_certificate_sha256=r.certificate_sha256,
            persisted_prepared_pdf_sha256=r.prepared_pdf_sha256,
            persisted_digest_algorithm=r.digest_algorithm,
            persisted_signature_algorithm=r.signature_algorithm,
            requested_certificate_sha256=cert,
            requested_signature_algorithm=sig_alg,
            requested_digest_algorithm=dig_alg,
            expectation=loaded.expectation,
        )

    # ------------------------------------------------------------------ normative maintenance
    async def accept_policy_lpa(self) -> LpaAcceptance:
        """Maintenance (operator): accept the provisioned LPA after authenticating it at the
        current instant; monotonic and coherent, under the exclusive maintenance lock (ADR-0015)."""
        with _guard():
            return await self._normative.accept(self._repo, self._lock, self._clock.now())

    # ------------------------------------------------------------------ prepare / get
    async def prepare(
        self,
        pdf: bytes,
        *,
        document_version_id: str,
        expected_document_sha256: str,
        certificate_der: bytes,
        chain_der: tuple[bytes, ...],
        policy: str,
        digest_algorithm: str = SUPPORTED_DIGEST_ALGORITHM,
        signature_algorithm: str = SUPPORTED_SIGNATURE_ALGORITHM,
        expires_at: dt.datetime | None = None,
        preparation_id: str | None = None,
    ) -> PreparationView:
        """``preparation_id`` (E9): an id chosen BEFORE the effect, so an idempotent HTTP request
        can reserve it first and a retry reconciles the same preparation. Must be a UUIDv7 (the
        signature field name derives from it); a second preparation with the same id is refused
        (CONFLICT) by the repository, never duplicated."""
        require_uuid(document_version_id, "document_version_id")
        if preparation_id is not None and not _UUID7.fullmatch(preparation_id):
            raise EngineError(ErrorCode.VALIDATION_FAILED, "preparation_id must be a UUIDv7.")
        require_supported_algorithms(digest_algorithm, signature_algorithm)
        if policy not in SUPPORTED_POLICIES:
            raise EngineError(ErrorCode.UNSUPPORTED_POLICY, "Unknown signature policy.")
        now = self._clock.now()
        expires = expires_at or now + dt.timedelta(seconds=self._s.preparation_ttl_seconds)
        if not now < expires <= now + dt.timedelta(seconds=self._s.max_preparation_ttl_seconds):
            raise EngineError(ErrorCode.VALIDATION_FAILED, "expires_at outside the allowed window.")
        # E7b.2: the label means AD-RB of the generation entry, never a generic PAdES. The entry
        # must be enabled and the normative context usable now (no fallback, no download).
        registry = current_basis().registry
        entry = generation_entry(policy, registry)
        with _guard(), self._shared():  # keyring freshness first (REV-16), then the catalog
            context = await self._normative.context(self._repo, now)
        refusal = generation_refusal(entry, context, now)
        if refusal is not None:
            raise refusal_error(refusal, context_reason=None if context.available else context.reason)
        if entry is None or context.lpa is None:  # unreachable without a refusal: fail closed
            raise EngineError(ErrorCode.INTERNAL_ERROR, "Normative context is inconsistent.")
        binding = binding_for(
            entry,
            registry_sha256=registry_sha256(registry),
            lpa_sha256=context.lpa.sha256,
            lpa_next_update=to_rfc3339(context.lpa.next_update),
        )
        # E6a: the id exists before the preparation so that the new signature field gets a
        # name unique to this preparation (never an existing field, never a reused empty one).
        pid = preparation_id or uuid7()
        prepared = await prepare_adrb_signature(
            pdf,
            policy=entry,
            signing_time=now,
            expected_document_sha256=expected_document_sha256,
            certificate_der=certificate_der,
            chain_der=chain_der,
            digest_algorithm=digest_algorithm,
            signature_algorithm=signature_algorithm,
            max_pdf_bytes=self._s.max_pdf_bytes,
            field_name=signature_field_name(pid),
        )
        with _guard(), self._shared():
            pdf_ref = f"prepared/{pid}.bin"
            self._repo.register_intent(pdf_ref, now=now)  # protects the file before it exists (REV-07)
            self._blobs.put(
                pdf_ref,
                EnvelopeKind.PREPARED_PDF,
                prepared.prepared_pdf,
                self._aad(pid, prepared.prepared_pdf_sha256),
            )
            self._faults.hit("after_prepared_blob")
            record = PreparationRecord(
                preparation_id=pid,
                status=PreparationStatus.PREPARED,
                state_version=1,
                document_version_id=document_version_id,
                document_sha256=prepared.document_sha256,
                certificate_sha256=prepared.certificate_sha256,
                prepared_pdf_sha256=prepared.prepared_pdf_sha256,
                byte_range_digest_b64=prepared.byte_range_digest_b64,
                signed_attributes_digest_b64=prepared.signed_attributes_digest_b64,
                digest_algorithm=digest_algorithm,
                signature_algorithm=signature_algorithm,
                policy=policy,
                created_at=now,
                expires_at=expires,
                updated_at=now,
                state_envelope=None,
                state_key_id=None,
                prepared_blob=pdf_ref,
                prepared_key_id=self._blobs.key_id(pdf_ref),
            )
            envelope = self._cipher.seal(
                EnvelopeKind.PREPARATION_STATE, encode_state(prepared, binding), self._state_aad(record)
            )
            record = dataclasses.replace(
                record, state_envelope=envelope, state_key_id=parse_envelope(envelope).key_id
            )
            self._repo.create(record, intent=pdf_ref)
            return PreparationView(record)

    def get(self, preparation_id: str) -> PreparationView:
        with _guard():
            return PreparationView(self._repo.get(preparation_id))

    # ------------------------------------------------------------------ complete
    async def complete(
        self,
        preparation_id: str,
        *,
        attempt_id: str,
        signature: bytes,
        signature_algorithm: str,
        certificate_sha256: str,
        digest_algorithm: str = SUPPORTED_DIGEST_ALGORITHM,
    ) -> CompletionResult:
        require_uuid(attempt_id, "attempt_id")
        binding = completion_binding(
            preparation_id, attempt_id, certificate_sha256, digest_algorithm, signature_algorithm, signature
        )
        with _guard(), self._shared():
            return await self._complete(
                preparation_id,
                attempt_id,
                binding,
                signature,
                signature_algorithm,
                certificate_sha256,
                digest_algorithm,
            )

    async def _complete(
        self,
        pid: str,
        attempt_id: str,
        binding: str,
        signature: bytes,
        signature_algorithm: str,
        certificate_sha256: str,
        digest_algorithm: str,
    ) -> CompletionResult:
        record = self._repo.get(pid)
        if record.status is PreparationStatus.COMPLETED:
            if record.completion_binding == binding:
                return self._existing(record)[0]
            raise EngineError(ErrorCode.CONFLICT, "Preparation already completed with a different signature.")
        if record.status is PreparationStatus.EXPIRED or record.failure_reason == "expired_during_completion":
            raise EngineError(ErrorCode.PREPARATION_EXPIRED, "Preparation expired; prepare again.")
        if record.status in TERMINAL:
            raise EngineError(ErrorCode.CONFLICT, "Preparation is in a terminal state.")
        if record.status is PreparationStatus.COMPLETING and record.completion_binding != binding:
            raise EngineError(
                ErrorCode.CONFLICT, "Preparation is being completed with a different signature."
            )

        # 1) Verify everything before any state transition (plan P1 §12.1, checks 1-7), then the
        #    normative context at the current instant (E7b.2): a refusal never transitions.
        loaded = self._load_prepared(record)
        prepared = loaded.prepared
        region = self._verify_for(
            record, loaded, cert=certificate_sha256, sig_alg=signature_algorithm, dig_alg=digest_algorithm
        )
        verify_raw_rsa_signature(
            x509.load_der_x509_certificate(prepared.certificate_der), prepared.signed_attrs_der, signature
        )
        await self._require_normative(loaded, self._clock.now())

        # 2) Claim. Wait boundedly if another process holds a live lease.
        owner = self._owner()
        wait_until = time.monotonic() + self._s.completion_wait_seconds
        while True:
            outcome = self._repo.claim_completion(
                pid,
                binding=binding,
                attempt_id=attempt_id,
                owner=owner,
                lease=dt.timedelta(seconds=self._s.lease_seconds),
                deadline=record.expires_at + self._grace(),
            )
            if outcome.kind in (ClaimKind.CLAIMED, ClaimKind.TAKEN_OVER):
                break
            if outcome.kind is ClaimKind.ALREADY_COMPLETED:
                return self._existing(outcome.record)[0]
            if outcome.kind in (ClaimKind.EXPIRED, ClaimKind.DEADLINE_PASSED):
                raise EngineError(ErrorCode.PREPARATION_EXPIRED, "Preparation expired; prepare again.")
            if outcome.kind is ClaimKind.CONFLICT:
                raise EngineError(ErrorCode.CONFLICT, "Preparation is bound to a different completion.")
            if time.monotonic() >= wait_until:
                raise EngineError(
                    ErrorCode.SERVICE_UNAVAILABLE, "Completion in progress elsewhere; retry later."
                )
            await asyncio.sleep(_POLL_SECONDS)
        token, claimed = outcome.token, outcome.record
        self._faults.hit("after_claim")

        # 3) Build the CMS (deterministic) and verify the output semantically (checks 8-9, REV-05).
        try:
            signed = await complete_adrb_signature(
                prepared,
                expectation=loaded.expectation,
                signature=signature,
                signature_algorithm=signature_algorithm,
                certificate_sha256=certificate_sha256,
                digest_algorithm=digest_algorithm,
            )
        except EngineError as exc:
            if exc.code is ErrorCode.CMS_RESERVATION_EXCEEDED:
                try:
                    self._repo.mark_failed(
                        pid,
                        token=token,
                        reason="cms_reservation_exceeded",
                        deadline=record.expires_at + self._grace(),
                    )
                except EngineError as fence:
                    if fence.code is not ErrorCode.CONFLICT:
                        raise
                    # Lease lost or deadline passed: the deadline path records the failure.
                    # The caller still gets CMS_RESERVATION_EXCEEDED.
            raise
        verify_signed_artifact(
            prepared,
            region,
            signed,
            expected_signature_sha256=hashlib.sha256(signature).hexdigest(),
            expectation=loaded.expectation,
        )
        artifact_sha = sha256_hex(signed)
        ref = f"artifacts/{pid}/{artifact_sha}.bin"
        self._faults.hit("before_artifact_write")
        # The lock fences LPA updates, but time can advance during claim and CMS assembly (R03).
        decided_at = self._clock.now()
        context = await self._require_normative(loaded, decided_at)
        if context.acceptance is None or context.lpa is None:  # unreachable when available
            raise StateIntegrityError("normative context without an accepted LPA")
        # E7B-REV-07: the lock keeps the normative STATE fixed, not time. The context evaluated at
        # decided_at stays available until its stability horizon; the authorization re-checks the
        # instant it reads under the write lock against [decided_at, horizon).
        horizon = self._normative.horizon(context, decided_at)
        # E7B2-R04: linearization point. The authorization is durable and fenced BEFORE the
        # artifact exists; the shared lock held since the claim keeps the normative state fixed
        # until the commit, so the artifact can only be published under this decision.
        authorization = PublicationAuthorization(
            preparation_id=pid,
            attempt_id=attempt_id,
            completion_binding=binding,
            lease_owner=token.owner,
            state_version=token.state_version + 1,
            artifact_ref=ref,
            artifact_sha256=artifact_sha,
            artifact_size=len(signed),
            signature_sha256=hashlib.sha256(signature).hexdigest(),
            signed_attributes_digest_b64=claimed.signed_attributes_digest_b64,
            policy_internal_id=loaded.policy.internal_id,
            generation_profile=loaded.binding.generation_profile,
            registry_sha256=loaded.binding.policy_registry_sha256,
            lpa_sha256=context.acceptance.lpa_sha256,
            lpa_sequence=context.acceptance.sequence,
            lpa_next_update=context.acceptance.next_update,
            decided_at=decided_at,
        )
        self._faults.hit("before_publication_authorization")
        try:
            authorized = self._repo.authorize_publication(
                pid,
                token=token,
                authorization=authorization,
                deadline=record.expires_at + self._grace(),
                decision_window=(decided_at, horizon),
            )
        except DecisionWindowElapsed:
            # Nothing was written. Report the current normative refusal when there is one.
            await self._require_normative(loaded, self._clock.now())
            raise
        except EngineError as exc:
            if exc.code is not ErrorCode.CONFLICT:
                raise
            return self._lease_lost(pid, binding)
        token = FencingToken(token.owner, authorized.state_version)
        self._faults.hit("after_publication_authorized")
        self._blobs.put(ref, EnvelopeKind.SIGNED_ARTIFACT, signed, self._artifact_aad(claimed, artifact_sha))
        self._faults.hit("after_artifact_write")

        # 4) Atomic publication, fenced by the claim token (REV-06).
        artifact = ArtifactInfo(
            ref=ref, sha256=artifact_sha, size=len(signed), key_id=self._blobs.key_id(ref)
        )
        try:
            done = self._repo.mark_completed(
                pid,
                token=token,
                binding=binding,
                artifact=artifact,
                deadline=record.expires_at + self._grace(),
            )
        except EngineError as exc:
            if exc.code is not ErrorCode.CONFLICT:
                raise
            return self._lease_lost(pid, binding)
        return CompletionResult(done)

    def _lease_lost(self, pid: str, binding: str) -> CompletionResult:
        """Our lease was lost (expired / taken over): the existing result, or retry later."""
        current = self._repo.get(pid)
        if current.status is PreparationStatus.COMPLETED and current.completion_binding == binding:
            return self._existing(current)[0]
        raise EngineError(ErrorCode.SERVICE_UNAVAILABLE, "Completion lease lost; retry later.")

    def _existing(self, record: PreparationRecord) -> tuple[CompletionResult, bytes]:
        """Decrypt once (REV-14) and distinguish retention removal from unexpected loss (REV-12)."""
        if record.artifact_removed_at is not None:
            raise EngineError(ErrorCode.NOT_FOUND, "Signed artifact was removed by the retention policy.")
        if record.artifact_ref is None or record.artifact_sha256 is None:
            raise StateIntegrityError("completed preparation without artifact")
        data = self._blobs.get(
            record.artifact_ref,
            EnvelopeKind.SIGNED_ARTIFACT,
            self._artifact_aad(record, record.artifact_sha256),
        )
        if sha256_hex(data) != record.artifact_sha256 or len(data) != record.artifact_size:
            raise StateIntegrityError("artifact does not match the recorded hash")
        return CompletionResult(record), data

    def read_artifact(self, preparation_id: str) -> bytes:
        """Decrypt the stored signed PDF (for delivery to the Hub in E9)."""
        with _guard(), self._shared():
            record = self._repo.get(preparation_id)
            if record.status is not PreparationStatus.COMPLETED:
                raise EngineError(ErrorCode.CONFLICT, "Preparation is not completed.")
            return self._existing(record)[1]

    def cancel(self, preparation_id: str) -> PreparationRecord:
        with _guard(), self._shared():
            return self._repo.cancel(preparation_id, now=self._clock.now())

    # ------------------------------------------------------------------ recovery (REV-05/06/08/09)
    def _reconcilable(self, record: PreparationRecord, auth: PublicationAuthorization, signed: bytes) -> None:
        """E7B2-R04: the authorization must name exactly this completion and this artifact, and
        the accepted normative state must not have gone back behind it (rollback, R02)."""
        if (
            auth.attempt_id != record.completion_attempt_id
            or auth.completion_binding != record.completion_binding
            or auth.signed_attributes_digest_b64 != record.signed_attributes_digest_b64
            or auth.artifact_sha256 != sha256_hex(signed)
            or auth.artifact_size != len(signed)
        ):
            raise StateIntegrityError("artifact does not match its publication authorization")
        accepted = self._repo.lpa_acceptance()
        if (
            accepted is None
            or accepted.sequence < auth.lpa_sequence
            or (accepted.sequence == auth.lpa_sequence and accepted.lpa_sha256 != auth.lpa_sha256)
        ):
            raise StateIntegrityError("accepted normative state is older than the publication authorization")

    async def _verified_artifact(self, record: PreparationRecord, auth: PublicationAuthorization) -> bytes:
        """Adopt nothing on AEAD authenticity alone: full semantic and binding verification of the
        artifact the durable publication authorization names (E7B2-R04). The normative context is
        NOT decided again: the publication was decided, under it, before the artifact existed; a
        later expiry or revocation does not undo it (and never allows a new signature). A refusal
        leaves the preparation as it is: nothing is adopted and nothing is destroyed."""
        if record.completion_binding is None or record.completion_attempt_id is None:
            raise StateIntegrityError("completing preparation without binding")
        ref = auth.artifact_ref
        signed = self._blobs.get(
            ref, EnvelopeKind.SIGNED_ARTIFACT, self._artifact_aad(record, auth.artifact_sha256)
        )
        self._reconcilable(record, auth, signed)
        loaded = self._load_prepared(record)
        if (
            auth.policy_internal_id != loaded.policy.internal_id
            or auth.generation_profile != loaded.binding.generation_profile
            or auth.registry_sha256 != loaded.binding.policy_registry_sha256
            or auth.lpa_next_update < from_rfc3339(loaded.binding.lpa_next_update)
        ):
            raise StateIntegrityError("publication authorization does not match the preparation state")
        region = self._verify_for(
            record,
            loaded,
            cert=record.certificate_sha256,
            sig_alg=record.signature_algorithm,
            dig_alg=record.digest_algorithm,
        )
        signature = verify_signed_artifact(
            loaded.prepared, region, signed, expected_signature_sha256=None, expectation=loaded.expectation
        )
        recovered = completion_binding(
            record.preparation_id,
            record.completion_attempt_id,
            record.certificate_sha256,
            record.digest_algorithm,
            record.signature_algorithm,
            signature,
        )
        if recovered != record.completion_binding:
            raise StateIntegrityError("artifact signature does not match the claimed completion")
        if hashlib.sha256(signature).hexdigest() != auth.signature_sha256:
            raise StateIntegrityError("artifact signature does not match its publication authorization")
        return signed

    async def recover_stale(self, *, limit: int = 100) -> list[str]:
        """Reconcile completions whose process died after durably publishing the artifact its
        publication authorization names (E7B2-R04). Without a matching authorization, or without
        the artifact, nothing is adopted and nothing is signed: the E4 deadline then fails it."""
        recovered: list[str] = []
        with _guard(), self._shared():
            for pid in self._repo.stale_completing(now=self._clock.now(), limit=limit):
                record = self._repo.get(pid)
                if record.completion_binding is None or record.completion_attempt_id is None:
                    continue
                now = self._clock.now()  # per row: never a timestamp from before earlier slow work
                lease = dt.timedelta(seconds=self._s.lease_seconds)
                deadline = record.expires_at + self._grace()
                if now >= deadline:  # claim marks it failed: no indefinite recovery (REV-09)
                    self._repo.claim_completion(
                        pid,
                        binding=record.completion_binding,
                        attempt_id=record.completion_attempt_id,
                        owner=self._owner(),
                        lease=lease,
                        deadline=deadline,
                    )
                    continue
                try:
                    auth = self._repo.publication_authorization(pid)
                except StateIntegrityError:
                    continue  # never adopt on inconsistent evidence; integrity is reported on read
                if auth is None or not self._blobs.exists(auth.artifact_ref):
                    continue  # (C, D) authorization without artifact, or no authorization
                try:
                    signed = await self._verified_artifact(record, auth)
                except (StateIntegrityError, EngineError):
                    continue  # never publish anything that fails re-verification
                self._blobs.ensure_durable(auth.artifact_ref)  # REV-08: durable before it becomes referenced
                claim = self._repo.claim_completion(
                    pid,
                    binding=record.completion_binding,
                    attempt_id=record.completion_attempt_id,
                    owner=self._owner(),
                    lease=lease,
                    deadline=deadline,
                )
                if claim.kind is ClaimKind.TAKEN_OVER:
                    self._repo.mark_completed(
                        pid,
                        token=claim.token,
                        binding=record.completion_binding,
                        artifact=ArtifactInfo(
                            auth.artifact_ref,
                            auth.artifact_sha256,
                            len(signed),
                            self._blobs.key_id(auth.artifact_ref),
                        ),
                        deadline=deadline,
                    )
                    recovered.append(pid)
        return recovered

    # ------------------------------------------------------------------ cleanup (REV-07, REV-11)
    def cleanup(self, *, limit: int = 500) -> dict[str, int]:
        """Expire, discard sensitive state, remove retained artifacts, purge rows, remove orphans.

        References are always removed in a transaction BEFORE the file; orphan files are only
        deleted under the write lock after re-checking every reference and intent.
        """
        with _guard(), self._shared():
            now = self._clock.now()
            stats = {
                "expired": len(self._repo.expire_due(now=now, limit=limit)),
                "failed_past_deadline": len(
                    self._repo.fail_past_deadline(now=now, grace=self._grace(), limit=limit)
                ),
                "discarded": 0,
                "artifacts_removed": 0,
                "purged": 0,
                "orphans_removed": 0,
            }
            for pid in self._repo.discard_due(limit=limit):
                old = self._repo.discard_sensitive_state(pid, now=now)
                if old.prepared_blob:
                    self._blobs.delete(old.prepared_blob)
                stats["discarded"] += 1
            artifact_cutoff = now - dt.timedelta(seconds=self._s.artifact_retention_seconds)
            for pid in self._repo.artifacts_due(terminal_before=artifact_cutoff, limit=limit):
                old = self._repo.remove_artifact(pid, now=now)
                if old.artifact_ref:
                    self._blobs.delete(old.artifact_ref)
                stats["artifacts_removed"] += 1
            purge_cutoff = now - dt.timedelta(seconds=self._s.terminal_retention_seconds)
            for pid in self._repo.purge_due(terminal_before=purge_cutoff, limit=limit):
                self._repo.purge(pid)
                stats["purged"] += 1
            grace = self._s.orphan_grace_seconds
            young = time.time() - grace
            intent_cutoff = now - dt.timedelta(seconds=max(grace, _INTENT_MIN_AGE_SECONDS))
            for rel in self._blobs.all_blobs():
                try:
                    if grace and self._blobs.mtime(rel) >= young:
                        continue  # defence in depth only
                except FileNotFoundError:
                    continue
                if self._repo.delete_if_unreferenced(
                    rel, intent_older_than=intent_cutoff, delete=self._blobs.delete
                ):
                    stats["orphans_removed"] += 1
            for tmp in self._blobs.stale_temporaries(time.time() - max(grace, _TMP_MIN_AGE_SECONDS)):
                tmp.unlink(missing_ok=True)
                stats["orphans_removed"] += 1
            # E5b: validation reports. The sealed report is removed after its retention, counted
            # from creation (an authenticated tombstone remains); the tombstone is purged after its
            # own retention, counted from the removal. Neither clock is restarted by rewrap or any
            # key maintenance: both use timestamps that are never rewritten.
            report_cutoff = now - dt.timedelta(seconds=self._s.validation_retention_seconds)
            stats["validation_reports_removed"] = 0
            for vid in self._repo.validation_reports_due(created_before=report_cutoff, limit=limit):
                self._repo.remove_validation_report(vid, now=now)
                stats["validation_reports_removed"] += 1
            stats["validations_purged"] = 0
            tomb_cutoff = now - dt.timedelta(seconds=self._s.validation_tombstone_retention_seconds)
            for vid in self._repo.validations_purge_due(removed_before=tomb_cutoff, limit=limit):
                self._repo.purge_validation(vid)
                stats["validations_purged"] += 1
            # E9: completed Idempotency-Key bindings expire after their retention (a later reuse
            # of the same key is then a new operation). E9-R2-02: unresolved reservations are
            # never retired by age; a retry reconciles them under their reserved id.
            idem_cutoff = now - dt.timedelta(seconds=self._s.idempotency_retention_seconds)
            stats["idempotency_purged"] = self._repo.idempotency_purge_due(
                created_before=idem_cutoff, limit=limit
            )
            return stats

    # ------------------------------------------------------------------ keys (REV-01, REV-02, REV-10)
    def key_ids_in_use(self) -> set[str]:
        """Every key id still needed: DB envelopes/MACs/events AND every blob header on disk."""
        with _guard():
            ids = set(self._repo.key_ids_referenced())
            for rel in self._blobs.all_blobs():
                with contextlib.suppress(FileNotFoundError):
                    ids.add(self._blobs.key_id(rel))
            return ids

    def rewrap(self, *, batch: int = 100) -> int:
        """Re-seal everything sealed with a non-active key; resumable, idempotent, exclusive."""
        with _guard(), self._exclusive():
            active, done = self._keyring.active_key_id, 0
            for _ in range(_MAX_REWRAP_ROUNDS):
                ids = self._repo.rewrap_candidates(active_key_id=active, limit=batch)
                if not ids:
                    break
                for pid in ids:
                    self._rewrap_one(pid, active)
                    done += 1
            else:
                raise EngineError(ErrorCode.INTERNAL_ERROR, "Rewrap did not converge.")
            for _ in range(_MAX_REWRAP_ROUNDS):  # E5b: validation reports, same guarantees
                ids = self._repo.validation_rewrap_candidates(active_key_id=active, limit=batch)
                if not ids:
                    break
                for vid in ids:
                    self._rewrap_validation(vid, active)
                    done += 1
            else:
                raise EngineError(ErrorCode.INTERNAL_ERROR, "Rewrap did not converge.")
            for _ in range(_MAX_REWRAP_ROUNDS):  # E9: idempotency bindings (MAC only)
                count = self._repo.idempotency_rewrap(active_key_id=active, limit=batch)
                if not count:
                    return done
                done += count
            raise EngineError(ErrorCode.INTERNAL_ERROR, "Rewrap did not converge.")

    def _rewrap_validation(self, vid: str, active: str) -> None:
        row = self._repo.get_validation(vid)
        envelope, key_id = row.report_envelope, row.report_key_id
        if envelope is not None and parse_envelope(envelope).key_id != active:
            aad = validation_aad(self._s.instance_id, row)
            plain = self._cipher.open(EnvelopeKind.VALIDATION_REPORT, envelope, aad)
            envelope, key_id = self._cipher.seal(EnvelopeKind.VALIDATION_REPORT, plain, aad), active
        self._repo.replace_validation_sealed(vid, report_envelope=envelope, report_key_id=key_id)

    def _rewrap_one(self, pid: str, active: str) -> None:
        r = self._repo.get(pid)
        state, state_key = r.state_envelope, r.state_key_id
        if state is not None and parse_envelope(state).key_id != active:
            plain = self._cipher.open(EnvelopeKind.PREPARATION_STATE, state, self._state_aad(r))
            state = self._cipher.seal(EnvelopeKind.PREPARATION_STATE, plain, self._state_aad(r))
            state_key = active
        prepared_key = r.prepared_key_id
        if r.prepared_blob:
            if self._blobs.key_id(r.prepared_blob) != active:
                aad = self._aad(pid, r.prepared_pdf_sha256)
                data = self._blobs.get(r.prepared_blob, EnvelopeKind.PREPARED_PDF, aad)
                self._blobs.replace(r.prepared_blob, EnvelopeKind.PREPARED_PDF, data, aad)
                self._faults.hit("rewrap_after_blob")
            prepared_key = active
        artifact_key = r.artifact_key_id
        if r.artifact_ref and r.artifact_sha256 and r.artifact_removed_at is None:
            if self._blobs.key_id(r.artifact_ref) != active:
                aad = self._artifact_aad(r, r.artifact_sha256)
                data = self._blobs.get(r.artifact_ref, EnvelopeKind.SIGNED_ARTIFACT, aad)
                self._blobs.replace(r.artifact_ref, EnvelopeKind.SIGNED_ARTIFACT, data, aad)
            artifact_key = active
        self._repo.replace_sealed(
            pid,
            expected_version=r.state_version,
            state_envelope=state,
            state_key_id=state_key,
            prepared_key_id=prepared_key,
            artifact_key_id=artifact_key,
            now=self._clock.now(),
        )

    def retire_key(self, key_id: str) -> None:
        """Retire a key only when nothing (DB or filesystem) still depends on it. History is kept."""
        with _guard(), self._exclusive():
            if key_id == self._keyring.active_key_id:
                raise ConfigurationError("the active key cannot be retired")
            if key_id in self.key_ids_in_use():
                raise ConfigurationError("key is still in use; run rewrap first")
            self._repo.retire_key(key_id, now=self._clock.now())
            self._generation = self._repo.registry_state().generation  # this process stays current

    def recover_after_restore(self) -> list[str]:
        """Mandatory after restoring a backup: counters may have rewound, so the active key must be
        one never used before; every non-terminal preparation is invalidated (Hub reconciliation)."""
        with _guard(), self._exclusive():
            active = self._keyring.active_key_id
            if active in self._repo.nonce_key_ids() or active in self.key_ids_in_use():
                raise ConfigurationError("restore recovery requires rotating to a never-used state key first")
            return self._repo.invalidate_non_terminal(
                reason="invalidated_after_restore", now=self._clock.now()
            )


def open_engine(
    env: Mapping[str, str], *, clock: Clock | None = None, faults: FaultPoints | None = None
) -> PreparationService:
    """Build the service from the environment. Fails closed on any invalid configuration,
    including keys inconsistent with the persisted key registry or data (REV-02, REV-14)."""
    settings = EngineSettings.from_env(env)
    settings.data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    keyring = load_keyring(env, settings.data_dir, settings.instance_id)
    lock = MaintenanceLock(settings.data_dir, timeout_seconds=settings.lock_timeout_seconds)
    db_path = settings.data_dir / "engine.sqlite3"

    def open_repository() -> SqlitePreparationRepository:
        return SqlitePreparationRepository(
            db_path,
            instance_id=settings.instance_id,
            keyring=keyring,
            busy_timeout_ms=settings.busy_timeout_ms,
            clock=clock,
        )

    with lock.shared():
        migrate = pending_migrations(db_path)
    if migrate:  # schema migrations (e.g. v2, E5b) run only under the exclusive maintenance lock
        with lock.exclusive():
            repo = open_repository()
            repo.sync_key_registry(keyring, now=(clock or SystemClock()).now())
    else:
        repo = open_repository()
    with lock.shared():  # read-only verification (REV-17)
        current = repo.verify_key_registry(keyring)
    if not current:  # registering keys or changing the active key needs effective exclusion
        with lock.exclusive():
            repo.sync_key_registry(keyring, now=(clock or SystemClock()).now())
    normative = NormativeRuntime.from_env(env)  # E7b.2: provisioned policy bundle (optional)
    cipher = EnvelopeCipher(keyring, repo)
    blobs = EncryptedBlobStore(settings.data_dir, cipher)
    return PreparationService(
        settings, repo, cipher, blobs, keyring, lock, clock=clock, faults=faults, normative=normative
    )
