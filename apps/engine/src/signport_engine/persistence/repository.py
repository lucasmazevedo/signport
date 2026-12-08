# SPDX-License-Identifier: AGPL-3.0-or-later
"""Storage-independent persistence contract for preparations (E3/E4, review REV-01..REV-12).

Implementations must provide: consistent read snapshots; atomic compare-and-set
transitions fenced by (lease owner, state_version); an append-only authenticated event
chain; durable, authenticated nonce reservation; an authenticated key registry; and
reference checks under the write lock before any physical blob removal. The only
implementation in P1 is SQLite (``persistence.sqlite``); PostgreSQL is a future adapter.
"""

import datetime as dt
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from signport_engine.crypto.envelope import NonceReservation
from signport_engine.crypto.keys import Keyring
from signport_engine.errors import EngineError, ErrorCode
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance


class PreparationStatus(StrEnum):  # mirrors P0 engine PreparationStatus
    PREPARED = "prepared"
    COMPLETING = "completing"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    FAILED = "failed"


TERMINAL = frozenset(
    {
        PreparationStatus.COMPLETED,
        PreparationStatus.CANCELLED,
        PreparationStatus.EXPIRED,
        PreparationStatus.FAILED,
    }
)


@dataclass(frozen=True, slots=True)
class PreparationRecord:
    preparation_id: str
    status: PreparationStatus
    state_version: int
    document_version_id: str
    document_sha256: str
    certificate_sha256: str
    prepared_pdf_sha256: str
    byte_range_digest_b64: str  # public digests kept for the P0 view in every state (REV-12)
    signed_attributes_digest_b64: str
    digest_algorithm: str
    signature_algorithm: str
    policy: str
    created_at: dt.datetime
    expires_at: dt.datetime
    updated_at: dt.datetime
    state_envelope: bytes | None  # None after sensitive state is discarded
    state_key_id: str | None  # key id sealing state_envelope (selection index, REV-10)
    prepared_blob: str | None  # relative path of the encrypted prepared PDF
    prepared_key_id: str | None
    lease_owner: str | None = None
    lease_expires_at: dt.datetime | None = None
    completion_binding: str | None = None  # SHA-256 over (preparation, attempt, context, signature hash)
    completion_attempt_id: str | None = None
    artifact_ref: str | None = None
    artifact_sha256: str | None = None  # SHA-256 of the signed PDF plaintext
    artifact_size: int | None = None
    artifact_key_id: str | None = None
    artifact_removed_at: dt.datetime | None = None  # removed by retention (metadata kept)
    terminal_at: dt.datetime | None = None  # retention timers start here, not at updated_at
    failure_reason: str | None = None  # internal reason code, never client data


class ValidationStatus(StrEnum):
    """Execution status of a validation (P0 ``ValidationStatus``). NOT the verdict."""

    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class ValidationRow:
    """Persisted, MAC-authenticated metadata of one validation report (E5b).

    The report itself (signatures, checks, diagnostics) is only stored sealed in
    ``report_envelope``. After retention the envelope is removed and ``report_removed_at`` is
    set (a tombstone), so retention removal is distinguishable from unexpected loss.
    """

    validation_id: str
    status: ValidationStatus
    decision: str | None
    artifact_sha256: str
    created_at: dt.datetime
    report_envelope: bytes | None
    report_key_id: str | None
    report_removed_at: dt.datetime | None = None


class ValidationRepository(Protocol):
    """Storage-independent persistence of validation reports."""

    def create_validation(self, row: ValidationRow) -> None: ...
    def get_validation(self, validation_id: str) -> ValidationRow: ...
    def validation_reports_due(self, *, created_before: dt.datetime, limit: int) -> list[str]: ...
    def remove_validation_report(self, validation_id: str, *, now: dt.datetime) -> None: ...
    def validations_purge_due(self, *, removed_before: dt.datetime, limit: int) -> list[str]: ...
    def purge_validation(self, validation_id: str) -> None: ...
    def validation_rewrap_candidates(self, *, active_key_id: str, limit: int) -> list[str]: ...
    def replace_validation_sealed(
        self, validation_id: str, *, report_envelope: bytes | None, report_key_id: str | None
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class IdempotencyRecord:
    """E9: one ``Idempotency-Key`` RESERVED before any effect, bound to the request it first
    carried and to the resource id chosen before the effect (so a retry reconciles the same
    resource). MAC-authenticated; the key itself is stored only as its SHA-256.

    ``state``: ``reserved`` (the operation may be running; ``lease_until`` bounds how long a
    retry must wait before taking it over) or ``bound`` (the resource exists)."""

    scope: str  # the operation (and its path parameters), e.g. "complete:<preparation_id>"
    key_sha256: str
    request_sha256: str  # canonical request (body and scope)
    resource_id: str
    created_at: dt.datetime
    state: str  # "reserved" | "bound"
    lease_until: dt.datetime


class IdempotencyRepository(Protocol):
    """Storage-independent persistence of idempotency reservations (E9).

    E9-R2-02: retention (``valid_after`` / ``created_before``) applies to BOUND records only; a
    reserved record is never replaced or purged by age, only reconciled (bound) or released by
    its original reserver."""

    def idempotency_get(
        self, scope: str, key_sha256: str, *, valid_after: dt.datetime
    ) -> IdempotencyRecord | None: ...
    def idempotency_reserve(
        self, record: IdempotencyRecord, *, valid_after: dt.datetime
    ) -> tuple[IdempotencyRecord, bool]: ...
    def idempotency_take_over(
        self, current: IdempotencyRecord, *, lease_until: dt.datetime, now: dt.datetime
    ) -> IdempotencyRecord | None: ...
    def idempotency_mark_bound(self, current: IdempotencyRecord) -> None: ...
    def idempotency_release(self, current: IdempotencyRecord) -> None: ...
    def idempotency_purge_due(self, *, created_before: dt.datetime, limit: int) -> int: ...
    def idempotency_rewrap(self, *, active_key_id: str, limit: int) -> int: ...


@dataclass(frozen=True)
class RegistryState:
    """Verified key registry (REV-15/REV-17): authenticated generation, active key, full history."""

    generation: int
    active_key_id: str
    keys: Mapping[str, dt.datetime | None]


@dataclass(frozen=True, slots=True)
class FencingToken:
    """Proof of the current claim: only (owner, state_version) of the live lease may commit."""

    owner: str
    state_version: int


class ClaimKind(StrEnum):
    CLAIMED = "claimed"  # prepared -> completing by this owner
    TAKEN_OVER = "taken_over"  # completing with expired lease, same binding, before the deadline
    IN_PROGRESS = "in_progress"  # completing, same binding, lease still valid
    ALREADY_COMPLETED = "already_completed"  # completed with the same binding
    CONFLICT = "conflict"  # different binding or non-claimable terminal state
    EXPIRED = "expired"  # prepared but past expires_at (now marked expired)
    DEADLINE_PASSED = "deadline_passed"  # completing past expires_at + grace (now marked failed)


@dataclass(frozen=True, slots=True)
class ClaimOutcome:
    kind: ClaimKind
    record: PreparationRecord

    @property
    def token(self) -> FencingToken:
        if self.record.lease_owner is None:
            raise ValueError("no lease")
        return FencingToken(self.record.lease_owner, self.record.state_version)


@dataclass(frozen=True, slots=True)
class ArtifactInfo:
    ref: str
    sha256: str
    size: int
    key_id: str


class DecisionWindowElapsed(EngineError):
    """E7B-REV-07: the instant read under the write lock is outside ``[evaluated, horizon)`` of
    the normative decision; nothing was written (the caller re-evaluates the context)."""

    def __init__(self) -> None:
        super().__init__(ErrorCode.SERVICE_UNAVAILABLE, "The normative decision is no longer current; retry.")


@dataclass(frozen=True, slots=True)
class PublicationAuthorization:
    """Durable, authenticated evidence of the operational decision to publish ONE exact artifact
    (E7B2-R04, ADR-0016). Recorded by the live lease holder, fenced, immediately after the
    normative context was found usable at ``decided_at`` and before the artifact is written.

    It is NOT a trusted timestamp and NOT historical normative evidence for third parties: it
    only lets recovery reconcile an artifact that was published under it, after a crash, even
    if the normative context became unavailable afterwards. It never authorizes a new signature.
    """

    preparation_id: str
    attempt_id: str
    completion_binding: str  # covers the external signature hash, certificate and algorithms
    lease_owner: str
    state_version: int  # version of the authorization transition itself (event "publication_authorized")
    artifact_ref: str
    artifact_sha256: str
    artifact_size: int
    signature_sha256: str  # external RSA signature embedded in the CMS
    signed_attributes_digest_b64: str  # the frozen signed attributes
    policy_internal_id: str
    generation_profile: str
    registry_sha256: str
    lpa_sha256: str  # the accepted LPA authenticated at decided_at
    lpa_sequence: int
    lpa_next_update: dt.datetime
    decided_at: dt.datetime  # Engine clock; operational, never proof of time


class PreparationRepository(NonceReservation, Protocol):
    # keys
    def verify_key_registry(self, keyring: Keyring) -> bool: ...
    def sync_key_registry(self, keyring: Keyring, *, now: dt.datetime) -> None: ...
    def registry_state(self) -> RegistryState: ...
    def retire_key(self, key_id: str, *, now: dt.datetime) -> None: ...
    def registered_keys(self) -> dict[str, dt.datetime | None]: ...
    def nonce_key_ids(self) -> set[str]: ...
    def key_ids_referenced(self) -> set[str]: ...
    # accepted ICP-Brasil LPA, inside the authenticated key catalog (E7b)
    def lpa_acceptance(self) -> LpaAcceptance | None: ...
    def store_lpa_acceptance(self, acceptance: LpaAcceptance, *, expected_sequence: int) -> None: ...
    # lifecycle
    def register_intent(self, relpath: str, *, now: dt.datetime) -> None: ...
    def create(self, record: PreparationRecord, *, intent: str) -> None: ...
    def get(self, preparation_id: str) -> PreparationRecord: ...
    def claim_completion(
        self,
        preparation_id: str,
        *,
        binding: str,
        attempt_id: str,
        owner: str,
        deadline: dt.datetime,
        lease: dt.timedelta | None = None,
        lease_until: dt.datetime | None = None,
        now: dt.datetime | None = None,
    ) -> ClaimOutcome: ...
    def authorize_publication(
        self,
        preparation_id: str,
        *,
        token: FencingToken,
        authorization: PublicationAuthorization,
        deadline: dt.datetime,
        decision_window: tuple[dt.datetime, dt.datetime],
        now: dt.datetime | None = None,
    ) -> PreparationRecord: ...
    def publication_authorization(self, preparation_id: str) -> PublicationAuthorization | None: ...
    def mark_completed(
        self,
        preparation_id: str,
        *,
        token: FencingToken,
        binding: str,
        artifact: ArtifactInfo,
        deadline: dt.datetime,
        now: dt.datetime | None = None,
    ) -> PreparationRecord: ...
    def mark_failed(
        self,
        preparation_id: str,
        *,
        token: FencingToken,
        reason: str,
        deadline: dt.datetime,
        now: dt.datetime | None = None,
    ) -> PreparationRecord: ...
    def cancel(self, preparation_id: str, *, now: dt.datetime) -> PreparationRecord: ...
    def expire_due(self, *, now: dt.datetime, limit: int) -> list[str]: ...
    def fail_past_deadline(self, *, now: dt.datetime, grace: dt.timedelta, limit: int) -> list[str]: ...
    def stale_completing(self, *, now: dt.datetime, limit: int) -> list[str]: ...
    # cleanup (specialised selections, REV-07)
    def discard_due(self, *, limit: int) -> list[str]: ...
    def discard_sensitive_state(self, preparation_id: str, *, now: dt.datetime) -> PreparationRecord: ...
    def artifacts_due(self, *, terminal_before: dt.datetime, limit: int) -> list[str]: ...
    def remove_artifact(self, preparation_id: str, *, now: dt.datetime) -> PreparationRecord: ...
    def purge_due(self, *, terminal_before: dt.datetime, limit: int) -> list[str]: ...
    def purge(self, preparation_id: str) -> None: ...
    def delete_if_unreferenced(
        self, relpath: str, *, intent_older_than: dt.datetime, delete: Callable[[str], None]
    ) -> bool: ...
    # rotation (REV-01, REV-10)
    def rewrap_candidates(self, *, active_key_id: str, limit: int) -> list[str]: ...
    def replace_sealed(
        self,
        preparation_id: str,
        *,
        expected_version: int,
        state_envelope: bytes | None,
        state_key_id: str | None,
        prepared_key_id: str | None,
        artifact_key_id: str | None,
        now: dt.datetime,
    ) -> PreparationRecord: ...
    def invalidate_non_terminal(self, *, reason: str, now: dt.datetime) -> list[str]: ...


class EngineRepository(PreparationRepository, ValidationRepository, IdempotencyRepository, Protocol):
    """The Engine's store: preparations and validation reports in one authenticated database
    (shared key registry, nonce counters and maintenance lock)."""
