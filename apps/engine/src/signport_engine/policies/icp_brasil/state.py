# SPDX-License-Identifier: AGPL-3.0-or-later
"""Normative state: policy status at a moment, LPA acceptance and runtime context (D-05/D-05b).

- ``policy_status``: a registry entry against an LPA at a moment (not listed, not yet valid,
  active, expired, revoked). Never inferred without an LPA.
- Acceptance: an authenticated LPA is recorded in the authenticated ``engine_meta`` state, under
  the EXCLUSIVE maintenance lock, in one transaction, with a compare-and-set on its sequence.
  Updates are monotonic (``nextUpdate`` strictly increases; the same LPA again is a no-op);
  an older LPA is a detected rollback. A coordinated rollback of the whole data directory
  together with the configuration is NOT detected (ADR-0015, REV-02/REV-04).
- Context: what a process may rely on now. Its provisioned bundle must be exactly the accepted
  LPA, re-authenticated at the current time (DOC-ICP-15.03 Annex 3, 7.3); otherwise the context
  is unavailable, outdated (stale process or rollback) or not yet accepted. Nothing is fetched.
"""

import datetime as dt
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from signport_engine.locking import MaintenanceLock
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance
from signport_engine.policies.icp_brasil.artifacts import Lpa
from signport_engine.policies.icp_brasil.bundle import PolicyBundle
from signport_engine.policies.icp_brasil.lpa import (
    ITI_CNPJ,
    LPA_SIGNER_ANCHORS,
    LpaAuthentication,
    authenticate_lpa,
)
from signport_engine.policies.icp_brasil.registry import (
    REGISTRY,
    SignaturePolicy,
    Support,
    registry_sha256,
)
from signport_engine.validation.trust import TrustStore


class PolicyStatus(StrEnum):
    NOT_LISTED = "not_listed"  # the authenticated LPA does not list this policy
    NOT_YET_VALID = "not_yet_valid"
    ACTIVE = "active"
    EXPIRED = "expired"  # after the end of the signing period
    REVOKED = "revoked"


def policy_status(policy: SignaturePolicy, lpa: Lpa, now: dt.datetime) -> PolicyStatus:
    entry = lpa.entry(policy.oid)
    if entry is None:
        return PolicyStatus.NOT_LISTED
    if entry.revoked_at is not None and entry.revoked_at <= now:
        return PolicyStatus.REVOKED
    if now < entry.not_before:
        return PolicyStatus.NOT_YET_VALID
    if entry.not_after is not None and now > entry.not_after:
        return PolicyStatus.EXPIRED
    return PolicyStatus.ACTIVE


class LpaAcceptanceStore(Protocol):
    def lpa_acceptance(self) -> LpaAcceptance | None: ...

    def store_lpa_acceptance(self, acceptance: LpaAcceptance, *, expected_sequence: int) -> None: ...


class UpdateKind(StrEnum):
    FIRST = "first"
    SAME = "same"  # idempotent re-acceptance of the accepted LPA
    NEWER = "newer"
    ROLLBACK = "rollback"  # older nextUpdate than the accepted LPA
    AMBIGUOUS = "ambiguous"  # same nextUpdate, different content


def classify_update(current: LpaAcceptance | None, lpa: Lpa) -> UpdateKind:
    if current is None:
        return UpdateKind.FIRST
    if lpa.sha256 == current.lpa_sha256:
        return UpdateKind.SAME
    if lpa.next_update > current.next_update:
        return UpdateKind.NEWER
    if lpa.next_update < current.next_update:
        return UpdateKind.ROLLBACK
    return UpdateKind.AMBIGUOUS


class PolicyStateError(Exception):
    """An update or a use of the normative state was refused (``reason`` is a stable code)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


async def accept_policy_bundle(
    store: LpaAcceptanceStore,
    lock: MaintenanceLock,
    bundle: PolicyBundle,
    *,
    trust: TrustStore,
    now: dt.datetime,
    registry: tuple[SignaturePolicy, ...] = REGISTRY,
    expected_cnpj: str = ITI_CNPJ,
    anchors: tuple[str, ...] = LPA_SIGNER_ANCHORS,
) -> LpaAcceptance:
    """Explicit, monotonic and atomic acceptance of a provisioned LPA (maintenance operation)."""
    with lock.exclusive():
        current = store.lpa_acceptance()
        kind = classify_update(current, bundle.lpa)
        if kind is UpdateKind.ROLLBACK:
            raise PolicyStateError("LPA_ROLLBACK_DETECTED")
        if kind is UpdateKind.AMBIGUOUS:
            raise PolicyStateError("LPA_AMBIGUOUS_UPDATE")
        auth = await authenticate_lpa(
            bundle, trust=trust, now=now, expected_cnpj=expected_cnpj, anchors=anchors
        )
        if not auth.authenticated or auth.signer_certificate_sha256 is None:
            raise PolicyStateError(auth.reason)
        if kind is UpdateKind.SAME and current is not None:
            return current
        sequence = current.sequence if current is not None else 0
        accepted = LpaAcceptance(
            sequence=sequence + 1,
            lpa_sha256=bundle.lpa.sha256,
            next_update=bundle.lpa.next_update,
            bundle_manifest_sha256=bundle.manifest_sha256,
            signer_certificate_sha256=auth.signer_certificate_sha256,
            registry_sha256=registry_sha256(registry),
            accepted_at=now,
        )
        store.store_lpa_acceptance(accepted, expected_sequence=sequence)
        return accepted


class ContextStatus(StrEnum):
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"  # no bundle provisioned or no LPA ever accepted
    NOT_ACCEPTED = "not_accepted"  # newer provisioned LPA awaiting the explicit update
    OUTDATED = "outdated"  # provisioned LPA older than the accepted one (stale process or rollback)
    NOT_AUTHENTICATED = "not_authenticated"  # failed or indeterminate at the current time


@dataclass(frozen=True, slots=True)
class PolicyContext:
    status: ContextStatus
    reason: str
    acceptance: LpaAcceptance | None
    authentication: LpaAuthentication | None
    lpa: Lpa | None

    @property
    def available(self) -> bool:
        return self.status is ContextStatus.AVAILABLE


async def evaluate_policy_context(
    store: LpaAcceptanceStore,
    bundle: PolicyBundle | None,
    *,
    trust: TrustStore | None,
    now: dt.datetime,
    expected_cnpj: str = ITI_CNPJ,
    anchors: tuple[str, ...] = LPA_SIGNER_ANCHORS,
) -> PolicyContext:
    """Read-only. Re-authenticates the accepted LPA at ``now``; never writes, never fetches."""
    acceptance = store.lpa_acceptance()
    if bundle is None or trust is None:
        return PolicyContext(
            ContextStatus.UNAVAILABLE, "POLICY_BUNDLE_NOT_PROVISIONED", acceptance, None, None
        )
    if acceptance is None:
        return PolicyContext(ContextStatus.UNAVAILABLE, "LPA_NOT_ACCEPTED", None, None, None)
    kind = classify_update(acceptance, bundle.lpa)
    if kind in (UpdateKind.ROLLBACK, UpdateKind.AMBIGUOUS):
        return PolicyContext(ContextStatus.OUTDATED, "LPA_PROVISIONING_OUTDATED", acceptance, None, None)
    if kind is UpdateKind.NEWER:
        return PolicyContext(ContextStatus.NOT_ACCEPTED, "LPA_UPDATE_NOT_ACCEPTED", acceptance, None, None)
    auth = await authenticate_lpa(bundle, trust=trust, now=now, expected_cnpj=expected_cnpj, anchors=anchors)
    if not auth.authenticated:
        return PolicyContext(ContextStatus.NOT_AUTHENTICATED, auth.reason, acceptance, auth, None)
    return PolicyContext(ContextStatus.AVAILABLE, "POLICY_CONTEXT_AVAILABLE", acceptance, auth, bundle.lpa)


def generation_refusal(
    policy: SignaturePolicy | None, context: PolicyContext, now: dt.datetime
) -> str | None:
    """Why ``policy`` may NOT be used to generate a signature now (None = allowed).

    Allowed only when the entry is designed AND enabled for generation, the normative context is
    available and the policy is active in the authenticated LPA."""
    if policy is None or Support.GENERATION not in policy.support:
        return "POLICY_NOT_SUPPORTED_FOR_GENERATION"
    if not policy.generation_enabled:
        return "POLICY_GENERATION_DISABLED"
    if not context.available or context.lpa is None:
        return context.reason
    status = policy_status(policy, context.lpa, now)
    if status is not PolicyStatus.ACTIVE:
        return f"POLICY_{status.value.upper()}"
    return None


def completion_refusal(policy: SignaturePolicy, context: PolicyContext, now: dt.datetime) -> str | None:
    """Why a pending preparation bound to ``policy`` may NOT be finalized now (future E7b.2).

    A different but accepted and authenticated LPA does not invalidate a preparation by itself;
    only an unavailable context, a revocation or the end of the signing period does. Recovery of
    an artifact already produced is a different decision and never destroys artifacts."""
    if not context.available or context.lpa is None:
        return context.reason
    status = policy_status(policy, context.lpa, now)
    if status is not PolicyStatus.ACTIVE:
        return f"POLICY_{status.value.upper()}"
    return None
