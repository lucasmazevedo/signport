# SPDX-License-Identifier: AGPL-3.0-or-later
"""Normative runtime of an Engine process (E7b.2): the operator's provisioned policy bundle and
trust store, wired from configuration, and the decisions the service needs at each use.

Configuration (fail closed: an invalid one prevents start-up):
- ``ENGINE_POLICY_BUNDLE_DIR`` + ``ENGINE_POLICY_BUNDLE_SHA256``: both or neither. Neither means
  that no ICP-Brasil policy is available: ``icpbr-pades-rb`` is refused, never downgraded.
- With a bundle, ``ENGINE_TRUST_BUNDLE_DIR`` + ``ENGINE_TRUST_BUNDLE_SHA256`` (the E5 trust store)
  are mandatory: they hold the roots the LPA signer may chain to (only the basis anchors are used).

Nothing is downloaded. The registry, the LPA signer identity and its anchors come from
``current_basis()`` (constants of the build). The context is evaluated at every call (E7B1-R05).
"""

import datetime as dt
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from signport_engine.errors import ConfigurationError, EngineError, ErrorCode
from signport_engine.locking import MaintenanceLock
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance
from signport_engine.policies.icp_brasil.basis import current_basis
from signport_engine.policies.icp_brasil.bundle import PolicyBundle, load_policy_bundle
from signport_engine.policies.icp_brasil.lpa import stability_horizon
from signport_engine.policies.icp_brasil.state import (
    LpaAcceptanceStore,
    PolicyContext,
    accept_policy_bundle,
    evaluate_policy_context,
)
from signport_engine.validation.trust import TrustStore, load_trust_store_from_env

POLICY_BUNDLE_DIR = "ENGINE_POLICY_BUNDLE_DIR"
POLICY_BUNDLE_SHA256 = "ENGINE_POLICY_BUNDLE_SHA256"


@dataclass(frozen=True, slots=True)
class NormativeRuntime:
    bundle: PolicyBundle | None
    trust: TrustStore | None

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "NormativeRuntime":
        directory, digest = env.get(POLICY_BUNDLE_DIR), env.get(POLICY_BUNDLE_SHA256)
        if not directory and not digest:
            return cls(None, None)
        if not directory or not digest:
            raise ConfigurationError(f"{POLICY_BUNDLE_DIR} and {POLICY_BUNDLE_SHA256} must be set together")
        trust = load_trust_store_from_env(env)  # mandatory with a bundle
        bundle = load_policy_bundle(
            Path(directory), expected_manifest_sha256=digest, registry=current_basis().registry
        )
        return cls(bundle, trust)

    async def context(self, store: LpaAcceptanceStore, now: dt.datetime) -> PolicyContext:
        return await evaluate_policy_context(store, self.bundle, trust=self.trust, now=now)

    def horizon(self, context: PolicyContext, at: dt.datetime) -> dt.datetime:
        """E7B-REV-07: until when (exclusive) ``context``, available at ``at``, stays available
        while the normative state is fixed (``stability_horizon``). Fails closed to ``at``."""
        if (
            self.bundle is None
            or self.trust is None
            or not context.available
            or context.authentication is None
        ):
            return at
        return stability_horizon(self.bundle, self.trust, signed_at=context.authentication.signed_at, at=at)

    async def accept(
        self, store: LpaAcceptanceStore, lock: MaintenanceLock, now: dt.datetime
    ) -> LpaAcceptance:
        if self.bundle is None or self.trust is None:
            raise ConfigurationError("no policy bundle is provisioned")
        return await accept_policy_bundle(store, lock, self.bundle, trust=self.trust, now=now)


def refusal_error(reason: str, *, context_reason: str | None) -> EngineError:
    """Map a normative refusal to the P0 taxonomy. An unavailable normative context (no bundle,
    LPA not accepted, outdated, not authenticated now) is a dependency failure; a policy that is
    unknown, disabled, not listed, revoked, expired or not yet valid is a policy refusal."""
    if context_reason is not None and reason == context_reason:
        return EngineError(
            ErrorCode.SERVICE_UNAVAILABLE, f"ICP-Brasil policy context unavailable ({reason})."
        )
    return EngineError(ErrorCode.UNSUPPORTED_POLICY, f"Signature policy not available ({reason}).")
