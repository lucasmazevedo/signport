# SPDX-License-Identifier: AGPL-3.0-or-later
"""Policy binding of a preparation state at completion and recovery (D-06, errata E-1/E-4).

- v1 (no policy binding): while AD-RB generation is disabled (this build), a v1 state keeps the
  E6 behaviour; its ``icpbr-pades-rb`` label carries no normative content (F-01, documented).
  Once generation is enabled (E7b.2), a v1 state labelled with a generating policy is refused
  with CONFLICT: never finalized as AD-RB, nothing regenerated, no state transition.
- v2: the binding must agree with the authenticated row (``policy`` column), with an immutable
  registry entry and with a compatible generation profile; the frozen ``sigPolicyId`` attribute
  must be byte-identical to the one recomputed from the registry (never derived from the frozen
  bytes: no circular validation). Frozen attributes and ByteRange are never modified.
"""

from asn1crypto import cms

from signport_engine.errors import EngineError, ErrorCode, StateIntegrityError
from signport_engine.policies.icp_brasil.registry import (
    COMPATIBLE_GENERATION_PROFILES,
    REGISTRY,
    SIG_POLICY_ID_OID,
    SignaturePolicy,
    by_internal_id,
    expected_policy_attribute,
    generation_enabled,
)
from signport_engine.state.model import DecodedState, PolicyBinding

LEGACY_CONFLICT = "Prepared before ICP-Brasil policy support; prepare again."
GENERATION_DISABLED_CONFLICT = "ICP-Brasil policy generation is not enabled in this Engine build."


def binding_for(
    policy: SignaturePolicy, *, registry_sha256: str, lpa_sha256: str, lpa_next_update: str
) -> PolicyBinding:
    """The binding a preparation bound to ``policy`` must carry (producer: E7b.2)."""
    if policy.contract_id is None or policy.generation_profile is None:
        raise ValueError("only generation entries can be bound to a preparation")
    return PolicyBinding(
        policy_id=policy.contract_id,
        policy_internal_id=policy.internal_id,
        policy_oid=policy.oid,
        policy_version=policy.version,
        policy_hash_algorithm=policy.hash_algorithm,
        policy_hash_hex=policy.internal_hash,
        policy_file_sha256=policy.file_sha256,
        generation_profile=policy.generation_profile,
        policy_registry_sha256=registry_sha256,
        lpa_sha256=lpa_sha256,
        lpa_next_update=lpa_next_update,
    )


def verify_frozen_policy_attribute(signed_attrs_der: bytes, policy: SignaturePolicy) -> None:
    try:
        attrs = cms.CMSAttributes.load(signed_attrs_der, strict=True)
        found = [a.dump() for a in attrs if a["type"].dotted == SIG_POLICY_ID_OID]
    except (ValueError, TypeError, KeyError):
        raise StateIntegrityError("frozen signed attributes are not valid DER") from None
    if len(found) != 1 or found[0] != expected_policy_attribute(policy):
        raise StateIntegrityError("frozen policy attribute differs from the registry")


def check_state_policy(
    record_policy: str,
    decoded: DecodedState,
    registry: tuple[SignaturePolicy, ...] = REGISTRY,
) -> None:
    """Raise unless the decoded state may be finalized (or its artifact adopted) by this build."""
    binding = decoded.policy
    if binding is None:
        if generation_enabled(record_policy, registry):
            raise EngineError(ErrorCode.CONFLICT, LEGACY_CONFLICT)
        return
    if binding.policy_id != record_policy:
        raise StateIntegrityError("state policy differs from the authenticated record")
    entry = by_internal_id(binding.policy_internal_id, registry)
    if entry is None:
        raise StateIntegrityError("state is bound to a policy unknown to the registry")
    identity = (
        entry.contract_id,
        entry.oid,
        entry.version,
        entry.hash_algorithm,
        entry.internal_hash,
        entry.file_sha256,
    )
    frozen = (
        binding.policy_id,
        binding.policy_oid,
        binding.policy_version,
        binding.policy_hash_algorithm,
        binding.policy_hash_hex,
        binding.policy_file_sha256,
    )
    if identity != frozen:
        raise StateIntegrityError("state policy identity differs from the registry")
    if binding.generation_profile != entry.generation_profile:
        raise StateIntegrityError("state generation profile differs from the registry entry")
    verify_frozen_policy_attribute(decoded.prepared.signed_attrs_der, entry)
    if binding.generation_profile not in COMPATIBLE_GENERATION_PROFILES:
        raise EngineError(
            ErrorCode.CONFLICT, "Prepared with an incompatible generation profile; prepare again."
        )
    if not entry.generation_enabled:
        raise EngineError(ErrorCode.CONFLICT, GENERATION_DISABLED_CONFLICT)
