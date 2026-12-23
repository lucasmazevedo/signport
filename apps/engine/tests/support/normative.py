# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic normative environment for Engine service tests (E7b.2). Everything is synthetic.

Since E7b.2 ``icpbr-pades-rb`` means AD-RB only: a service can prepare nothing without an
accepted, authenticated LPA. Tests therefore run against a synthetic basis (registry with a
synthetic AD-RB generation entry, synthetic LPA signer CNPJ, the lab root as anchor), a
provisioned synthetic bundle and the lab root as trust store. The official basis is untouched
and has its own tests; a production process has no way to install a synthetic basis.

Worker subprocesses (spawn) receive the basis in the test-only environment member
``SIGNPORT_TEST_NORMATIVE`` and install it before opening the Engine; the Engine never reads it.
"""

import dataclasses
import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from support.icp_policy import (
    SYNTHETIC_CNPJ,
    LpaItem,
    lpa_signer,
    sign_lpa,
    synthetic_lpa,
    synthetic_pa,
    synthetic_registry_entry,
)
from support.icp_policy import write_bundle as write_policy_bundle
from support.pki import NOW, LabPki
from support.revocation import crl
from support.revocation import write_bundle as write_trust_bundle

from signport_engine.policies.icp_brasil import basis as basis_mod
from signport_engine.policies.icp_brasil.basis import NormativeBasis
from signport_engine.policies.icp_brasil.registry import REGISTRY, SignaturePolicy, Support, check_registry

POLICY_OID = "2.999.7.1.11.1.3"  # private-use arc, never an ICP-Brasil OID
PERIOD = (
    dt.datetime(2020, 1, 1, tzinfo=dt.UTC),
    dt.datetime(2099, 1, 1, tzinfo=dt.UTC),
)  # fixed: same PA bytes
ENV_KEY = "SIGNPORT_TEST_NORMATIVE"


def synthetic_entry(pa: bytes, anchors: tuple[str, ...]) -> SignaturePolicy:
    entry = synthetic_registry_entry(pa, POLICY_OID, PERIOD, anchors, version="1.3")
    return dataclasses.replace(entry, internal_id="synthetic-adrb-1.3", generation_enabled=True)


def synthetic_basis(pa: bytes, anchors: tuple[str, ...]) -> NormativeBasis:
    recognized = tuple(p for p in REGISTRY if Support.GENERATION not in p.support)
    return NormativeBasis(
        check_registry((*recognized, synthetic_entry(pa, anchors))), SYNTHETIC_CNPJ, anchors
    )


@dataclass(frozen=True)
class SyntheticNormative:
    basis: NormativeBasis
    entry: SignaturePolicy
    pa: bytes
    env: dict[str, str]  # members to add to an Engine environment


def build(
    pki: LabPki,
    directory: Path,
    *,
    lpa_days: int = 60,
    trust_bundle_id: str = "synthetic-test",
    trust_version: str = "2026.11.30-1",
) -> SyntheticNormative:
    pa = synthetic_pa(POLICY_OID, PERIOD)
    root_sha = hashlib.sha256(pki.root.der).hexdigest()
    basis = synthetic_basis(pa, (root_sha,))
    entry = next(p for p in basis.registry if p.generation_enabled)
    lpa = synthetic_lpa(
        [LpaItem(POLICY_OID, PERIOD, hashlib.sha256(pa).hexdigest())], NOW + dt.timedelta(days=lpa_days)
    )
    this_update, next_update = NOW - dt.timedelta(days=30), NOW + dt.timedelta(days=365)
    policy_digest = write_policy_bundle(
        directory / "policies",
        lpa=lpa,
        signature=sign_lpa(lpa, lpa_signer(pki.intermediate)),
        policies=[pa],
        certificates=[pki.intermediate.der],
        crls=[
            crl(pki.root, this_update=this_update, next_update=next_update),
            crl(pki.intermediate, this_update=this_update, next_update=next_update),
        ],
    )
    trust_digest = write_trust_bundle(
        directory / "trust", [pki.root], bundle_id=trust_bundle_id, version=trust_version
    )
    env = {
        "ENGINE_POLICY_BUNDLE_DIR": str(directory / "policies"),
        "ENGINE_POLICY_BUNDLE_SHA256": policy_digest,
        "ENGINE_TRUST_BUNDLE_DIR": str(directory / "trust"),
        "ENGINE_TRUST_BUNDLE_SHA256": trust_digest,
        ENV_KEY: json.dumps({"pa": pa.hex(), "anchors": [root_sha]}),
    }
    return SyntheticNormative(basis, entry, pa, env)


# The environment the session fixture provisioned (None: tests that manage their own basis).
ACTIVE: SyntheticNormative | None = None


def install_from_env(env: Mapping[str, str]) -> None:
    """Worker subprocesses only: install the synthetic basis carried by the test environment."""
    raw = env.get(ENV_KEY)
    if raw is None:
        return
    doc = json.loads(raw)
    basis_mod._ACTIVE = synthetic_basis(bytes.fromhex(doc["pa"]), tuple(doc["anchors"]))  # pyright: ignore[reportPrivateUsage]
