# SPDX-License-Identifier: AGPL-3.0-or-later
"""P3-D4 (O-3): what the Engine's certificate assessment does with the certificate material a client supplies.

Synthetic lab PKI only, the real current time, no network. A synthetic outcome is not ICP-Brasil
validation. The rows document why a signing selection would need the whole leaf DER and the
intermediates, and why a root sent by the client is never an anchor.
"""

import datetime as dt
from pathlib import Path

import pytest
from conftest import run
from support.pki import LabPki, make_end_entity, make_intermediate, make_root
from support.revocation import crl, no_network, trust_store

from signport_engine.validation.certificate import assess_certificate
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.policy import SYNTHETIC_PROFILE, RevocationEvidence
from signport_engine.validation.trust import TrustStore

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network


@pytest.fixture
def trust(tmp_path: Path, pki: LabPki) -> TrustStore:
    return trust_store(tmp_path, [pki.root])


def assess(
    trust: TrustStore,
    der: bytes,
    intermediates: tuple[bytes, ...],
    crls: tuple[bytes, ...] = (),
    moment: dt.datetime | None = None,
):
    return run(
        assess_certificate(
            der,
            intermediates=intermediates,
            trust=trust,
            profile=SYNTHETIC_PROFILE,
            evidence=RevocationEvidence(crls=crls, ocsps=()),
            moment=moment or dt.datetime.now(dt.UTC),
        )
    )


def test_leaf_only_without_the_intermediate_has_no_path(trust: TrustStore, pki: LabPki) -> None:
    a = assess(trust, pki.signer.der, (), (crl(pki.root), crl(pki.intermediate)))
    assert a.decision is Decision.INDETERMINATE
    assert (a.checks["chain"].status, a.checks["chain"].code) == (
        CheckStatus.INDETERMINATE,
        "CHAIN_NOT_FOUND",
    )


def test_the_supplied_intermediate_completes_the_path(trust: TrustStore, pki: LabPki) -> None:
    a = assess(trust, pki.signer.der, (pki.intermediate.der,), (crl(pki.root), crl(pki.intermediate)))
    assert a.decision is Decision.VALID


def test_a_root_the_client_also_sends_changes_nothing_when_it_is_already_trusted(
    trust: TrustStore, pki: LabPki
) -> None:
    a = assess(
        trust, pki.signer.der, (pki.intermediate.der, pki.root.der), (crl(pki.root), crl(pki.intermediate))
    )
    assert a.decision is Decision.VALID


def test_a_root_sent_by_the_client_is_never_an_anchor(trust: TrustStore) -> None:
    other = make_root("OTHER UNKNOWN ROOT")
    intermediate = make_intermediate(other, "OTHER INTERMEDIATE")
    signer = make_end_entity(intermediate, "OTHER SIGNER")
    a = assess(trust, signer.der, (intermediate.der, other.der))
    assert a.decision is Decision.INDETERMINATE
    assert a.checks["chain"].code == "CHAIN_NOT_FOUND"


def test_without_revocation_evidence_the_decision_is_indeterminate(trust: TrustStore, pki: LabPki) -> None:
    a = assess(trust, pki.signer.der, (pki.intermediate.der,))
    assert a.decision is Decision.INDETERMINATE
    assert a.checks["revocation"].code == "REVOCATION_SOURCE_UNAVAILABLE"


def test_an_expired_certificate_is_invalid(trust: TrustStore, pki: LabPki) -> None:
    a = assess(
        trust,
        pki.signer.der,
        (pki.intermediate.der,),
        (crl(pki.root), crl(pki.intermediate)),
        dt.datetime(2099, 1, 1, tzinfo=dt.UTC),
    )
    assert a.decision is Decision.INVALID
    assert a.checks["validity_period"].code == "CERT_EXPIRED"
