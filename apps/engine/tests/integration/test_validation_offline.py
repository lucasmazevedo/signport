# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5a: offline certificate validation with explicit trust and strict revocation.

Every test runs under ``no_network``: any socket connection, DNS lookup, certvalidator default
fetcher or system-trust fallback fails the test.
"""

import datetime as dt
import itertools
from collections.abc import Callable
from pathlib import Path

import pytest
from conftest import run
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID
from support.pki import NOW, Issued, LabPki, make_end_entity, make_intermediate, make_root
from support.revocation import (
    crl,
    delegated_responder,
    leaf,
    no_network,
    ocsp_response,
    resign_crl_with_dates,
    trust_store,
)

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.pdf.external_signing import (
    complete_external_signature,
    prepare_external_signature,
    sha256_hex,
)
from signport_engine.validation import checks as C
from signport_engine.validation.certificate import CertificateAssessment, LibraryOutcome, assess_certificate
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.evidence import PathEvidence
from signport_engine.validation.policy import SYNTHETIC_PROFILE, RevocationEvidence
from signport_engine.validation.signatures import assess_pdf_signatures
from signport_engine.validation.trust import TrustStore

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network  # re-exported fixture


@pytest.fixture
def trust(tmp_path: Path, pki: LabPki) -> TrustStore:
    return trust_store(tmp_path, [pki.root])


# The evaluation instant is the real current time: evidence such as an OCSP producedAt carries
# the real signing time, which is later than the session-wide NOW of the synthetic PKI.
def assess(
    trust: TrustStore,
    der: bytes,
    *,
    intermediates: tuple[bytes, ...],
    crls: tuple[bytes, ...] = (),
    ocsps: tuple[bytes, ...] = (),
    moment: dt.datetime | None = None,
) -> CertificateAssessment:
    return run(
        assess_certificate(
            der,
            intermediates=intermediates,
            trust=trust,
            profile=SYNTHETIC_PROFILE,
            evidence=RevocationEvidence(crls=crls, ocsps=ocsps),
            moment=moment or dt.datetime.now(dt.UTC),
        )
    )


def status(a: CertificateAssessment, dim: str) -> tuple[CheckStatus, str | None]:
    return a.checks[dim].status, a.checks[dim].code


# ------------------------------------------------------------------ chain, validity, key usage


def test_valid_path_with_crls_for_every_certificate(trust: TrustStore, pki: LabPki) -> None:
    a = assess(
        trust,
        pki.signer.der,
        intermediates=(pki.intermediate.der,),
        crls=(crl(pki.root), crl(pki.intermediate)),
    )
    assert a.decision is Decision.VALID
    assert all(c.status is CheckStatus.PASSED for c in a.checks.values())


def test_root_outside_the_bundle_is_never_trusted(tmp_path: Path, pki: LabPki) -> None:
    rogue_root = make_root("ROGUE ROOT")
    rogue_ca = make_intermediate(rogue_root, "ROGUE CA")
    signer = make_end_entity(rogue_ca, "ROGUE SIGNER")
    a = assess(
        trust_store(tmp_path, [pki.root]),
        signer.der,
        intermediates=(rogue_ca.der, rogue_root.der),  # client-supplied root is not an anchor
        crls=(crl(rogue_root), crl(rogue_ca)),
    )
    assert a.decision is not Decision.VALID
    assert status(a, "chain") == (CheckStatus.INDETERMINATE, C.CHAIN_NOT_FOUND)


def test_incomplete_chain_is_indeterminate(trust: TrustStore, pki: LabPki) -> None:
    a = assess(trust, pki.signer.der, intermediates=(), crls=(crl(pki.root), crl(pki.intermediate)))
    assert status(a, "chain") == (CheckStatus.INDETERMINATE, C.CHAIN_NOT_FOUND)
    assert a.decision is Decision.INDETERMINATE


@pytest.mark.parametrize(
    ("not_before", "not_after", "code"),
    [
        (NOW - dt.timedelta(days=30), NOW - dt.timedelta(days=1), C.CERT_EXPIRED),
        (NOW + dt.timedelta(days=1), NOW + dt.timedelta(days=30), C.CERT_NOT_YET_VALID),
    ],
)
def test_validity_period_is_checked_at_the_relevant_instant(
    trust: TrustStore, pki: LabPki, not_before: dt.datetime, not_after: dt.datetime, code: str
) -> None:
    cert = make_end_entity(pki.intermediate, "OUT OF VALIDITY", not_before=not_before, not_after=not_after)
    a = assess(
        trust, cert.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), crl(pki.intermediate))
    )
    assert status(a, "validity_period") == (CheckStatus.FAILED, code)
    assert a.decision is Decision.INVALID


def test_validity_at_a_historic_instant_uses_evidence_applicable_then(trust: TrustStore, pki: LabPki) -> None:
    """D3/D11: certificate expired NOW but valid at t; evidence issued before t is applicable."""
    t = NOW - dt.timedelta(days=5)
    cert = make_end_entity(
        pki.intermediate,
        "EXPIRED NOW",
        not_before=NOW - dt.timedelta(days=30),
        not_after=NOW - dt.timedelta(days=1),
    )
    since, until = t - dt.timedelta(days=1), t + dt.timedelta(days=6)
    a = assess(
        trust,
        cert.der,
        intermediates=(pki.intermediate.der,),
        crls=(
            crl(pki.root, this_update=since, next_update=until),
            crl(pki.intermediate, this_update=since, next_update=until),
        ),
        moment=t,
    )
    assert a.decision is Decision.VALID
    later = assess(
        trust,
        cert.der,
        intermediates=(pki.intermediate.der,),  # evidence issued after t
        crls=(crl(pki.root), crl(pki.intermediate)),
        moment=t,
    )
    assert later.decision is Decision.INDETERMINATE
    assert status(later, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_EVIDENCE_NOT_CURRENT)


@pytest.mark.parametrize("missing", ["non_repudiation", "digital_signature"])
def test_key_usage_profile(trust: TrustStore, pki: LabPki, missing: str) -> None:
    code = C.KEY_USAGE_INVALID
    cert = make_end_entity(
        pki.intermediate,
        "WRONG KU",
        non_repudiation=missing != "non_repudiation",
        digital_signature=missing != "digital_signature",
    )
    a = assess(
        trust, cert.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), crl(pki.intermediate))
    )
    assert status(a, "key_usage") == (CheckStatus.FAILED, code)
    assert a.decision is Decision.INVALID


def test_weak_rsa_key_is_rejected(trust: TrustStore, pki: LabPki) -> None:
    cert = make_end_entity(pki.intermediate, "RSA 1024", bits=1024)
    a = assess(
        trust, cert.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), crl(pki.intermediate))
    )
    assert a.checks["chain"].status is CheckStatus.FAILED
    assert a.decision is Decision.INVALID


# ------------------------------------------------------------------ revocation: CRL


def test_no_evidence_is_never_valid(trust: TrustStore, pki: LabPki) -> None:
    a = assess(trust, pki.signer.der, intermediates=(pki.intermediate.der,))
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_SOURCE_UNAVAILABLE)
    assert a.decision is Decision.INDETERMINATE


def test_intermediate_without_evidence_is_indeterminate(trust: TrustStore, pki: LabPki) -> None:
    a = assess(trust, pki.signer.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.intermediate),))
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_SOURCE_UNAVAILABLE)


@pytest.mark.parametrize(
    ("reason", "code"),
    [
        (None, C.REVOKED),
        (x509.ReasonFlags.key_compromise, C.REVOKED),
        (x509.ReasonFlags.certificate_hold, C.CERTIFICATE_ON_HOLD),  # applicable hold: not permanent
    ],
)
def test_revoked_end_entity(
    trust: TrustStore, pki: LabPki, reason: x509.ReasonFlags | None, code: str
) -> None:
    a = assess(
        trust,
        pki.signer.der,
        intermediates=(pki.intermediate.der,),
        crls=(crl(pki.root), crl(pki.intermediate, (pki.signer.cert,), reason=reason)),
    )
    assert status(a, "revocation") == (CheckStatus.FAILED, code)
    assert a.decision is Decision.INVALID


def test_revoked_intermediate(trust: TrustStore, pki: LabPki) -> None:
    a = assess(
        trust,
        pki.signer.der,
        intermediates=(pki.intermediate.der,),
        crls=(crl(pki.root, (pki.intermediate.cert,)), crl(pki.intermediate)),
    )
    assert status(a, "revocation") == (CheckStatus.FAILED, C.REVOKED)


@pytest.mark.parametrize(
    "bad",
    [
        "signed_by_other_ca",
        "unknown_critical_extension",
        "delta",
        "next_update_before_this_update",
        "remove_from_crl",
    ],
)
def test_invalid_crl_is_evidence_invalid_never_revoked(trust: TrustStore, pki: LabPki, bad: str) -> None:
    i = pki.intermediate
    listed = (pki.signer.cert,)  # even when the invalid CRL "says" revoked, it proves nothing
    variants: dict[str, Callable[[], bytes]] = {
        "signed_by_other_ca": lambda: crl(i, listed, signer=pki.root),
        "unknown_critical_extension": lambda: crl(
            i,
            listed,
            extra=(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.1"), b"\x05\x00"),),
            critical_extra=True,
        ),
        "delta": lambda: crl(i, listed, extra=(x509.DeltaCRLIndicator(1),), critical_extra=True),
        "next_update_before_this_update": lambda: resign_crl_with_dates(
            crl(i, listed),
            i,
            this_update=NOW - dt.timedelta(hours=1),
            next_update=NOW - dt.timedelta(hours=2),
        ),
        "remove_from_crl": lambda: crl(i, listed, reason=x509.ReasonFlags.remove_from_crl),
    }
    a = assess(trust, pki.signer.der, intermediates=(i.der,), crls=(crl(pki.root), variants[bad]()))
    assert a.checks["revocation"].status is CheckStatus.INDETERMINATE
    assert a.checks["revocation"].code == C.REVOCATION_EVIDENCE_INVALID
    assert a.decision is Decision.INDETERMINATE


@pytest.mark.parametrize("case", ["stale", "issued_after_instant", "no_next_update_ocsp"])
def test_authentic_but_not_current_evidence_is_distinguished(
    trust: TrustStore, pki: LabPki, aia: Issued, case: str
) -> None:
    """Insufficient currency is not the same as inauthentic evidence."""
    i = pki.intermediate
    if case == "no_next_update_ocsp":
        a = _ocsp_case(trust, pki, aia, (ocsp_response(aia, i, i, no_next_update=True),))
    else:
        window = {
            "stale": (NOW - dt.timedelta(days=10), NOW - dt.timedelta(days=1)),
            "issued_after_instant": (NOW + dt.timedelta(days=1), NOW + dt.timedelta(days=8)),
        }[case]
        a = assess(
            trust,
            pki.signer.der,
            intermediates=(i.der,),
            crls=(crl(pki.root), crl(i, (), this_update=window[0], next_update=window[1])),
        )
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_EVIDENCE_NOT_CURRENT)


def test_stale_crl_listing_a_permanent_revocation_still_proves_it(trust: TrustStore, pki: LabPki) -> None:
    i = pki.intermediate
    stale = crl(
        i,
        (pki.signer.cert,),
        this_update=NOW - dt.timedelta(days=10),
        next_update=NOW - dt.timedelta(days=1),
        revoked_at=NOW - dt.timedelta(days=11),
        reason=x509.ReasonFlags.key_compromise,
    )
    a = assess(trust, pki.signer.der, intermediates=(i.der,), crls=(crl(pki.root), stale))
    assert status(a, "revocation") == (CheckStatus.FAILED, C.REVOKED)


def test_malformed_supplied_evidence_is_a_bad_request(trust: TrustStore, pki: LabPki) -> None:
    for crls in ((crl(pki.root), b"\x30\x00"), (b"\x30\x03\x02\x01\x00",)):
        with pytest.raises(EngineError) as err:
            assess(trust, pki.signer.der, intermediates=(pki.intermediate.der,), crls=crls)
        assert err.value.code is ErrorCode.VALIDATION_FAILED


# ------------------------------------------------------------------ E2 critical risk


def test_revoked_signer_without_crl_dp_is_rejected_by_the_production_path(
    trust: TrustStore, pki: LabPki
) -> None:
    bare = make_end_entity(pki.intermediate, "SYNTHETIC NO CRLDP", crl_dp=False)
    a = assess(
        trust,
        bare.der,
        intermediates=(pki.intermediate.der,),
        crls=(crl(pki.root), crl(pki.intermediate, (bare.cert,))),
    )
    assert status(a, "revocation") == (CheckStatus.FAILED, C.REVOKED)
    assert a.decision is Decision.INVALID


def test_pdf_production_path_rejects_revoked_signer_without_crl_dp(
    trust: TrustStore, pki: LabPki, pdf: bytes
) -> None:
    """Same scenario as test_legacy_hard_fail_mode_skips_crls_without_distribution_points
    (E2), through the production code: the revoked signer is rejected."""
    bare = make_end_entity(pki.intermediate, "SYNTHETIC NO CRLDP", crl_dp=False)
    signed = _signed_pdf(pdf, bare.der, pki.chain_der, bare)
    revoked = (crl(pki.root), crl(pki.intermediate, (bare.cert,)))
    (result,) = run(
        assess_pdf_signatures(
            signed,
            trust=trust,
            profile=SYNTHETIC_PROFILE,
            evidence=RevocationEvidence(crls=revoked),
            moment=dt.datetime.now(dt.UTC),
        )
    )
    assert result.checks["integrity"].status is CheckStatus.PASSED
    assert result.checks["revocation"].status is CheckStatus.FAILED
    assert result.checks["revocation"].code == C.REVOKED
    assert result.decision is Decision.INVALID


def _signed_pdf(pdf: bytes, cert_der: bytes, chain: tuple[bytes, ...], signer: Issued) -> bytes:
    p = run(
        prepare_external_signature(
            pdf, expected_document_sha256=sha256_hex(pdf), certificate_der=cert_der, chain_der=chain
        )
    )
    sig = signer.key.sign(p.signed_attributes_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    return run(
        complete_external_signature(
            p, signature=sig, signature_algorithm="RSA_PKCS1_V1_5", certificate_sha256=p.certificate_sha256
        )
    )


def test_pdf_valid_signature_and_tampering(trust: TrustStore, pki: LabPki, pdf: bytes) -> None:
    signed = _signed_pdf(pdf, pki.signer.der, pki.chain_der, pki.signer)
    good = RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate)))
    moment = dt.datetime.now(dt.UTC)
    (ok,) = run(
        assess_pdf_signatures(signed, trust=trust, profile=SYNTHETIC_PROFILE, evidence=good, moment=moment)
    )
    assert ok.decision is Decision.VALID
    tampered = signed.replace(b"page 1", b"page 3", 1)
    (bad,) = run(
        assess_pdf_signatures(tampered, trust=trust, profile=SYNTHETIC_PROFILE, evidence=good, moment=moment)
    )
    assert bad.checks["integrity"].status is CheckStatus.FAILED
    assert bad.decision is Decision.INVALID
    (none,) = run(
        assess_pdf_signatures(
            signed, trust=trust, profile=SYNTHETIC_PROFILE, evidence=RevocationEvidence(), moment=moment
        )
    )
    assert none.decision is Decision.INDETERMINATE


# ------------------------------------------------------------------ revocation: OCSP


@pytest.fixture
def aia(pki: LabPki) -> Issued:
    return leaf(pki.intermediate, "AIA SIGNER")


def _ocsp_case(
    trust: TrustStore, pki: LabPki, cert: Issued, ocsps: tuple[bytes, ...], crls: tuple[bytes, ...] = ()
) -> CertificateAssessment:
    return assess(
        trust, cert.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), *crls), ocsps=ocsps
    )


def test_ocsp_good_from_the_issuer(trust: TrustStore, pki: LabPki, aia: Issued) -> None:
    a = _ocsp_case(trust, pki, aia, (ocsp_response(aia, pki.intermediate, pki.intermediate),))
    assert a.decision is Decision.VALID


def test_ocsp_from_an_authorised_delegated_responder(trust: TrustStore, pki: LabPki, aia: Issued) -> None:
    responder = delegated_responder(pki.intermediate)
    a = _ocsp_case(trust, pki, aia, (ocsp_response(aia, pki.intermediate, responder, include=(responder,)),))
    assert a.decision is Decision.VALID


@pytest.mark.parametrize(("case", "code"), [("revoked", C.REVOKED), ("revoked_hold", C.CERTIFICATE_ON_HOLD)])
def test_ocsp_revoked(trust: TrustStore, pki: LabPki, aia: Issued, case: str, code: str) -> None:
    reason = x509.ReasonFlags.certificate_hold if case == "revoked_hold" else None
    resp = ocsp_response(
        aia, pki.intermediate, pki.intermediate, status=ocsp.OCSPCertStatus.REVOKED, reason=reason
    )
    a = _ocsp_case(trust, pki, aia, (resp,))
    assert status(a, "revocation") == (CheckStatus.FAILED, code)


def test_ocsp_unknown_status(trust: TrustStore, pki: LabPki, aia: Issued) -> None:
    resp = ocsp_response(aia, pki.intermediate, pki.intermediate, status=ocsp.OCSPCertStatus.UNKNOWN)
    a = _ocsp_case(trust, pki, aia, (resp,))
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_STATUS_UNKNOWN)


@pytest.mark.parametrize(
    "case",
    [
        "unauthorised",
        "no_eku",
        "wrong_eku",
        "signed_by_root",
        "bad_signature",
        "responder_expired",
        "critical_extension",
        "produced_before_this_update",
        "responder_without_nocheck_and_no_crl",
    ],
)
def test_invalid_ocsp_is_evidence_invalid(trust: TrustStore, pki: LabPki, aia: Issued, case: str) -> None:
    i = pki.intermediate
    rogue = leaf(i, "ROGUE RESPONDER", ocsp_url=False)
    no_eku = delegated_responder(i, with_eku=False)
    wrong_eku = leaf(  # nocheck set so that the EKU is its only defect
        i, "CLIENT AUTH ONLY", ocsp_url=False, eku=(ExtendedKeyUsageOID.CLIENT_AUTH,), ocsp_nocheck=True
    )
    expired = delegated_responder(
        i, not_before=NOW - dt.timedelta(days=30), not_after=NOW - dt.timedelta(days=1)
    )
    checked = delegated_responder(i, nocheck=False)  # its own revocation must be shown by a CRL
    resp = {
        "unauthorised": lambda: ocsp_response(aia, i, rogue, include=(rogue,)),
        "no_eku": lambda: ocsp_response(aia, i, no_eku, include=(no_eku,)),
        "wrong_eku": lambda: ocsp_response(aia, i, wrong_eku, include=(wrong_eku,)),
        "signed_by_root": lambda: ocsp_response(aia, i, pki.root),
        "bad_signature": lambda: _flip_last_byte(ocsp_response(aia, i, i)),
        "responder_expired": lambda: ocsp_response(aia, i, expired, include=(expired,)),
        "critical_extension": lambda: ocsp_response(aia, i, i, critical_extension=True),
        "produced_before_this_update": lambda: ocsp_response(
            aia, i, i, this_update=NOW + dt.timedelta(hours=1), next_update=NOW + dt.timedelta(hours=12)
        ),
        "responder_without_nocheck_and_no_crl": lambda: ocsp_response(aia, i, checked, include=(checked,)),
    }[case]()
    a = _ocsp_case(trust, pki, aia, (resp,))
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_EVIDENCE_INVALID)


def test_valid_crl_revocation_is_not_hidden_by_a_valid_ocsp_good(
    trust: TrustStore, pki: LabPki, aia: Issued
) -> None:
    """certvalidator (CRL_OR_OCSP_REQUIRED) stops at the first 'good' source and accepts this
    certificate; the complementary classification downgrades it (D2)."""
    good_ocsp = ocsp_response(aia, pki.intermediate, pki.intermediate)
    a = _ocsp_case(trust, pki, aia, (good_ocsp,), crls=(crl(pki.intermediate, (aia.cert,)),))
    assert a.library.value == "ok"  # the library alone would have accepted it
    assert status(a, "revocation") == (CheckStatus.FAILED, C.REVOKED)
    assert a.decision is Decision.INVALID


def test_ocsp_good_for_a_certificate_without_ocsp_responder_is_not_valid(
    trust: TrustStore, pki: LabPki
) -> None:
    """certvalidator only consults OCSP for certificates that declare a responder (AIA)."""
    resp = ocsp_response(pki.signer, pki.intermediate, pki.intermediate)
    a = assess(
        trust, pki.signer.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root),), ocsps=(resp,)
    )
    assert a.decision is Decision.INDETERMINATE
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_CHECK_FAILED)


# ------------------------------------------------------------------ property: no evidence, no "valid"


def test_valid_requires_good_evidence_for_every_non_anchor_certificate(
    trust: TrustStore, pki: LabPki
) -> None:
    i, r, s = pki.intermediate, pki.root, pki.signer
    pool = {
        "root_crl_good": crl(r),
        "int_crl_good": crl(i),
        "int_crl_stale": crl(
            i, this_update=NOW - dt.timedelta(days=10), next_update=NOW - dt.timedelta(days=1)
        ),
        "int_crl_wrong_signer": crl(i, signer=r),
        "root_crl_wrong_signer": crl(r, signer=i),
    }
    for size in range(len(pool) + 1):
        for combo in itertools.combinations(pool, size):
            a = assess(trust, s.der, intermediates=(i.der,), crls=tuple(pool[k] for k in combo))
            has_good = {"root_crl_good", "int_crl_good"} <= set(combo)
            if a.decision is Decision.VALID:
                assert has_good, combo
            if not has_good:
                assert a.decision is not Decision.VALID, combo


def _flip_last_byte(der: bytes) -> bytes:
    """The signature BIT STRING is the last element of a BasicOCSPResponse: corrupt it."""
    return der[:-1] + bytes([der[-1] ^ 0x01])


def test_applicable_hold_versus_good_is_a_conflict_not_a_proven_revocation(
    trust: TrustStore, pki: LabPki, aia: Issued
) -> None:
    """The library accepts on the OCSP 'good'; the applicable hold makes it a conflict
    (indeterminate), not a permanent revocation and never 'valid'."""
    good_ocsp = ocsp_response(aia, pki.intermediate, pki.intermediate)
    held = crl(pki.intermediate, (aia.cert,), reason=x509.ReasonFlags.certificate_hold)
    a = _ocsp_case(trust, pki, aia, (good_ocsp,), crls=(held,))
    assert a.library.value == "ok"
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_EVIDENCE_CONFLICT)
    assert a.decision is Decision.INDETERMINATE


# ------------------------------------------------------------------ defence in depth (D2: never promote)


def test_library_rejection_is_never_promoted_even_if_a_dimension_mapping_is_wrong(
    trust: TrustStore, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If a future change mapped some library rejection to all-passed dimensions, the final
    guard still refuses to report 'valid'."""
    import signport_engine.validation.certificate as certificate

    def always_passed(*_args: object) -> certificate.Check:
        return certificate.Check.passed()

    monkeypatch.setattr(certificate, "_chain", always_passed)
    monkeypatch.setattr(certificate, "combine_revocation", always_passed)
    a = assess(trust, pki.signer.der, intermediates=(pki.intermediate.der,))  # no evidence: library rejects
    assert a.library is not certificate.LibraryOutcome.OK
    assert a.decision is not Decision.VALID


def test_library_key_usage_rejection_wins_over_the_own_check(
    trust: TrustStore, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    import signport_engine.validation.certificate as certificate

    def own_check_passes(*_args: object) -> certificate.Check:
        return certificate.Check.passed()

    monkeypatch.setattr(certificate, "_key_usage", own_check_passes)
    cert = make_end_entity(pki.intermediate, "NO NON-REPUDIATION", non_repudiation=False)
    a = assess(
        trust, cert.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), crl(pki.intermediate))
    )
    assert status(a, "key_usage") == (CheckStatus.FAILED, C.KEY_USAGE_INVALID)
    assert a.decision is Decision.INVALID


def test_pyhanko_distrust_is_never_promoted(
    trust: TrustStore, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A signature pyHanko does not trust (signer from an unknown CA) stays non-valid even if the
    certificate assessment were (wrongly) all-passed."""
    import signport_engine.validation.signatures as signatures

    rogue_ca = make_intermediate(make_root("ROGUE ROOT 2"), "ROGUE CA 2")
    rogue = make_end_entity(rogue_ca, "ROGUE SIGNER 2")
    signed = _signed_pdf(pdf, rogue.der, (rogue_ca.der,), rogue)

    async def all_passed(der: bytes, **_k: object) -> CertificateAssessment:
        checks = {
            d: signatures.Check.passed() for d in ("chain", "validity_period", "revocation", "key_usage")
        }
        return CertificateAssessment("0" * 64, checks, Decision.VALID, LibraryOutcome.OK, PathEvidence(()))

    monkeypatch.setattr(signatures, "assess_certificate", all_passed)
    (result,) = run(
        assess_pdf_signatures(
            signed,
            trust=trust,
            profile=SYNTHETIC_PROFILE,
            evidence=RevocationEvidence(),
            moment=dt.datetime.now(dt.UTC),
        )
    )
    assert result.decision is not Decision.VALID


# ---------------------------------------------- temporal semantics (revocationDate is the reference)

T = NOW - dt.timedelta(days=5)  # historic instant used below
THEN_FROM, THEN_UNTIL = T - dt.timedelta(days=1), T + dt.timedelta(days=6)


def _then(issuer: Issued) -> bytes:
    """A CRL applicable at the historic instant T, listing nothing."""
    return crl(issuer, this_update=THEN_FROM, next_update=THEN_UNTIL)


def _historic(trust: TrustStore, pki: LabPki, *crls: bytes) -> CertificateAssessment:
    return assess(
        trust,
        pki.signer.der,
        intermediates=(pki.intermediate.der,),
        crls=(_then(pki.root), *crls),
        moment=T,
    )


def test_permanent_revocation_in_a_crl_issued_after_the_instant(trust: TrustStore, pki: LabPki) -> None:
    """Retrospective information: a later authentic CRL dates the revocation before t."""
    later = crl(
        pki.intermediate,
        (pki.signer.cert,),
        revoked_at=T - dt.timedelta(hours=1),
        reason=x509.ReasonFlags.key_compromise,
    )
    a = _historic(trust, pki, later)
    assert status(a, "revocation") == (CheckStatus.FAILED, C.REVOKED)


def test_revocation_after_the_instant_does_not_revoke_at_the_instant(trust: TrustStore, pki: LabPki) -> None:
    later = crl(
        pki.intermediate,
        (pki.signer.cert,),
        revoked_at=T + dt.timedelta(days=1),
        reason=x509.ReasonFlags.key_compromise,
    )
    applicable_then = _then(pki.intermediate)
    a = _historic(trust, pki, later, applicable_then)
    assert a.decision is Decision.VALID


def test_old_hold_does_not_outweigh_current_good_evidence(trust: TrustStore, pki: LabPki) -> None:
    """A suspension in a stale CRL never invalidates the certificate indefinitely."""
    old_hold = crl(
        pki.intermediate,
        (pki.signer.cert,),
        reason=x509.ReasonFlags.certificate_hold,
        this_update=NOW - dt.timedelta(days=10),
        next_update=NOW - dt.timedelta(days=3),
        revoked_at=NOW - dt.timedelta(days=11),
    )
    current = crl(pki.intermediate)
    a = assess(
        trust, pki.signer.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), old_hold, current)
    )
    assert a.decision is Decision.VALID
    alone = assess(
        trust, pki.signer.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), old_hold)
    )
    assert alone.checks["revocation"].status is CheckStatus.INDETERMINATE  # not REVOKED forever
    assert alone.decision is not Decision.VALID


def test_invalidity_date_is_diagnostic_only(trust: TrustStore, pki: LabPki) -> None:
    """invalidityDate before t but revocationDate after t: not revoked at t (E5a rule); the
    observation is kept as a diagnostic instead of silently moving the revocation date."""
    later = crl(
        pki.intermediate,
        (pki.signer.cert,),
        revoked_at=T + dt.timedelta(days=1),
        invalidity=T - dt.timedelta(days=1),
        reason=x509.ReasonFlags.key_compromise,
    )
    a = _historic(trust, pki, later, _then(pki.intermediate))
    assert a.decision is Decision.VALID
    reasons = a.evidence.certificates[0].reasons
    assert "invalidity-date-precedes-revocation" in reasons
    assert "invalidity-date-before-instant" in reasons
    now = assess(
        trust,
        pki.signer.der,
        intermediates=(pki.intermediate.der,),
        crls=(
            crl(pki.root),
            crl(pki.intermediate, (pki.signer.cert,), invalidity=NOW - dt.timedelta(days=3)),
        ),
    )
    assert status(now, "revocation") == (CheckStatus.FAILED, C.REVOKED)
    assert "invalidity-date-precedes-revocation" in now.evidence.certificates[0].reasons


# ------------------------------------------------------------------ OCSP matching and responder identity


@pytest.mark.parametrize("case", ["other_certificate", "other_issuer_in_cert_id"])
def test_ocsp_for_another_certificate_or_issuer_is_not_relevant(
    trust: TrustStore, pki: LabPki, aia: Issued, case: str
) -> None:
    i = pki.intermediate
    other = leaf(i, "ANOTHER AIA SIGNER")
    resp = (
        ocsp_response(other, i, i)
        if case == "other_certificate"
        else ocsp_response(aia, i, i, cert_id_issuer=pki.root)
    )
    a = _ocsp_case(trust, pki, aia, (resp,))
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_SOURCE_UNAVAILABLE)


def test_ocsp_responder_identified_by_name(trust: TrustStore, pki: LabPki, aia: Issued) -> None:
    a = _ocsp_case(trust, pki, aia, (ocsp_response(aia, pki.intermediate, pki.intermediate, by_name=True),))
    assert a.decision is Decision.VALID


def test_delegated_responder_without_nocheck_shown_not_revoked_by_a_crl(
    trust: TrustStore, pki: LabPki, aia: Issued
) -> None:
    """Responder revocation is checked with CRLs only (bounded; no OCSP recursion)."""
    checked = delegated_responder(pki.intermediate, nocheck=False)
    resp = ocsp_response(aia, pki.intermediate, checked, include=(checked,))
    a = _ocsp_case(trust, pki, aia, (resp,), crls=(crl(pki.intermediate),))
    assert a.decision is Decision.VALID


def test_incoherent_ocsp_never_promotes_a_library_revocation(
    trust: TrustStore, pki: LabPki, aia: Issued
) -> None:
    """Revocation time after thisUpdate is incoherent: the item is INVALID for the classification,
    but the library already rejects it, and a rejection is never promoted (failed stays failed)."""
    resp = ocsp_response(
        aia,
        pki.intermediate,
        pki.intermediate,
        status=ocsp.OCSPCertStatus.REVOKED,
        revoked_at=NOW - dt.timedelta(minutes=1),
        this_update=NOW - dt.timedelta(minutes=5),
    )
    a = _ocsp_case(trust, pki, aia, (resp,))
    assert "ocsp-incoherent-dates" in a.evidence.certificates[0].reasons
    assert a.checks["revocation"].status is CheckStatus.FAILED  # never promoted
    assert a.checks["revocation"].code == C.REVOCATION_REJECTED_BY_LIBRARY  # but not "proven revoked"
    assert a.decision is Decision.INVALID


def test_ocsp_from_a_revoked_delegated_responder_is_rejected(
    trust: TrustStore, pki: LabPki, aia: Issued
) -> None:
    checked = delegated_responder(pki.intermediate, nocheck=False)
    resp = ocsp_response(aia, pki.intermediate, checked, include=(checked,))
    revokes_responder = crl(pki.intermediate, (checked.cert,))  # also a valid "good" CRL for the leaf
    a = _ocsp_case(trust, pki, aia, (resp,), crls=(revokes_responder,))
    assert "ocsp-responder-revoked" in a.evidence.certificates[0].reasons
    assert a.decision is Decision.VALID  # decided by the CRL, not by the rejected OCSP response


def test_incoherent_crl_never_promotes_a_library_revocation(trust: TrustStore, pki: LabPki) -> None:
    """A CRL entry dated after the CRL's thisUpdate is incoherent (classification: INVALID); the
    library still reads it as revoked, and that rejection is never promoted."""
    incoherent = crl(pki.intermediate, (pki.signer.cert,), revoked_at=NOW - dt.timedelta(minutes=10))
    a = assess(trust, pki.signer.der, intermediates=(pki.intermediate.der,), crls=(crl(pki.root), incoherent))
    assert "crl-incoherent-dates" in a.evidence.certificates[0].reasons
    assert a.checks["revocation"].status is CheckStatus.FAILED  # never promoted
    assert a.checks["revocation"].code == C.REVOCATION_REJECTED_BY_LIBRARY  # but not "proven revoked"


@pytest.mark.parametrize("defect", ["wrong_issuer", "bad_signature", "expired", "no_eku"])
def test_nocheck_only_waives_the_responder_revocation_check(
    trust: TrustStore, pki: LabPki, aia: Issued, defect: str
) -> None:
    """id-pkix-ocsp-nocheck never bypasses authorisation, signature, validity or EKU."""
    i = pki.intermediate
    if defect == "wrong_issuer":  # OCSPSigning + nocheck, but issued by the root, not by I
        responder = delegated_responder(pki.root)
        resp = ocsp_response(aia, i, responder, include=(responder,))
    elif defect == "bad_signature":
        responder = delegated_responder(i)
        resp = _flip_last_byte(ocsp_response(aia, i, responder, include=(responder,)))
    elif defect == "expired":
        responder = delegated_responder(
            i, not_before=NOW - dt.timedelta(days=30), not_after=NOW - dt.timedelta(days=1)
        )
        resp = ocsp_response(aia, i, responder, include=(responder,))
    else:
        responder = delegated_responder(i, with_eku=False)
        resp = ocsp_response(aia, i, responder, include=(responder,))
    responder.cert.extensions.get_extension_for_class(x509.OCSPNoCheck)  # nocheck is present
    a = _ocsp_case(trust, pki, aia, (resp,))
    assert status(a, "revocation") == (CheckStatus.INDETERMINATE, C.REVOCATION_EVIDENCE_INVALID)
    assert a.decision is Decision.INDETERMINATE
