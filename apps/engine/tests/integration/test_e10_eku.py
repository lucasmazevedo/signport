# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E10.1 (#32): Extended Key Usage of the DOCUMENT SIGNER role.

A present EKU without a document-signing purpose is refused in the generic (E5) and ICP-Brasil
certificate dimension and before any preparation; an absent EKU is no restriction; other roles
(LPA signer, CA, TSA) keep their own rules. Synthetic PKI only."""

from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier
from support.http import api, assert_http_error, preparation_body
from support.pdfs import synthetic_pdf
from support.pki import Issued, LabPki, make_end_entity
from support.reports import assert_p0, p0_registry, pyhanko_signed

from signport_engine.eku import DOCUMENT_SIGNER_PURPOSES, document_signer_eku_compatible
from signport_engine.policies.icp_brasil import evaluator
from signport_engine.policies.icp_brasil.lpa import LPA_SIGNER_PROFILE
from signport_engine.validation import checks as C
from signport_engine.validation.certificate import _key_usage  # pyright: ignore[reportPrivateUsage]
from signport_engine.validation.policy import ICP_BRASIL_PROFILE, SYNTHETIC_PROFILE

DOCUMENT_SIGNING = ObjectIdentifier("1.3.6.1.5.5.7.3.36")
ANY = ObjectIdentifier("2.5.29.37.0")
COMPATIBLE = [
    ExtendedKeyUsageOID.CLIENT_AUTH,
    ExtendedKeyUsageOID.EMAIL_PROTECTION,
    DOCUMENT_SIGNING,
    ANY,
]
INCOMPATIBLE = [
    ExtendedKeyUsageOID.SERVER_AUTH,
    ExtendedKeyUsageOID.CODE_SIGNING,
    ExtendedKeyUsageOID.TIME_STAMPING,
    ExtendedKeyUsageOID.OCSP_SIGNING,
]
DOCUMENT_PROFILES = [SYNTHETIC_PROFILE, ICP_BRASIL_PROFILE]


def leaf(pki: LabPki, *eku: ObjectIdentifier, critical: bool = False) -> x509.Certificate:
    return make_end_entity(pki.intermediate, "EKU TEST", eku=eku or None, eku_critical=critical).cert


def malformed_eku(pki: LabPki) -> x509.Certificate:
    """An EKU extension whose value is not a SEQUENCE OF OID (garbage DER)."""
    base = make_end_entity(pki.intermediate, "EKU MALFORMED")
    builder = (
        x509.CertificateBuilder()
        .subject_name(base.cert.subject)
        .issuer_name(base.cert.issuer)
        .public_key(base.key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(base.cert.not_valid_before_utc)
        .not_valid_after(base.cert.not_valid_after_utc)
    )
    for ext in base.cert.extensions:
        builder = builder.add_extension(ext.value, critical=ext.critical)
    builder = builder.add_extension(
        x509.UnrecognizedExtension(x509.oid.ExtensionOID.EXTENDED_KEY_USAGE, b"\x05\x00"), critical=False
    )
    return builder.sign(pki.intermediate.key, hashes.SHA256())


# ------------------------------------------------------------------ the rule
def test_purposes_are_the_ones_the_normative_evaluator_approved() -> None:
    assert DOCUMENT_SIGNER_PURPOSES == evaluator._SIGNATURE_PURPOSES  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize("profile", DOCUMENT_PROFILES, ids=lambda p: p.name)
def test_absent_eku_is_no_restriction(pki: LabPki, profile: object) -> None:
    cert = leaf(pki)
    assert document_signer_eku_compatible(cert)
    assert _key_usage(cert, profile).status is C.CheckStatus.PASSED  # type: ignore[arg-type]


@pytest.mark.parametrize("purpose", COMPATIBLE, ids=lambda o: o.dotted_string)
@pytest.mark.parametrize("critical", [False, True])
@pytest.mark.parametrize("profile", DOCUMENT_PROFILES, ids=lambda p: p.name)
def test_compatible_eku_passes_critical_or_not(
    pki: LabPki, purpose: ObjectIdentifier, critical: bool, profile: object
) -> None:
    cert = leaf(pki, purpose, critical=critical)
    assert _key_usage(cert, profile).status is C.CheckStatus.PASSED  # type: ignore[arg-type]


@pytest.mark.parametrize("purpose", INCOMPATIBLE, ids=lambda o: o.dotted_string)
@pytest.mark.parametrize("critical", [False, True])
@pytest.mark.parametrize("profile", DOCUMENT_PROFILES, ids=lambda p: p.name)
def test_incompatible_eku_alone_fails(
    pki: LabPki, purpose: ObjectIdentifier, critical: bool, profile: object
) -> None:
    cert = leaf(pki, purpose, critical=critical)
    check = _key_usage(cert, profile)  # type: ignore[arg-type]
    assert (check.status, check.code) == (C.CheckStatus.FAILED, C.EXTENDED_KEY_USAGE_INVALID)


@pytest.mark.parametrize("profile", DOCUMENT_PROFILES, ids=lambda p: p.name)
def test_mixed_usages_pass_when_one_is_compatible(pki: LabPki, profile: object) -> None:
    cert = leaf(pki, ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH)
    assert _key_usage(cert, profile).status is C.CheckStatus.PASSED  # type: ignore[arg-type]
    only_bad = leaf(pki, ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CODE_SIGNING)
    assert _key_usage(only_bad, profile).status is C.CheckStatus.FAILED  # type: ignore[arg-type]


@pytest.mark.parametrize("profile", DOCUMENT_PROFILES, ids=lambda p: p.name)
def test_malformed_eku_is_never_presumed_compatible(pki: LabPki, profile: object) -> None:
    cert = malformed_eku(pki)
    assert not document_signer_eku_compatible(cert)
    assert _key_usage(cert, profile).status is C.CheckStatus.FAILED  # type: ignore[arg-type]


def test_other_roles_do_not_use_the_document_signer_rule(pki: LabPki) -> None:
    """The LPA signer keeps its own explicit, stricter rule (lpa.py condition 3); the profile
    used for it never applies the document-signer EKU check."""
    assert LPA_SIGNER_PROFILE.document_signer_purposes == frozenset()
    cert = leaf(pki, ExtendedKeyUsageOID.SERVER_AUTH)
    assert _key_usage(cert, LPA_SIGNER_PROFILE).status is C.CheckStatus.PASSED


def test_issuing_cas_are_not_judged_by_the_leaf_rule(pki: LabPki) -> None:
    """Only the end entity goes through _key_usage; CA certificates of the lab PKI (no EKU)
    and their profile checks are unchanged."""
    for ca in (pki.root.cert, pki.intermediate.cert):
        assert document_signer_eku_compatible(ca)


# ------------------------------------------------------------------ preparation (before anything is signed)
@pytest.mark.parametrize(
    ("eku", "allowed"),
    [((), True), ((ExtendedKeyUsageOID.CLIENT_AUTH,), True), ((ExtendedKeyUsageOID.SERVER_AUTH,), False)],
)
def test_preparation_refuses_a_signer_whose_eku_excludes_document_signing(
    tmp_path: Path, pki: LabPki, eku: tuple[ObjectIdentifier, ...], allowed: bool
) -> None:
    signer = make_end_entity(pki.intermediate, "EKU PREP", eku=eku or None)
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        r = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha, signer=signer))
        if allowed:
            assert r.status_code == 201, r.text
        else:
            assert_http_error(r, "CERTIFICATE_INVALID")


# ------------------------------------------------------------------ generic validation through the HTTP API
def generic_signed(pki: LabPki, signer: Issued) -> bytes:
    return pyhanko_signed(synthetic_pdf(), signer, (pki.intermediate, pki.root), "Generic1")


@pytest.mark.parametrize(
    ("eku", "decision", "key_usage"),
    [
        (None, "indeterminate", "passed"),  # offline revocation is never 'passed'
        ((ExtendedKeyUsageOID.EMAIL_PROTECTION,), "indeterminate", "passed"),
        ((ExtendedKeyUsageOID.SERVER_AUTH,), "invalid", "failed"),
    ],
)
def test_generic_pdf_validation_over_http_applies_the_document_signer_eku(
    tmp_path: Path, pki: LabPki, eku: tuple[ObjectIdentifier, ...] | None, decision: str, key_usage: str
) -> None:
    signer = make_end_entity(pki.intermediate, "EKU GENERIC", eku=eku)
    signed = generic_signed(pki, signer)
    with api(tmp_path) as engine:
        ref, sha = engine.store(signed)
        accepted = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
        assert accepted.status_code == 202, accepted.text
        report = engine.get(f"/v1/pdf/validations/{accepted.json()['validation_id']}")
        assert report.status_code == 200
        body = report.json()
        assert_p0(p0_registry(), "ValidationReport", body)
        [signature] = body["signatures"]
        assert signature["checks"]["key_usage"]["status"] == key_usage
        if key_usage == "failed":
            assert signature["checks"]["key_usage"]["code"] == "EXTENDED_KEY_USAGE_INVALID"
        assert signature["checks"]["integrity"]["status"] == "passed"
        assert body["decision"] == decision
