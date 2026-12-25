# SPDX-License-Identifier: AGPL-3.0-or-later
"""Laboratory validation profile: a legitimate ``valid`` from the real validator, and what must never be.

The laboratory supplies CRLs issued by its own synthetic CAs, as pinned evidence. Nothing is relaxed: the same
validator evaluates them, and every case below that is not eligible must stay out of ``valid``.
"""

import dataclasses
import datetime as dt
import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

import pytest
from conftest import run
from cryptography import x509
from support.engine import FakeClock, service
from support.lab import lab_env, write_lab_evidence
from support.pki import NOW, Issued, LabPki, make_end_entity, make_root
from support.reports import signed_pdf
from support.revocation import crl, no_network, write_bundle

from signport_engine.errors import ConfigurationError, EngineError, ErrorCode
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.policies.icp_brasil.holder import HolderStatus, holder_identity
from signport_engine.validation import checks as C
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.report import ValidationReport
from signport_engine.validation.service import CertificateService, ValidationService, open_validation

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network


@dataclasses.dataclass
class Lab:
    env: dict[str, str]
    validation: ValidationService


def open_lab(env: dict[str, str]) -> Lab:
    engine = service(env, clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    validation, _certificates = open_validation(env, engine)
    return Lab(env, validation)


def check(report: ValidationReport, dimension: str) -> tuple[CheckStatus, str | None]:
    sig = report.signatures[0]
    c = sig.checks[dimension]
    return c.status, c.code


def decide(lab: Lab, pdf: bytes, **kw: object) -> ValidationReport:
    return run(lab.validation.validate_pdf(pdf, expected_sha256=sha256_hex(pdf), **kw))  # type: ignore[arg-type]


# ----------------------------------------------------------------------------- the legitimate valid
def test_the_laboratory_profile_reaches_valid_and_names_itself(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    lab = open_lab(lab_env(tmp_path, pki))
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)

    report = decide(lab, signed, expected_certificate_sha256=sha256_hex(pki.signer.der))

    assert report.decision is Decision.VALID
    assert report.trust_bundle_version.startswith("lab-")
    for dimension in (
        "integrity",
        "coverage",
        "chain",
        "validity_period",
        "revocation",
        "key_usage",
        "modifications",
    ):
        assert check(report, dimension) == (CheckStatus.PASSED, None), dimension


def test_without_laboratory_evidence_the_same_document_stays_indeterminate(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    """The cause of the original indeterminate: nothing to close the chain and prove non-revocation."""
    lab = open_lab(lab_env(tmp_path, pki, crls={}))
    report = decide(lab, signed_pdf(pdf, pki.signer, pki.chain_der))

    assert report.decision is Decision.INDETERMINATE
    assert check(report, "revocation")[0] is CheckStatus.INDETERMINATE
    assert check(report, "chain")[0] is CheckStatus.INDETERMINATE


# ----------------------------------------------------------------------------- never valid
def revoked_leaf(pki: LabPki, leaf: Issued) -> dict[str, bytes]:
    return {"root.crl": crl(pki.root), "intermediate.crl": crl(pki.intermediate, (leaf.cert,))}


def test_a_revoked_certificate_is_invalid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    leaf = make_end_entity(pki.intermediate, "REVOGADO SINTETICO")
    lab = open_lab(lab_env(tmp_path, pki, crls=revoked_leaf(pki, leaf)))
    report = decide(lab, signed_pdf(pdf, leaf, pki.chain_der))

    assert report.decision is Decision.INVALID
    assert check(report, "revocation") == (CheckStatus.FAILED, C.REVOKED)


def test_a_revoked_intermediate_is_never_valid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    crls = {"root.crl": crl(pki.root, (pki.intermediate.cert,)), "intermediate.crl": crl(pki.intermediate)}
    lab = open_lab(lab_env(tmp_path, pki, crls=crls))
    report = decide(lab, signed_pdf(pdf, pki.signer, pki.chain_der))

    assert report.decision is not Decision.VALID


def test_an_expired_certificate_is_invalid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    leaf = make_end_entity(
        pki.intermediate,
        "EXPIRADO SINTETICO",
        not_before=NOW - dt.timedelta(days=60),
        not_after=NOW - dt.timedelta(days=1),
    )
    lab = open_lab(lab_env(tmp_path, pki))
    report = decide(lab, signed_pdf(pdf, leaf, pki.chain_der))

    assert report.decision is Decision.INVALID
    assert check(report, "validity_period")[0] is CheckStatus.FAILED


def test_a_root_outside_the_bundle_is_never_trusted(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    foreign = make_root("SYNTHETIC FOREIGN ROOT")
    foreign_leaf = make_end_entity(foreign, "ESTRANHO SINTETICO", crl_dp=True)
    # Even with the foreign CA's own CRL pinned as evidence: evidence adds no trust.
    crls = {"root.crl": crl(pki.root), "intermediate.crl": crl(pki.intermediate), "foreign.crl": crl(foreign)}
    lab = open_lab(lab_env(tmp_path, pki, crls=crls))
    report = decide(lab, signed_pdf(pdf, foreign_leaf, (foreign.der,)))

    assert report.decision is not Decision.VALID
    assert check(report, "chain")[0] is not CheckStatus.PASSED


def test_a_missing_intermediate_is_not_valid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    lab = open_lab(lab_env(tmp_path, pki))
    report = decide(lab, signed_pdf(pdf, pki.signer, ()))

    assert report.decision is not Decision.VALID
    assert check(report, "chain")[0] is not CheckStatus.PASSED


def test_stale_evidence_is_indeterminate(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    stale = crl(
        pki.intermediate, this_update=NOW - dt.timedelta(days=30), next_update=NOW - dt.timedelta(days=2)
    )
    lab = open_lab(lab_env(tmp_path, pki, crls={"root.crl": crl(pki.root), "intermediate.crl": stale}))
    report = decide(lab, signed_pdf(pdf, pki.signer, pki.chain_der))

    assert report.decision is Decision.INDETERMINATE
    assert check(report, "revocation")[0] is CheckStatus.INDETERMINATE


def test_evidence_signed_by_another_key_is_not_evidence(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    forged = crl(pki.intermediate, signer=pki.other_signer)
    lab = open_lab(lab_env(tmp_path, pki, crls={"root.crl": crl(pki.root), "intermediate.crl": forged}))
    report = decide(lab, signed_pdf(pdf, pki.signer, pki.chain_der))

    assert report.decision is not Decision.VALID


def test_a_document_altered_after_signing_is_not_valid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    lab = open_lab(lab_env(tmp_path, pki))
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    altered = signed.replace(pdf[100:130], bytes(30), 1)
    assert altered != signed

    try:
        report = decide(lab, altered)
    except EngineError:
        return  # refused outright is also never valid
    assert report.decision is not Decision.VALID


def test_other_bytes_than_expected_are_refused(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    lab = open_lab(lab_env(tmp_path, pki))
    signed = signed_pdf(pdf, pki.signer, pki.chain_der)
    with pytest.raises(EngineError) as error:
        run(lab.validation.validate_pdf(signed, expected_sha256="0" * 64))
    assert error.value.code is ErrorCode.DOCUMENT_HASH_MISMATCH


def test_another_certificate_than_expected_is_not_valid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    lab = open_lab(lab_env(tmp_path, pki))
    report = decide(
        lab,
        signed_pdf(pdf, pki.signer, pki.chain_der),
        expected_certificate_sha256=sha256_hex(pki.other_signer.der),
    )

    assert report.decision is not Decision.VALID


def test_another_policy_than_declared_is_not_valid(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    """The document declares no signature policy: an expectation of one cannot be met."""
    lab = open_lab(lab_env(tmp_path, pki))
    report = decide(lab, signed_pdf(pdf, pki.signer, pki.chain_der), expected_policy="icpbr-pades-rb")

    assert report.decision is not Decision.VALID


# ----------------------------------------------------------------------------- isolation
def refused(env: Mapping[str, str], pki: LabPki | None = None) -> None:
    engine = service(dict(env), clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    with pytest.raises(ConfigurationError):
        open_validation(env, engine)


@pytest.mark.parametrize("profile", ["production", "development"])
def test_laboratory_material_is_refused_outside_the_test_profile(
    tmp_path: Path, pki: LabPki, profile: str
) -> None:
    refused(lab_env(tmp_path, pki, profile=profile))


def test_the_laboratory_trust_bundle_is_refused_in_production_even_without_evidence(
    tmp_path: Path, pki: LabPki
) -> None:
    refused(lab_env(tmp_path, pki, crls={}, profile="production"))


def test_laboratory_evidence_needs_a_laboratory_trust_bundle(tmp_path: Path, pki: LabPki) -> None:
    refused(lab_env(tmp_path, pki, bundle_id="synthetic-test", version="2026.11.30-1"))


@pytest.mark.parametrize(
    ("bundle_id", "version"), [("lab-synthetic", "2026.12"), ("synthetic-test", "lab-2026.12")]
)
def test_a_half_laboratory_bundle_is_refused(
    tmp_path: Path, pki: LabPki, bundle_id: str, version: str
) -> None:
    refused(lab_env(tmp_path, pki, crls={}, bundle_id=bundle_id, version=version))


def test_the_evidence_is_pinned_and_closed(tmp_path: Path, pki: LabPki) -> None:
    env = lab_env(tmp_path, pki)
    directory = Path(env["ENGINE_LAB_REVOCATION_DIR"])
    wrong = dict(env, ENGINE_LAB_REVOCATION_SHA256="0" * 64)
    refused(wrong)
    (directory / "intermediate.crl").write_bytes(
        crl(pki.intermediate, (pki.signer.cert,))
    )  # tampered after pinning
    refused(env)


def test_an_unlisted_file_in_the_evidence_directory_is_refused(tmp_path: Path, pki: LabPki) -> None:
    env = lab_env(tmp_path, pki)
    (Path(env["ENGINE_LAB_REVOCATION_DIR"]) / "extra.crl").write_bytes(crl(pki.root))
    refused(env)


def test_the_evidence_settings_go_together(tmp_path: Path, pki: LabPki) -> None:
    env = lab_env(tmp_path, pki)
    del env["ENGINE_LAB_REVOCATION_SHA256"]
    refused(env)


def test_an_operational_trust_bundle_never_gets_laboratory_evidence_by_configuration(
    tmp_path: Path, pki: LabPki
) -> None:
    bundle = tmp_path / "ops-trust"
    digest = write_bundle(bundle, [pki.root], bundle_id="operational", version="2026.12.1")
    env = lab_env(tmp_path / "x", pki)
    env.update(ENGINE_TRUST_BUNDLE_DIR=str(bundle), ENGINE_TRUST_BUNDLE_SHA256=digest)
    write_lab_evidence(Path(env["ENGINE_LAB_REVOCATION_DIR"]), {"root.crl": crl(pki.root)})
    refused(env)


# --------------------------------------------------------------------------- holder data for the H-1 policy
# ----------------------------------------------------------------------------- holder data for the H-1 policy
# otherName of the certificate; the chain decision is separate (a CPF read here proves nothing about trust).
# otherName; the chain decision is separate (a CPF read here proves nothing about trust).
SYNTHETIC_CPF = "11144477735"


def pf_value(cpf: str) -> bytes:
    text = (
        "01011990" + cpf + "0" * 11 + "0" * 15
    ).encode()  # birth date, CPF, NIS, RG (the layout of DOC-ICP-04)
    return b"\x04" + bytes([len(text)]) + text


def test_the_engine_reads_the_holder_cpf_of_a_synthetic_natural_person_certificate(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    holder = make_end_entity(
        pki.intermediate,
        "TITULAR SINTETICO PF",
        holder_oid=x509.ObjectIdentifier("2.16.76.1.3.1"),
        holder_value=pf_value(SYNTHETIC_CPF),
    )
    identity = holder_identity(holder.der)
    assert (identity.status, identity.cpf) == (HolderStatus.PF_CPF, SYNTHETIC_CPF)

    lab = open_lab(lab_env(tmp_path, pki))
    info = lab_certificates(lab).inspect(holder.der)
    assert info["icp_brasil_holder_cpf"] == SYNTHETIC_CPF
    # The same certificate also signs and validates: the identity and the chain decision are separate facts.
    report = decide(
        lab, signed_pdf(pdf, holder, pki.chain_der), expected_certificate_sha256=sha256_hex(holder.der)
    )
    assert report.decision is Decision.VALID


@pytest.mark.parametrize(
    ("oid", "value", "status"),
    [
        (
            "2.16.76.1.3.4",
            pf_value(SYNTHETIC_CPF),
            HolderStatus.NOT_PF,
        ),  # a legal person's responsible: never the holder
        ("2.16.76.1.3.1", pf_value("00000000000"), HolderStatus.CPF_NOT_INFORMED),
        ("2.16.76.1.3.1", pf_value("11144477736"), HolderStatus.MALFORMED),  # wrong check digit
        ("2.16.76.1.3.1", b"\x04\x14" + b"00000000000SYNTHETIC", HolderStatus.MALFORMED),  # not the layout
    ],
)
def test_the_engine_never_invents_a_holder_cpf(
    pki: LabPki, oid: str, value: bytes, status: HolderStatus
) -> None:
    cert = make_end_entity(
        pki.intermediate, "TITULAR", holder_oid=x509.ObjectIdentifier(oid), holder_value=value
    )
    identity = holder_identity(cert.der)
    assert identity.status is status
    assert identity.cpf is None


def lab_certificates(lab: Lab) -> CertificateService:
    engine = service(lab.env, clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    return open_validation(lab.env, engine)[1]


def test_no_laboratory_material_ships_in_the_package() -> None:
    """Laboratory bundles, CRLs and keys exist only under tests: the package carries code, not material."""
    package = Path(__file__).resolve().parents[2] / "src" / "signport_engine"
    kinds = {".crl", ".pem", ".der", ".key", ".p12", ".pfx"}
    material = [p.name for p in package.rglob("*") if p.suffix in kinds]
    assert material == []


def test_certificate_validation_under_the_laboratory_profile_proves_non_revocation(
    tmp_path: Path, pki: LabPki
) -> None:
    """H-1 checks the certificate before preparation: the laboratory journey must pass that check honestly."""
    lab = open_lab(lab_env(tmp_path, pki))
    verdict = run(lab_certificates(lab).validate(pki.signer.der, pki.chain_der))
    assert verdict["decision"] == "valid"
    assert verdict["checks"]["revocation"]["status"] == "passed"  # type: ignore[index]

    revoked = make_end_entity(pki.intermediate, "REVOGADO SINTETICO")
    lab = open_lab(lab_env(tmp_path / "revoked", pki, crls=revoked_leaf(pki, revoked)))
    verdict = run(lab_certificates(lab).validate(revoked.der, pki.chain_der))
    assert verdict["decision"] != "valid"

    bare = open_lab(lab_env(tmp_path / "bare", pki, crls={}))
    verdict = run(lab_certificates(bare).validate(pki.signer.der, pki.chain_der))
    assert verdict["decision"] == "indeterminate"  # no lab-specific skip of revocation


def _manifest(env: dict[str, str], doc: str) -> dict[str, str]:
    directory = Path(env["ENGINE_LAB_REVOCATION_DIR"])
    (directory / "manifest.json").write_text(doc)
    return dict(env, ENGINE_LAB_REVOCATION_SHA256=hashlib.sha256(doc.encode()).hexdigest())


def test_the_manifest_is_as_strict_as_the_trust_bundle_manifest(tmp_path: Path, pki: LabPki) -> None:
    env = lab_env(tmp_path, pki)
    good = json.loads((Path(env["ENGINE_LAB_REVOCATION_DIR"]) / "manifest.json").read_text())
    refused(_manifest(env, json.dumps(dict(good, format=True))))
    refused(_manifest(env, json.dumps(good).replace('"format": 1', '"format": 1, "format": 1')))
    refused(_manifest(env, json.dumps(dict(good, profile="lab-other"))))


def test_a_pinned_file_that_is_not_a_crl_is_refused_at_startup(tmp_path: Path, pki: LabPki) -> None:
    refused(lab_env(tmp_path, pki, crls={"root.crl": b"not a crl"}))
