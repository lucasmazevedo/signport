# SPDX-License-Identifier: AGPL-3.0-or-later
"""E6b: validation of documents with several signatures and later revisions.

Every signature is validated individually (integrity, trust, revocation) and its later
modifications are classified with the SAME analysis incremental signing uses
(``pdf/prior_signatures.py``). Synthetic PKI and PDFs only; no network.
"""

import dataclasses
import datetime as dt
import hashlib
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from referencing import Registry
from support.engine import FakeClock, service
from support.pki import Issued, LabPki, make_end_entity, make_root
from support.reports import assert_p0, p0_registry, signed_pdf, timestamped_pdfs, validation_env
from support.revocation import crl, no_network
from support.signed_pdfs import (
    FieldMDPAction,
    FieldMDPSpec,
    MDPPerm,
    add_empty_field,
    change_page_content,
    hide_field,
    pyhanko_sign,
)

from signport_engine.pdf import prior_signatures as pdfsig
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.service import PreparationService
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.policy import RevocationEvidence
from signport_engine.validation.report import COVERAGE_INCOMPLETE, SignatureResult, ValidationReport
from signport_engine.validation.report import EXPECTED_CERTIFICATE_MISMATCH as MISMATCH
from signport_engine.validation.service import CertificateService, ValidationService, open_validation

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network


@dataclasses.dataclass
class Ctx:
    engine: PreparationService
    validation: ValidationService
    certificates: CertificateService


@pytest.fixture
def ctx(tmp_path: Path, pki: LabPki) -> Ctx:
    env = validation_env(tmp_path, pki)
    engine = service(env, clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    vs, cs = open_validation(env, engine)
    return Ctx(engine, vs, cs)


@pytest.fixture(scope="module")
def registry() -> Registry:
    return p0_registry()


def good(pki: LabPki) -> RevocationEvidence:
    return RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate)))


def validate(c: Ctx, pdf: bytes, pki: LabPki, **kw: Any) -> ValidationReport:
    kw.setdefault("evidence", good(pki))
    return run(c.validation.validate_pdf(pdf, expected_sha256=sha256_hex(pdf), **kw))


def sign(pdf: bytes, pki: LabPki, name: str, signer: Issued | None = None, **kw: Any) -> bytes:
    return pyhanko_sign(pdf, signer or pki.other_signer, (pki.intermediate,), name, **kw)


def by_name(r: ValidationReport) -> dict[str, SignatureResult]:
    return {s.field_name: s for s in r.signatures}


def check(s: SignatureResult, name: str) -> tuple[CheckStatus, str | None]:
    return s.checks[name].status, s.checks[name].code


def assert_reported(c: Ctx, r: ValidationReport, registry: Registry) -> None:
    assert_p0(registry, "ValidationReport", r.to_p0())
    assert c.validation.get(r.validation_id) == r  # persisted, decrypted, identical


# ------------------------------------------------------------------ valid documents


def test_a_single_signature_has_effective_modifications(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    r = validate(ctx, signed_pdf(pdf, pki.signer, pki.chain_der), pki)
    [s] = r.signatures
    assert check(s, "modifications") == (CheckStatus.PASSED, None)
    assert check(s, "coverage") == (CheckStatus.PASSED, None)
    assert r.decision is Decision.VALID
    assert_reported(ctx, r, registry)


def test_several_valid_signatures_with_distinct_certificates(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    doc = sign(sign(pdf, pki, "A"), pki, "B", signer=third)
    r = validate(ctx, doc, pki)
    a, b = by_name(r)["A"], by_name(r)["B"]
    assert a.signer_certificate_sha256 != b.signer_certificate_sha256
    for s in (a, b):
        assert s.decision is Decision.VALID, s.checks
        assert check(s, "modifications") == (CheckStatus.PASSED, None)  # B's signature: form filling
    assert ("signed-revision:1" in a.diagnostics) and ("signed-revision:2" in b.diagnostics)  # noqa: PT018
    assert r.decision is Decision.VALID
    assert_reported(ctx, r, registry)


def test_certified_document_with_a_permitted_later_signature(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    doc = sign(sign(pdf, pki, "Author", certify=True, docmdp=MDPPerm.FILL_FORMS), pki, "Approver")
    r = validate(ctx, doc, pki)
    assert "kind:certification" in by_name(r)["Author"].diagnostics
    assert check(by_name(r)["Author"], "modifications") == (CheckStatus.PASSED, None)
    assert r.decision is Decision.VALID


# ------------------------------------------------------------------ invalid / indeterminate among valid


def test_an_invalid_signature_among_valid_ones(ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry) -> None:
    import re

    doc = bytearray(sign(sign(pdf, pki, "A"), pki, "B"))
    last = list(re.finditer(rb"/Contents\s*<([0-9a-fA-F]+)>", bytes(doc)))[-1]
    raw = bytes.fromhex(last.group(1).decode())
    n = raw[1] & 0x7F
    total = 2 + n + int.from_bytes(raw[2 : 2 + n], "big")
    pos = last.start(1) + 2 * total - 20  # inside B's signature value (end of its SignerInfo)
    doc[pos : pos + 2] = b"00" if bytes(doc[pos : pos + 2]) != b"00" else b"11"
    r = validate(ctx, bytes(doc), pki)
    assert by_name(r)["A"].decision is Decision.VALID
    assert by_name(r)["B"].decision is Decision.INVALID
    assert check(by_name(r)["B"], "integrity")[0] is CheckStatus.FAILED
    assert r.decision is Decision.INVALID
    assert_reported(ctx, r, registry)


def test_an_untrusted_signature_is_not_corruption(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    stranger = make_end_entity(make_root("UNRELATED SYNTHETIC ROOT"), "TITULAR DE OUTRA AC")
    doc = pyhanko_sign(sign(pdf, pki, "A"), stranger, (), "Stranger")
    r = validate(ctx, doc, pki)
    s = by_name(r)["Stranger"]
    assert check(s, "integrity") == (CheckStatus.PASSED, None)  # bytes intact
    assert check(s, "modifications") == (CheckStatus.PASSED, None)
    assert s.decision is not Decision.VALID  # trust, not integrity
    assert by_name(r)["A"].decision is Decision.VALID
    assert r.decision is not Decision.VALID


def test_a_revoked_signer_is_not_corrupted_bytes(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    doc = sign(sign(pdf, pki, "A"), pki, "B", signer=pki.signer)
    revoked = RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate, (pki.signer.cert,))))
    r = validate(ctx, doc, pki, evidence=revoked)
    b = by_name(r)["B"]
    assert check(b, "revocation")[0] is CheckStatus.FAILED
    assert check(b, "integrity") == (CheckStatus.PASSED, None)
    assert check(b, "modifications") == (CheckStatus.PASSED, None)
    assert by_name(r)["A"].decision is Decision.VALID


# ------------------------------------------------------------------ modifications


def test_forbidden_change_after_a_signature(ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry) -> None:
    r = validate(ctx, change_page_content(sign(pdf, pki, "A")), pki)
    [a] = r.signatures
    assert check(a, "modifications") == (CheckStatus.FAILED, pdfsig.MODIFICATION_NOT_PERMITTED)
    assert check(a, "integrity") == (CheckStatus.PASSED, None)  # its own bytes are intact
    assert a.decision is Decision.INVALID
    assert_reported(ctx, r, registry)


def test_docmdp_of_a_lock_is_cumulative_and_not_retroactive(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """First approval locks the document (/Lock /P 1); a second signature follows."""
    first = sign(
        pdf,
        pki,
        "First",
        field_mdp=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]),
        lock_p=MDPPerm.NO_CHANGES,
    )
    r = validate(ctx, sign(first, pki, "Second"), pki)
    assert check(by_name(r)["First"], "modifications") == (CheckStatus.FAILED, pdfsig.DOCMDP_VIOLATION)
    assert check(by_name(r)["Second"], "modifications") == (CheckStatus.PASSED, None)
    assert r.decision is Decision.INVALID


def test_fieldmdp_violation(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    first = sign(pdf, pki, "First", field_mdp=FieldMDPSpec(FieldMDPAction.ALL))
    r = validate(ctx, sign(first, pki, "Second"), pki)
    assert check(by_name(r)["First"], "modifications") == (CheckStatus.FAILED, pdfsig.FIELDMDP_VIOLATION)
    assert by_name(r)["Second"].decision is Decision.VALID


def test_unclassifiable_changes_are_indeterminate(
    ctx: Ctx, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(*_a: object, **_k: object) -> Any:
        raise ValueError("synthetic analysis failure")

    doc = sign(sign(pdf, pki, "A"), pki, "B")
    monkeypatch.setattr(pdfsig.DEFAULT_DIFF_POLICY, "review_file", boom)
    r = validate(ctx, doc, pki)
    assert check(by_name(r)["A"], "modifications") == (
        CheckStatus.INDETERMINATE,
        pdfsig.MODIFICATION_UNCLASSIFIED,
    )
    assert by_name(r)["A"].decision is Decision.INDETERMINATE
    assert by_name(r)["B"].decision is Decision.VALID  # nothing after B
    assert r.decision is Decision.INDETERMINATE


def test_bytes_after_the_last_revision(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    doc = sign(sign(pdf, pki, "A"), pki, "B") + b"\n9 0 obj\n<< >>\nendobj\n"
    r = validate(ctx, doc, pki)
    assert check(by_name(r)["B"], "coverage") == (CheckStatus.FAILED, COVERAGE_INCOMPLETE)
    assert r.decision is Decision.INVALID


# ------------------------------------------------------------------ hidden / removed signatures


def test_a_hidden_signature_is_reported_not_dropped(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    doc = hide_field(sign(sign(pdf, pki, "A"), pki, "B"), "A")
    r = validate(ctx, doc, pki)
    assert [s.field_name for s in r.signatures] == ["A", "B"]  # the removed one first
    gone = r.signatures[0]
    assert check(gone, "modifications") == (CheckStatus.FAILED, pdfsig.SIGNATURE_REMOVED)
    assert check(gone, "integrity") == (CheckStatus.PASSED, None)  # its bytes are still intact
    assert gone.decision is Decision.INVALID
    assert check(r.signatures[1], "modifications")[0] is CheckStatus.FAILED  # B: hiding is a change after it
    assert r.decision is Decision.INVALID
    assert_reported(ctx, r, registry)


# ------------------------------------------------------------------ document timestamps


def test_document_timestamp_integrity_is_not_temporal_trust(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    _, with_doc_ts = timestamped_pdfs(pdf, pki)
    r = validate(ctx, with_doc_ts, pki)
    ts = r.signatures[-1]
    assert check(ts, "integrity") == (CheckStatus.PASSED, None)  # token signature and imprint
    assert check(ts, "coverage") == (CheckStatus.PASSED, None)
    assert check(ts, "timestamp")[0] is CheckStatus.INDETERMINATE  # never temporal evidence (P1)
    assert ts.decision is Decision.INDETERMINATE
    tampered = bytearray(with_doc_ts)
    pos = bytes(tampered).rindex(b"/Adobe.PPKLite") + len(b"/Adobe.PPKLit")  # timestamp's /Filter
    tampered[pos : pos + 1] = b"f"  # covered by the timestamp, checked by nobody but the digest
    r2 = validate(ctx, bytes(tampered), pki)
    assert check(r2.signatures[-1], "integrity") == (CheckStatus.FAILED, pdfsig.DIGEST_MISMATCH)
    assert r2.signatures[-1].decision is Decision.INVALID
    assert r2.decision is Decision.INVALID  # E6b-R04: an invalid timestamp is never ignored


# ------------------------------------------------------------------ one interpretation


def test_validation_and_incremental_signing_share_one_analysis(pki: LabPki, pdf: bytes) -> None:
    """The refusal E6a raises is the same outcome E6b reports, for the same document."""
    first = sign(pdf, pki, "First", field_mdp=FieldMDPSpec(FieldMDPAction.ALL))
    doc = sign(first, pki, "Second")
    analysis = pdfsig.analyse_document(doc)
    outcome = next(a for a in analysis.signatures if a.field_name == "First").modifications
    with pytest.raises(pdfsig.PriorSignatureError) as err:
        pdfsig.inspect_prior_signatures(doc)
    assert (str(err.value), err.value.code) == (outcome.reason, outcome.code)


def test_a_signature_with_an_unsupported_subfilter_is_reported_not_dropped(
    ctx: Ctx, pki: LabPki, pdf: bytes
) -> None:
    """pyHanko's own enumeration silently skips such a signature (it only logs a warning)."""
    doc = bytearray(sign(sign(pdf, pki, "A"), pki, "B"))
    pos = bytes(doc).rindex(b"/ETSI.CAdES.detached")
    doc[pos + 1 : pos + 5] = b"etsi"  # B's /SubFilter (covered by B, so B is also not intact)
    r = validate(ctx, bytes(doc), pki)
    assert sorted(s.field_name for s in r.signatures) == ["A", "B"]
    b = by_name(r)["B"]
    assert check(b, "coverage") == (CheckStatus.FAILED, pdfsig.SIGNATURE_STRUCTURE_INVALID)
    assert "signature-not-recognized" in b.diagnostics
    assert b.decision is Decision.INVALID
    assert r.decision is Decision.INVALID


def test_cumulative_restrictions_across_three_signatures(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """Certification P=2, an approval locking only "Other", then a third signature: every
    restriction is respected, so all three are valid; adding FieldMDP /All on the approval
    makes ONLY that approval report the violation the third signature causes."""
    certified = sign(pdf, pki, "Author", certify=True, docmdp=MDPPerm.FILL_FORMS)
    ok = sign(
        sign(certified, pki, "Approver", field_mdp=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"])),
        pki,
        "Third",
    )
    r = validate(ctx, ok, pki)
    assert {n: s.decision for n, s in by_name(r).items()} == dict.fromkeys(
        ("Author", "Approver", "Third"), Decision.VALID
    )
    locked = sign(sign(certified, pki, "Approver", field_mdp=FieldMDPSpec(FieldMDPAction.ALL)), pki, "Third")
    r = validate(ctx, locked, pki)
    assert check(by_name(r)["Author"], "modifications") == (CheckStatus.PASSED, None)
    assert check(by_name(r)["Approver"], "modifications") == (CheckStatus.FAILED, pdfsig.FIELDMDP_VIOLATION)
    assert check(by_name(r)["Third"], "modifications") == (CheckStatus.PASSED, None)


def test_multi_signature_reports_survive_a_restart(
    tmp_path: Path, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    """Persistence and recovery: the encrypted report is read back by a NEW service instance."""
    env = validation_env(tmp_path, pki)
    engine = service(env, clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    vs, _ = open_validation(env, engine)
    doc = hide_field(sign(sign(pdf, pki, "A"), pki, "B"), "A")
    report = run(vs.validate_pdf(doc, expected_sha256=sha256_hex(doc), evidence=good(pki)))
    reopened, _ = open_validation(
        env, service(env, clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    )
    again = reopened.get(report.validation_id)
    assert again == report
    assert check(again.signatures[0], "modifications") == (CheckStatus.FAILED, pdfsig.SIGNATURE_REMOVED)
    assert_p0(registry, "ValidationReport", again.to_p0())


def test_a_repointed_certification_invalidates_the_document(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """/Perms /DocMDP is repointed to the approval after certification: the certification
    reports the change, and the document-level inconsistency reaches every signature."""
    from support.signed_pdfs import rewrite

    certified = sign(sign(pdf, pki, "Author", certify=True, docmdp=MDPPerm.ANNOTATE), pki, "Approver")

    def repoint(writer: Any) -> None:
        approval = next(
            f for f in writer.root["/AcroForm"]["/Fields"] if f.get_object()["/T"] == "Approver"
        ).get_object()
        writer.root["/Perms"]["/DocMDP"] = approval.raw_get("/V")
        writer.update_root()

    r = validate(ctx, rewrite(certified, repoint), pki)
    assert check(by_name(r)["Author"], "modifications") == (
        CheckStatus.FAILED,
        pdfsig.MODIFICATION_NOT_PERMITTED,
    )
    assert check(by_name(r)["Approver"], "modifications")[0] is CheckStatus.FAILED
    assert r.decision is Decision.INVALID


def test_an_other_level_change_is_not_permitted_not_a_docmdp_violation(
    ctx: Ctx, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pyHanko's API can return ModificationLevel.OTHER (fixtures cannot provoke it): it is a
    change outside every permitted category, reported as such, not as a DocMDP excess."""
    from pyhanko.sign.diff_analysis import DiffResult, ModificationLevel

    def other(*_a: object, **_k: object) -> DiffResult:
        return DiffResult(ModificationLevel.OTHER, set())

    doc = sign(sign(pdf, pki, "A"), pki, "B")
    monkeypatch.setattr(pdfsig.DEFAULT_DIFF_POLICY, "review_file", other)
    r = validate(ctx, doc, pki)
    assert check(by_name(r)["A"], "modifications") == (CheckStatus.FAILED, pdfsig.MODIFICATION_NOT_PERMITTED)


def test_unreadable_restrictions_make_modifications_indeterminate(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """A /Lock that cannot be interpreted AT the signed revision: the signature's permissions are
    unknown, so its later changes cannot be classified (D9), even with nothing else wrong."""
    from pyhanko.pdf_utils import generic
    from support.signed_pdfs import sign_field_with_raw_lock

    lock = {"/Type": generic.NameObject("/SigFieldLock"), "/Action": generic.NameObject("/Bogus")}
    doc = sign(
        sign_field_with_raw_lock(pdf, pki.other_signer, (pki.intermediate,), "First", lock), pki, "Second"
    )
    r = validate(ctx, doc, pki)
    assert check(by_name(r)["First"], "modifications") == (
        CheckStatus.INDETERMINATE,
        pdfsig.MODIFICATION_UNCLASSIFIED,
    )
    assert by_name(r)["Second"].decision is Decision.VALID
    assert r.decision is Decision.INDETERMINATE


def test_an_unsupported_subfilter_is_a_structural_failure_in_the_shared_analysis(
    pki: LabPki, pdf: bytes
) -> None:
    doc = bytearray(sign(pdf, pki, "A"))
    pos = bytes(doc).rindex(b"/ETSI.CAdES.detached")
    doc[pos + 1 : pos + 5] = b"etsi"
    [a] = pdfsig.analyse_document(bytes(doc)).signatures
    assert (a.structure.status, a.structure.code, a.structure.reason) == (
        "failed",
        pdfsig.SIGNATURE_STRUCTURE_INVALID,
        "unsupported signature /SubFilter",
    )
    with pytest.raises(pdfsig.PriorSignatureError, match="unsupported signature /SubFilter"):
        pdfsig.inspect_prior_signatures(bytes(doc))


def test_a_signature_made_after_perms_was_broken_is_still_invalid(
    ctx: Ctx, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """/Perms /DocMDP is repointed to a non-signature object, and only THEN an approval is added:
    the approval's own tail is empty, but the document-level inconsistency still reaches it."""
    from pyhanko.pdf_utils import generic
    from pyhanko.sign.signers.pdf_signer import PdfSigner
    from support.signed_pdfs import rewrite

    certified = sign(pdf, pki, "Author", certify=True, docmdp=MDPPerm.ANNOTATE)

    def repoint(writer: Any) -> None:
        writer.root["/Perms"]["/DocMDP"] = writer.add_object(generic.DictionaryObject())
        writer.update_root()

    broken = rewrite(certified, repoint)
    with monkeypatch.context() as m:

        def no_guard(*_a: object) -> None:
            return None

        m.setattr(PdfSigner, "_enforce_certification_constraints", no_guard)
        doc = sign(broken, pki, "Approver")
    r = validate(ctx, doc, pki)
    assert check(by_name(r)["Approver"], "modifications") == (
        CheckStatus.FAILED,
        pdfsig.MODIFICATION_NOT_PERMITTED,
    )
    assert r.decision is Decision.INVALID


# ------------------------------------------------------------------ E6b-R01: the expected signature


def sha(issued: Issued) -> str:
    return hashlib.sha256(issued.der).hexdigest()


def mismatched(r: ValidationReport) -> list[str]:
    """Signatures whose expected-certificate comparison failed (D4)."""
    return [s.field_name for s in r.signatures if check(s, "policy") == (CheckStatus.FAILED, MISMATCH)]


def doc_timestamp_only(pdf: bytes, pki: LabPki) -> bytes:
    """A PDF whose only signature is a /DocTimeStamp (synthetic TSA, pyHanko's test stamper)."""
    from io import BytesIO

    from asn1crypto import x509 as asn1_x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
    from pyhanko_certvalidator.registry import SimpleCertificateStore
    from support.reports import _asn1_key  # pyright: ignore[reportPrivateUsage]
    from support.revocation import leaf

    tsa = leaf(pki.intermediate, "SYNTHETIC TSA", ocsp_url=False, eku=(ExtendedKeyUsageOID.TIME_STAMPING,))
    chain = [asn1_x509.Certificate.load(c.der) for c in (pki.intermediate, pki.root)]
    stamper = DummyTimeStamper(
        tsa_cert=asn1_x509.Certificate.load(tsa.der),
        tsa_key=_asn1_key(tsa),
        certs_to_embed=SimpleCertificateStore.from_certs(chain),
    )
    out = BytesIO()
    run(
        signers.PdfTimeStamper(stamper).async_timestamp_pdf(
            IncrementalPdfFileWriter(BytesIO(pdf)), md_algorithm="sha256", output=out
        )
    )
    return out.getvalue()


def test_a_later_document_timestamp_is_never_the_expected_signer(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """The TSA certificate of a /DocTimeStamp after the last approval is never compared with the
    expected signer: the approval is the pertinent signature."""
    _, doc = timestamped_pdfs(pdf, pki)  # Sig1 by pki.signer, then a document timestamp
    r = validate(ctx, doc, pki, expected_certificate_sha256=sha(pki.signer))
    assert r.signatures[-1].diagnostics[0] == "document-timestamp"
    assert mismatched(r) == []
    r2 = validate(ctx, doc, pki, expected_certificate_sha256=sha(pki.other_signer))
    assert mismatched(r2) == ["Sig1"]  # the approval, not the timestamp
    assert r2.decision is Decision.INVALID


def test_a_document_with_only_a_timestamp_never_matches_an_expected_signer(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    doc = doc_timestamp_only(pdf, pki)
    r = validate(ctx, doc, pki, expected_certificate_sha256=sha(pki.signer))
    [ts] = r.signatures
    assert "document-timestamp" in ts.diagnostics
    assert mismatched(r) == []  # the TSA is not "the wrong signer": there is no signer at all
    assert r.decision is Decision.INVALID
    assert r.diagnostics == ("expected-signature-not-found",)
    assert_reported(ctx, r, registry)
    plain = validate(ctx, doc, pki)  # without an expected signer: never approved, not invalid
    assert plain.decision is Decision.INDETERMINATE
    assert plain.diagnostics == ()


def test_field_order_differs_from_revision_order(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """/Fields lists the approval's field BEFORE the certification's; the certification is still
    the first signature (by revision) and the expected signer is the one of the last revision."""
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    fields_first = add_empty_field(add_empty_field(pdf, "Approver"), "Author")
    certified = sign(fields_first, pki, "Author", signer=third, certify=True, docmdp=MDPPerm.FILL_FORMS)
    doc = sign(certified, pki, "Approver")
    [first, second] = pdfsig.analyse_document(doc).signatures
    assert (first.field_name, second.field_name) == ("Author", "Approver")
    r = validate(ctx, doc, pki, expected_certificate_sha256=sha(pki.other_signer))
    assert "kind:certification" in by_name(r)["Author"].diagnostics
    assert [s.field_name for s in r.signatures] == ["Author", "Approver"]
    assert mismatched(r) == []
    assert r.decision is Decision.VALID, [s.checks for s in r.signatures]
    r2 = validate(ctx, doc, pki, expected_certificate_sha256=sha(third))
    assert mismatched(r2) == ["Approver"]


def test_an_unrecognized_earlier_signature_is_not_the_expected_one(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    doc = bytearray(sign(sign(pdf, pki, "A", signer=third), pki, "B"))
    pos = bytes(doc).index(b"/ETSI.CAdES.detached")  # A's /SubFilter (B, covering it, breaks too)
    doc[pos + 1 : pos + 5] = b"etsi"
    r = validate(ctx, bytes(doc), pki, expected_certificate_sha256=sha(pki.other_signer))
    assert [s.field_name for s in r.signatures] == ["A", "B"]  # revision order, not "unrecognized last"
    assert "signature-not-recognized" in r.signatures[0].diagnostics
    assert mismatched(r) == []  # B is the pertinent signature and is by the expected signer
    assert r.decision is Decision.INVALID


def test_an_unrecognized_latest_signature_is_still_the_expected_one(
    ctx: Ctx, pki: LabPki, pdf: bytes
) -> None:
    """The latest signature cannot be evaluated: an earlier one is never compared instead."""
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    doc = bytearray(sign(sign(pdf, pki, "A", signer=third), pki, "B"))
    pos = bytes(doc).rindex(b"/ETSI.CAdES.detached")  # B's /SubFilter
    doc[pos + 1 : pos + 5] = b"etsi"
    r = validate(ctx, bytes(doc), pki, expected_certificate_sha256=sha(third))  # A's signer
    assert mismatched(r) == ["B"]
    assert r.decision is Decision.INVALID


def test_a_removed_latest_signature_is_still_the_expected_one(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    doc = hide_field(sign(sign(pdf, pki, "A", signer=third), pki, "B"), "B")
    r = validate(ctx, doc, pki, expected_certificate_sha256=sha(third))  # A's signer
    assert [s.field_name for s in r.signatures] == ["A", "B"]
    assert "signature-removed" in by_name(r)["B"].diagnostics
    assert mismatched(r) == ["B"]  # never A silently in its place
    assert r.decision is Decision.INVALID


def test_expected_targets_never_choose_silently() -> None:
    from signport_engine.validation.checks import Check
    from signport_engine.validation.service import expected_targets
    from signport_engine.validation.signatures import TIMESTAMP_KIND, SignatureAssessment

    def a(revision: int | None, kind: str = "signature") -> SignatureAssessment:
        return SignatureAssessment(
            "F", "0" * 64, {"integrity": Check.passed()}, Decision.VALID, (), revision, kind
        )

    assert expected_targets([a(1), a(2), a(3, TIMESTAMP_KIND)]) == {1}
    assert expected_targets([a(2), a(1)]) == {0}  # by revision, not by position
    assert expected_targets([a(1), a(2), a(2)]) == {1, 2}  # same revision: ambiguous, all compared
    assert expected_targets([a(None), a(2)]) == {0, 1}  # unknown revision: never assumed earlier
    assert expected_targets([a(1, TIMESTAMP_KIND)]) == set()


# ------------------------------------------------------------------ E6b-R02: historical inventory


def test_a_reused_field_name_keeps_both_signatures(
    ctx: Ctx, pki: LabPki, pdf: bytes, registry: Registry
) -> None:
    """ "A" is signed, removed from /AcroForm, and a NEW field also named "A" is signed: two
    signatures, told apart by their objects, never deduplicated by name."""
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    doc = sign(hide_field(sign(pdf, pki, "A", signer=third), "A"), pki, "A")
    r = validate(ctx, doc, pki)
    assert len(r.signatures) == 2
    old, new = r.signatures
    assert old.field_name == "A" and new.field_name != old.field_name  # noqa: PT018 - P0 names unique
    assert old.signer_certificate_sha256 == sha(third)
    assert new.signer_certificate_sha256 == sha(pki.other_signer)
    assert check(old, "modifications") == (CheckStatus.FAILED, pdfsig.SIGNATURE_REMOVED)
    assert r.decision is Decision.INVALID
    assert_reported(ctx, r, registry)


def test_a_removed_then_reinserted_signature_is_not_approved(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """The field is removed from /Fields in one revision and put back in the next: it is current
    again (not "removed"), but the changes after it are not permitted."""
    from support.signed_pdfs import rewrite

    signed = sign(sign(pdf, pki, "A"), pki, "B")
    field = next(f for f in _fields(signed) if f.get_object()["/T"] == "A")
    hidden = hide_field(signed, "A")

    def reinsert(writer: Any) -> None:
        from pyhanko.pdf_utils import generic

        form = writer.root["/AcroForm"]["/Fields"]
        form.append(generic.IndirectObject(field.idnum, field.generation, writer))
        writer.update_container(form)

    doc = rewrite(hidden, reinsert)
    analysis = pdfsig.analyse_document(doc)
    assert analysis.removed == ()
    r = validate(ctx, doc, pki)
    a = by_name(r)["A"]
    assert check(a, "modifications")[0] is CheckStatus.FAILED
    assert r.decision is Decision.INVALID


def test_a_duplicated_field_reference_is_refused(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    from support.signed_pdfs import rewrite

    from signport_engine.errors import EngineError, ErrorCode

    def duplicate(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        form.append(form[0])
        writer.update_container(form)

    doc = rewrite(sign(pdf, pki, "A"), duplicate)
    with pytest.raises(EngineError) as err:
        validate(ctx, doc, pki)
    assert err.value.code is ErrorCode.DOCUMENT_INVALID


def _fields(pdf: bytes) -> list[Any]:
    from io import BytesIO

    from pyhanko.pdf_utils.reader import PdfFileReader

    return list(PdfFileReader(BytesIO(pdf)).root["/AcroForm"]["/Fields"])


def test_integrity_is_reported_even_when_the_structure_fails(ctx: Ctx, pki: LabPki, pdf: bytes) -> None:
    """Coverage and integrity are separate dimensions: a signature whose structure is rejected
    (bytes after the last revision) and whose signed bytes were ALSO altered reports both. The
    shared analysis does not compute integrity for a rejected structure, so pyHanko's verdict is
    what reports it on this path (E5 N63 is not equivalent here)."""
    tampered = bytearray(signed_pdf(pdf, pki.signer, pki.chain_der))
    pos = bytes(tampered).rindex(b"/Adobe.PPKLite") + len(b"/Adobe.PPKLit")  # covered /Filter
    tampered[pos : pos + 1] = b"f"
    r = validate(ctx, bytes(tampered) + b"\n% appended, not a revision\n", pki)
    [s] = r.signatures
    assert check(s, "coverage") == (CheckStatus.FAILED, COVERAGE_INCOMPLETE)
    assert check(s, "integrity") == (CheckStatus.FAILED, pdfsig.DIGEST_MISMATCH)
    assert r.decision is Decision.INVALID
