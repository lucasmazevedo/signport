# SPDX-License-Identifier: AGPL-3.0-or-later
"""E6-REV-01 to E6-REV-04: regressions for the review of the shared PDF analysis.

- REV-01: a dimension that was not evaluated is never reported as passed;
- REV-02: historical continuity of signatures, and which control detects each scenario;
- REV-03: the same structural limits for every revision, and the document signature limit;
- REV-04: malformed /Perms (strict MDP values and /Lock are in ``test_incremental_signatures``).

Synthetic PKI and PDFs only; no network.
"""

import datetime as dt
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import PdfFileReader
from support.engine import FakeClock, service
from support.pki import LabPki
from support.reports import signed_pdf, timestamped_pdfs, validation_env
from support.revocation import crl, no_network
from support.signed_pdfs import add_empty_field, hide_field, pyhanko_sign, rewrite

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.pdf import prior_signatures as pdfsig
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.policy import RevocationEvidence
from signport_engine.validation.report import (
    COVERAGE_INCOMPLETE,
    NOT_EVALUATED,
    SignatureResult,
    ValidationReport,
)
from signport_engine.validation.service import ValidationService, open_validation

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network


@pytest.fixture
def vs(tmp_path: Path, pki: LabPki) -> ValidationService:
    env = validation_env(tmp_path, pki)
    engine = service(env, clock=FakeClock(dt.datetime.now(dt.UTC).replace(microsecond=0)))
    return open_validation(env, engine)[0]


def validate(vs: ValidationService, pdf: bytes, pki: LabPki) -> ValidationReport:
    evidence = RevocationEvidence(crls=(crl(pki.root), crl(pki.intermediate)))
    return run(vs.validate_pdf(pdf, expected_sha256=sha256_hex(pdf), evidence=evidence))


def sign(pdf: bytes, pki: LabPki, name: str) -> bytes:
    return pyhanko_sign(pdf, pki.other_signer, (pki.intermediate,), name)


def check(s: SignatureResult, name: str) -> tuple[CheckStatus, str | None]:
    return s.checks[name].status, s.checks[name].code


def tamper(pdf: bytes) -> bytes:
    """Alter one byte covered by the LAST signature (its /Filter value)."""
    out = bytearray(pdf)
    pos = bytes(out).rindex(b"/Adobe.PPKLite") + len(b"/Adobe.PPKLit")
    out[pos : pos + 1] = b"f"
    return bytes(out)


TRAILING = b"\n% appended, not a revision\n"
NOT_RUN = (CheckStatus.INDETERMINATE, NOT_EVALUATED)


def ref_in(writer: Any, obj: Any) -> Any:
    return generic.IndirectObject(obj.idnum, obj.generation, writer)


def field_ref(pdf: bytes, name: str) -> generic.IndirectObject:
    fields = PdfFileReader(BytesIO(pdf)).root["/AcroForm"]["/Fields"]
    return next(f for f in fields if f.get_object()["/T"] == name)


# ------------------------------------------------------------------ REV-01: never "passed" unevaluated


def test_a_rejected_structure_leaves_the_other_dimensions_unevaluated(pki: LabPki, pdf: bytes) -> None:
    [a] = pdfsig.analyse_document(signed_pdf(pdf, pki.signer, pki.chain_der) + TRAILING).signatures
    assert (a.structure.status, a.structure.code) == (pdfsig.FAILED, COVERAGE_INCOMPLETE)
    for outcome in (a.integrity, a.restrictions, a.modifications):
        assert (outcome.status, outcome.code) == (pdfsig.INDETERMINATE, pdfsig.NOT_EVALUATED)


def test_a_structurally_invalid_document_timestamp_does_not_report_integrity(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    _, with_doc_ts = timestamped_pdfs(pdf, pki)
    r = validate(vs, with_doc_ts + TRAILING, pki)  # the timestamp is the last revision
    ts = r.signatures[-1]
    assert "document-timestamp" in ts.diagnostics
    assert check(ts, "coverage") == (CheckStatus.FAILED, COVERAGE_INCOMPLETE)
    assert check(ts, "integrity") == NOT_RUN  # was "passed" without any evaluation
    assert r.decision is Decision.INVALID


def test_an_unsupported_subfilter_with_an_invalid_structure_does_not_report_integrity(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    doc = bytearray(sign(pdf, pki, "A"))
    pos = bytes(doc).rindex(b"/ETSI.CAdES.detached")
    doc[pos + 1 : pos + 5] = b"etsi"
    r = validate(vs, bytes(doc) + TRAILING, pki)
    [a] = r.signatures
    assert "signature-not-recognized" in a.diagnostics
    assert check(a, "integrity") == NOT_RUN  # was "passed" without any evaluation
    assert a.decision is Decision.INVALID


def test_integrity_that_could_not_be_computed_is_not_passed(
    vs: ValidationService, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The analysis TRIED and could not establish integrity (here: its CMS check raises), while
    pyHanko's own validation passed: an executed but inconclusive check keeps it indeterminate."""

    def unverifiable(*_a: object, **_k: object) -> Any:
        raise ValueError("unsupported algorithm (simulated)")

    doc = signed_pdf(pdf, pki.signer, pki.chain_der)
    monkeypatch.setattr(pdfsig, "validate_sig_integrity", unverifiable)
    [s] = validate(vs, doc, pki).signatures
    assert check(s, "integrity") == (CheckStatus.INDETERMINATE, pdfsig.INTEGRITY_NOT_VERIFIED)
    assert s.decision is Decision.INDETERMINATE


def test_integrity_rejected_by_the_second_layer_is_failed(
    vs: ValidationService, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """pyHanko's validation passes, the analysis computes integrity and rejects it: the worse
    executed verdict wins."""

    def rejected(*_a: object, **_k: object) -> tuple[bool, bool]:
        return True, False  # digest matches, signature value invalid

    doc = signed_pdf(pdf, pki.signer, pki.chain_der)
    monkeypatch.setattr(pdfsig, "validate_sig_integrity", rejected)
    r = validate(vs, doc, pki)
    assert check(r.signatures[0], "integrity") == (CheckStatus.FAILED, pdfsig.SIGNATURE_INVALID)
    assert r.decision is Decision.INVALID


def test_an_executed_second_layer_still_establishes_integrity(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    """When the analysis did not evaluate integrity (structure rejected), pyHanko's EXECUTED
    validation is what reports it: intact bytes stay "passed", altered bytes "failed"."""
    intact = validate(vs, signed_pdf(pdf, pki.signer, pki.chain_der) + TRAILING, pki).signatures[0]
    assert check(intact, "integrity") == (CheckStatus.PASSED, None)
    assert check(intact, "coverage") == (CheckStatus.FAILED, COVERAGE_INCOMPLETE)
    altered = validate(vs, tamper(signed_pdf(pdf, pki.signer, pki.chain_der)) + TRAILING, pki)
    assert check(altered.signatures[0], "integrity") == (CheckStatus.FAILED, pdfsig.DIGEST_MISMATCH)


# ------------------------------------------------------------------ REV-02: historical continuity


def test_a_signature_hidden_only_in_an_intermediate_revision_is_not_approved(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    """Removed from /Fields, then the same reference put back, with NO later signature: current
    again (not listed as removed); detected by the signature's diff analysis."""
    signed = sign(pdf, pki, "A")
    field = field_ref(signed, "A")

    def reinsert(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        form.append(ref_in(writer, field))
        writer.update_container(form)

    doc = rewrite(hide_field(signed, "A"), reinsert)
    analysis = pdfsig.analyse_document(doc)
    assert analysis.removed == ()
    [a] = analysis.signatures
    assert (a.modifications.status, a.modifications.code) == (
        pdfsig.FAILED,
        pdfsig.MODIFICATION_NOT_PERMITTED,
    )
    r = validate(vs, doc, pki)
    assert check(r.signatures[0], "modifications") == (CheckStatus.FAILED, pdfsig.MODIFICATION_NOT_PERMITTED)
    assert r.decision is Decision.INVALID


def test_a_value_unset_then_restored_is_not_approved(vs: ValidationService, pki: LabPki, pdf: bytes) -> None:
    """The field's /V is removed in one revision and restored in the next: diff analysis."""
    signed = sign(pdf, pki, "A")
    field = field_ref(signed, "A")

    def unset(writer: Any) -> None:
        node: Any = ref_in(writer, field).get_object()
        node["/Vx"] = node.raw_get("/V")
        del node["/V"]
        writer.update_container(node)

    def restore(writer: Any) -> None:
        node: Any = ref_in(writer, field).get_object()
        node["/V"] = node.raw_get("/Vx")
        del node["/Vx"]
        writer.update_container(node)

    r = validate(vs, rewrite(rewrite(signed, unset), restore), pki)
    assert check(r.signatures[0], "modifications") == (CheckStatus.FAILED, pdfsig.MODIFICATION_NOT_PERMITTED)
    assert r.decision is Decision.INVALID


def test_the_same_object_redefined_with_another_cms_is_a_structural_failure(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    """The signature object keeps its reference but a later revision rewrites its /Contents:
    detected by the structure (object redefined after the revision that introduced it)."""
    signed = sign(pdf, pki, "A")
    field = field_ref(signed, "A")

    def redefine(writer: Any) -> None:
        node: Any = ref_in(writer, field).get_object()
        sig: Any = ref_in(writer, node.raw_get("/V")).get_object()
        contents = bytes(sig["/Contents"])
        sig["/Contents"] = generic.ByteStringObject(contents[:-1] + bytes([contents[-1] ^ 1]))
        writer.update_container(sig)

    doc = rewrite(signed, redefine)
    [a] = pdfsig.analyse_document(doc).signatures
    assert (a.structure.status, a.structure.code) == (pdfsig.FAILED, pdfsig.SIGNATURE_STRUCTURE_INVALID)
    r = validate(vs, doc, pki)
    assert check(r.signatures[0], "coverage")[0] is CheckStatus.FAILED
    assert r.decision is Decision.INVALID


def test_a_field_reassociated_with_another_signature_object_is_reported(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    """The field's /V is repointed to a copy of its signature object: the copy is not covered
    (structure), and the original object is reported as removed."""
    signed = sign(pdf, pki, "A")
    field = field_ref(signed, "A")

    def reassociate(writer: Any) -> None:
        node: Any = ref_in(writer, field).get_object()
        original: Any = ref_in(writer, node.raw_get("/V")).get_object()
        node["/V"] = writer.add_object(generic.DictionaryObject(dict(original)))
        writer.update_container(node)

    doc = rewrite(signed, reassociate)
    analysis = pdfsig.analyse_document(doc)
    [current] = analysis.signatures
    assert current.structure.status == pdfsig.FAILED
    assert [r.field_name for r in analysis.removed] == ["A"]
    r = validate(vs, doc, pki)
    assert sorted(check(s, "modifications")[1] or "" for s in r.signatures)[-1] == pdfsig.SIGNATURE_REMOVED
    assert r.decision is Decision.INVALID


def test_a_signature_moved_to_a_field_created_after_it_is_a_structural_failure(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    """A later revision replaces field "A" by a NEW field "G" showing A's signature object: the
    object is current (not removed), but its field did not exist at the signed revision."""
    signed = sign(pdf, pki, "A")
    field = field_ref(signed, "A")

    def move(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        old: Any = ref_in(writer, field).get_object()
        new = generic.DictionaryObject({k: v for k, v in old.items() if k != "/T"})
        new[generic.NameObject("/T")] = generic.TextStringObject("G")
        new[generic.NameObject("/V")] = old.raw_get("/V")
        form.clear()
        form.append(writer.add_object(new))
        writer.update_container(form)

    doc = rewrite(signed, move)
    analysis = pdfsig.analyse_document(doc)
    [g] = analysis.signatures
    assert (g.field_name, analysis.removed) == ("G", ())
    assert (g.structure.status, g.structure.reason) == (
        pdfsig.FAILED,
        "signature field missing at its signed revision",
    )
    r = validate(vs, doc, pki)
    assert check(r.signatures[0], "coverage") == (CheckStatus.FAILED, pdfsig.SIGNATURE_STRUCTURE_INVALID)
    assert r.decision is Decision.INVALID


# ------------------------------------------------------------------ REV-03: limits in every revision


def _shrink_fields(pdf: bytes, keep: int) -> bytes:
    def edit(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        del form[keep:]
        writer.update_container(form)

    return rewrite(pdf, edit)


def test_too_many_fields_in_an_earlier_revision_are_refused(
    vs: ValidationService, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    doc = pdf
    for i in range(4):
        doc = add_empty_field(doc, f"F{i}")
    small = _shrink_fields(doc, 1)  # the current revision has one field
    monkeypatch.setattr(pdfsig, "MAX_FIELDS", 3)
    assert pdfsig.field_names(PdfFileReader(BytesIO(small))) == frozenset({"F0"})
    with pytest.raises(pdfsig.PriorSignatureError, match="too many form fields"):
        pdfsig.analyse_document(small)
    with pytest.raises(EngineError) as err:
        validate(vs, small, pki)
    assert err.value.code is ErrorCode.PAYLOAD_TOO_LARGE


def test_a_too_deep_hierarchy_in_an_earlier_revision_is_refused(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    doc = hide_field(add_empty_field(add_empty_field(pdf, "Top"), "Parent.Child"), "Parent")
    monkeypatch.setattr(pdfsig, "MAX_FIELD_DEPTH", 0)
    assert pdfsig.field_names(PdfFileReader(BytesIO(doc))) == frozenset({"Top"})
    with pytest.raises(pdfsig.PriorSignatureError, match="too deep"):
        pdfsig.analyse_document(doc)


@pytest.mark.parametrize("kind", ["duplicated-reference", "direct-dictionary"])
def test_a_malformed_form_tree_in_an_earlier_revision_is_refused(
    vs: ValidationService, pki: LabPki, pdf: bytes, kind: str
) -> None:
    """The defect exists only in an intermediate revision and is repaired afterwards."""

    def break_it(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        form.append(form[0] if kind == "duplicated-reference" else generic.DictionaryObject())
        writer.update_container(form)

    def repair(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        form.pop()
        writer.update_container(form)

    doc = rewrite(rewrite(sign(pdf, pki, "A"), break_it), repair)
    with pytest.raises(pdfsig.PriorSignatureError, match=r"circular|malformed"):
        pdfsig.analyse_document(doc)
    with pytest.raises(EngineError) as err:
        validate(vs, doc, pki)
    assert err.value.code is ErrorCode.DOCUMENT_INVALID


def test_removed_signatures_count_towards_the_limit_before_any_cms_is_parsed(
    vs: ValidationService, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Three distinct signatures in the history, one in the current revision."""
    doc = hide_field(hide_field(sign(sign(pdf, pki, "A"), pki, "B"), "A"), "B")
    doc = sign(doc, pki, "C")
    monkeypatch.setattr(pdfsig, "MAX_PRIOR_SIGNATURES", 2)
    parsed: list[str] = []
    real = pdfsig.EmbeddedPdfSignature

    def spy(reader: Any, field: Any, name: str) -> Any:
        parsed.append(name)
        return real(reader, field, name)

    monkeypatch.setattr(pdfsig, "EmbeddedPdfSignature", spy)
    with pytest.raises(pdfsig.PriorSignatureError, match="too many prior signatures"):
        pdfsig.analyse_document(doc)
    assert parsed == []  # refused before any signature (and its CMS) was read
    with pytest.raises(EngineError) as err:
        validate(vs, doc, pki)
    assert err.value.code is ErrorCode.PAYLOAD_TOO_LARGE


def test_many_fields_sharing_one_signature_object_are_refused_before_parsing(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One signature object shown by more filled signature fields than the limit: refused before
    any of them is parsed, although the history holds a single distinct signature."""
    signed = sign(pdf, pki, "A")
    field_obj: Any = field_ref(signed, "A").get_object()
    value = field_obj.raw_get("/V")

    def share(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        for i in range(pdfsig.MAX_PRIOR_SIGNATURES):
            field = generic.DictionaryObject(
                {
                    generic.NameObject("/FT"): generic.NameObject("/Sig"),
                    generic.NameObject("/T"): generic.TextStringObject(f"Copy{i}"),
                    generic.NameObject("/V"): ref_in(writer, value),
                }
            )
            form.append(writer.add_object(field))
        writer.update_container(form)

    doc = rewrite(signed, share)
    parsed: list[str] = []
    real = pdfsig.EmbeddedPdfSignature

    def spy(reader: Any, field: Any, name: str) -> Any:
        parsed.append(name)
        return real(reader, field, name)

    monkeypatch.setattr(pdfsig, "EmbeddedPdfSignature", spy)
    with pytest.raises(pdfsig.PriorSignatureError, match="too many prior signatures"):
        pdfsig.analyse_document(doc)
    assert parsed == []


# ------------------------------------------------------------------ REV-04: /Perms


@pytest.mark.parametrize("perms", ["array", "direct-docmdp"])
def test_a_malformed_perms_is_not_read_as_no_certification(
    vs: ValidationService, pki: LabPki, pdf: bytes, perms: str
) -> None:
    def edit(writer: Any) -> None:
        if perms == "array":
            writer.root["/Perms"] = generic.ArrayObject([generic.NameObject("/DocMDP")])
        else:
            writer.root["/Perms"] = generic.DictionaryObject(
                {generic.NameObject("/DocMDP"): generic.DictionaryObject()}
            )
        writer.update_root()

    doc = rewrite(sign(pdf, pki, "A"), edit)  # pyHanko itself cannot sign over such a /Perms
    with pytest.raises(pdfsig.PriorSignatureError, match="DocMDP"):
        pdfsig.analyse_document(doc)
    with pytest.raises(EngineError) as err:
        validate(vs, doc, pki)
    assert err.value.code is ErrorCode.DOCUMENT_INVALID


def test_a_perms_dictionary_without_docmdp_is_not_a_certification(
    vs: ValidationService, pki: LabPki, pdf: bytes
) -> None:
    def edit(writer: Any) -> None:
        writer.root["/Perms"] = generic.DictionaryObject()
        writer.update_root()

    r = validate(vs, sign(rewrite(pdf, edit), pki, "A"), pki)
    assert "kind:approval" in r.signatures[0].diagnostics
    assert r.decision is Decision.VALID


# ------------------------------------------------------------------ D26: the fail-closed barrier in _describe


@pytest.mark.parametrize("dependency", ["_references", "_fieldmdp"])
def test_an_unexpected_failure_reading_restrictions_is_never_no_restriction(
    vs: ValidationService, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch, dependency: str
) -> None:
    """Fault injection: a dependency ``_describe`` calls while interpreting a VALID signature's
    restrictions (its /Reference, or its /Lock FieldMDP) raises an unexpected exception. Only the
    dependency is replaced; the generic ``except`` in ``_describe`` runs unmodified and must turn
    the failure into "restrictions could not be read" (indeterminate), never "no restrictions":
    incremental preparation is refused and the report does not approve the signature."""
    from support.signed_pdfs import FieldMDPAction, FieldMDPSpec

    from signport_engine.pdf.external_signing import prepare_external_signature

    doc = pyhanko_sign(
        pdf,
        pki.other_signer,
        (pki.intermediate,),
        "A",
        field_mdp=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]),
    )
    baseline = validate(vs, doc, pki)
    assert baseline.decision is Decision.VALID  # the document itself is fine

    calls: list[str] = []

    def unexpected(*_a: object, **_k: object) -> Any:
        calls.append(dependency)
        raise RuntimeError("unexpected failure (injected)")

    monkeypatch.setattr(pdfsig, dependency, unexpected)

    [a] = pdfsig.analyse_document(doc).signatures
    assert calls  # the injected dependency ran inside _describe and failed
    assert a.structure.passed  # the signature itself is intact
    assert a.integrity.passed
    assert a.prior is None  # no restriction set was produced from the failure
    assert (a.restrictions.status, a.restrictions.code, a.restrictions.reason) == (
        pdfsig.INDETERMINATE,
        pdfsig.MODIFICATION_UNCLASSIFIED,
        "prior signature restrictions could not be read",
    )
    assert (a.modifications.status, a.modifications.code) == (pdfsig.INDETERMINATE, pdfsig.NOT_EVALUATED)

    with pytest.raises(EngineError) as err:  # incremental preparation is not authorized
        run(
            prepare_external_signature(
                doc,
                expected_document_sha256=sha256_hex(doc),
                certificate_der=pki.signer.der,
                chain_der=pki.chain_der,
                field_name="SignPort-" + "0" * 32,
            )
        )
    assert err.value.code is ErrorCode.DOCUMENT_INVALID
    assert "restrictions could not be read" in err.value.message

    r = validate(vs, doc, pki)  # the definitive report does not approve it
    [s] = r.signatures
    assert check(s, "modifications") == (CheckStatus.INDETERMINATE, pdfsig.MODIFICATION_UNCLASSIFIED)
    assert check(s, "integrity") == (CheckStatus.PASSED, None)  # not mistaken for corruption
    assert s.decision is Decision.INDETERMINATE
    assert r.decision is Decision.INDETERMINATE
