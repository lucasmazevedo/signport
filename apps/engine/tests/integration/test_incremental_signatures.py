# SPDX-License-Identifier: AGPL-3.0-or-later
"""E6a: preparing a new signature over PDFs that are already signed.

Synthetic PKI and PDFs only (pyHanko's own signer builds the prior signatures in memory).
"""

import ast
import dataclasses
import os
import re
from io import BytesIO
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import enumerate_sig_fields
from support.engine import (
    ALG,
    ATTEMPT_ID,
    DOCUMENT_VERSION_ID,
    CrashAt,
    FakeClock,
    SimulatedCrash,
    engine_env,
    service,
    sign_view,
)
from support.openssl import openssl_available, openssl_cms_verify
from support.pki import Issued, LabPki, make_end_entity, make_root
from support.signed_pdfs import FieldMDPAction, FieldMDPSpec, MDPPerm, add_empty_field, pyhanko_sign

from signport_engine.cms.bindings import verify_preparation_bindings, verify_signed_artifact
from signport_engine.errors import EngineError, ErrorCode, StateIntegrityError
from signport_engine.pdf import external_signing as es
from signport_engine.pdf import prior_signatures as ps
from signport_engine.pdf.external_signing import (
    PreparedSignature,
    complete_external_signature,
    prepare_external_signature,
    sha256_hex,
)
from signport_engine.persistence.repository import PreparationStatus
from signport_engine.service import PreparationService, PreparationView

OPENSSL_RUNNABLE = openssl_available() or os.environ.get("SIGNPORT_REQUIRE_OPENSSL") == "1"
NEW = "SignPort-0123456789abcdef0123456789abcdef"


# ------------------------------------------------------------------ helpers


def chain(pki: LabPki) -> tuple[Issued, ...]:
    return (pki.intermediate,)


def approve(pdf: bytes, pki: LabPki, name: str, signer: Issued | None = None, **kw: Any) -> bytes:
    return pyhanko_sign(pdf, signer or pki.other_signer, chain(pki), name, **kw)


def certify(pdf: bytes, pki: LabPki, perm: MDPPerm) -> bytes:
    return pyhanko_sign(pdf, pki.other_signer, chain(pki), "Author", certify=True, docmdp=perm)


def prepare(pki: LabPki, pdf: bytes, field_name: str = NEW) -> PreparedSignature:
    return run(
        prepare_external_signature(
            pdf,
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            field_name=field_name,
        )
    )


def refused(pki: LabPki, pdf: bytes, match: str, field_name: str = NEW) -> None:
    with pytest.raises(EngineError) as err:
        prepare(pki, pdf, field_name)
    assert err.value.code is ErrorCode.DOCUMENT_INVALID
    assert re.search(match, err.value.message), err.value.message


def finish(pki: LabPki, prepared: PreparedSignature) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, utils

    sig = pki.signer.key.sign(
        prepared.signed_attributes_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())
    )
    signed = run(
        complete_external_signature(
            prepared, signature=sig, signature_algorithm=ALG, certificate_sha256=prepared.certificate_sha256
        )
    )
    region = verify_preparation_bindings(
        prepared,
        persisted_certificate_sha256=prepared.certificate_sha256,
        persisted_prepared_pdf_sha256=prepared.prepared_pdf_sha256,
        persisted_digest_algorithm=prepared.digest_algorithm,
        persisted_signature_algorithm=prepared.signature_algorithm,
        requested_certificate_sha256=prepared.certificate_sha256,
        requested_signature_algorithm=prepared.signature_algorithm,
        requested_digest_algorithm=prepared.digest_algorithm,
    )
    verify_signed_artifact(prepared, region, signed, expected_signature_sha256=None)
    return signed


def sig_fields(pdf: bytes) -> dict[str, bool]:
    reader = PdfFileReader(BytesIO(pdf), strict=True)
    return {name: bool(value) for name, value, _ in enumerate_sig_fields(reader, filled_status=None)}


def all_intact(pdf: bytes, exclude: str = NEW) -> list[str]:
    return [s.field_name for s in ps.verify_prior_signatures(pdf, new_field_name=exclude).signatures]


# ------------------------------------------------------------------ no / one / many prior signatures


def test_unsigned_pdf_gets_a_new_unique_field(pki: LabPki, pdf: bytes) -> None:
    prepared = prepare(pki, pdf)
    assert prepared.prepared_pdf.startswith(pdf)
    assert sig_fields(prepared.prepared_pdf) == {NEW: True}
    signed = finish(pki, prepared)
    assert signed.startswith(pdf)


def test_one_prior_signature_is_preserved_byte_for_byte(pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "Approver")
    prepared = prepare(pki, original)
    assert prepared.prepared_pdf[: len(original)] == original  # existing revisions untouched
    signed = finish(pki, prepared)
    assert signed[: len(original)] == original
    assert all_intact(signed) == ["Approver"]


def test_many_prior_signatures_from_several_signers(pki: LabPki, pdf: bytes) -> None:
    third = make_end_entity(pki.intermediate, "TERCEIRO TITULAR SINTETICO")
    original = approve(approve(approve(pdf, pki, "A"), pki, "B", signer=third), pki, "C")
    signed = finish(pki, prepare(pki, original))
    assert signed.startswith(original)
    assert all_intact(signed) == ["A", "B", "C"]
    assert sig_fields(signed) == {"A": True, "B": True, "C": True, NEW: True}


def test_untrusted_but_intact_prior_signature_does_not_block(pki: LabPki, pdf: bytes) -> None:
    """D7: lack of trust (unknown CA) is not corruption; only integrity is required here."""
    stranger_root = make_root("UNRELATED SYNTHETIC ROOT")
    stranger = make_end_entity(stranger_root, "TITULAR DE OUTRA AC")
    original = pyhanko_sign(pdf, stranger, (), "Stranger")
    signed = finish(pki, prepare(pki, original))
    assert all_intact(signed) == ["Stranger"]


def test_empty_fields_are_never_reused(pki: LabPki, pdf: bytes) -> None:
    original = add_empty_field(approve(pdf, pki, "Approver"), "Empty")
    signed = finish(pki, prepare(pki, original))
    assert sig_fields(signed) == {"Approver": True, "Empty": False, NEW: True}


def test_service_names_the_field_after_the_preparation(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    svc = service(engine_env(tmp_path / "engine"))
    original = approve(pdf, pki, "Approver")
    views = [_svc_prepare(svc, pki, original) for _ in range(2)]
    names = {v.record.preparation_id: _field_of(svc, v) for v in views}
    for pid, name in names.items():
        assert name == "SignPort-" + pid.replace("-", "")
    assert len(set(names.values())) == 2


# ------------------------------------------------------------------ collisions and hierarchy


@pytest.mark.parametrize("existing", ["Taken", "Taken.Child"])
def test_field_name_collision_is_refused(pki: LabPki, pdf: bytes, existing: str) -> None:
    refused(pki, add_empty_field(pdf, existing), "already exists", field_name="Taken")


def test_hierarchical_names_are_full_names(pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "Parent.Sig")
    signed = finish(pki, prepare(pki, original))
    assert all_intact(signed) == ["Parent.Sig"]


# ------------------------------------------------------------------ broken prior signatures


def _first_signature_dict(pdf: bytes) -> tuple[int, int]:
    match = re.search(rb"/ByteRange\s*\[\s*0\s+(\d+)\s+\d+\s+\d+\s*\]", pdf)
    assert match is not None
    return match.start(1), match.end(1)


def test_invalid_prior_byte_range_is_refused(pki: LabPki, pdf: bytes) -> None:
    original = bytearray(approve(pdf, pki, "Approver"))
    start, end = _first_signature_dict(bytes(original))
    value = int(original[start:end])
    original[start:end] = str(value - 2).rjust(end - start).encode()  # gap no longer = /Contents
    refused(pki, bytes(original), "ByteRange")


def test_invalid_prior_cms_is_refused(pki: LabPki, pdf: bytes) -> None:
    original = bytearray(approve(pdf, pki, "Approver"))
    contents = re.search(rb"/Contents\s*<([0-9a-fA-F]+)>", bytes(original))
    assert contents is not None
    pos = contents.start(1) + 400  # inside the DER SignedData, not the zero padding
    original[pos : pos + 2] = b"00" if bytes(original[pos : pos + 2]) != b"00" else b"11"
    refused(pki, bytes(original), "integrity|structurally|invalid")


def test_tampered_prior_signature_is_refused(pki: LabPki, pdf: bytes) -> None:
    original = bytearray(approve(pdf, pki, "Approver"))
    pos = bytes(original).index(b"synthetic test document")
    original[pos : pos + 9] = b"SYNTHETIC"  # same length: offsets intact, covered bytes changed
    refused(pki, bytes(original), "tampered")


# ------------------------------------------------------------------ DocMDP


def test_certified_p1_is_refused_before_pyhanko(pki: LabPki, pdf: bytes) -> None:
    refused(pki, certify(pdf, pki, MDPPerm.NO_CHANGES), "DocMDP")


@pytest.mark.parametrize("perm", [MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE])
def test_certified_p2_and_p3_accept_a_new_signature(pki: LabPki, pdf: bytes, perm: MDPPerm) -> None:
    original = certify(pdf, pki, perm)
    signed = finish(pki, prepare(pki, original))
    assert signed.startswith(original)
    after = ps.verify_prior_signatures(signed, new_field_name=NEW)
    assert [(s.field_name, s.kind, s.docmdp) for s in after.signatures] == [("Author", "certification", perm)]


# ------------------------------------------------------------------ FieldMDP and /Lock of approvals


@pytest.mark.parametrize(
    ("spec", "allowed"),
    [
        (FieldMDPSpec(FieldMDPAction.ALL), False),
        (FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]), True),
        (FieldMDPSpec(FieldMDPAction.EXCLUDE, ["Other"]), False),  # everything else is locked
    ],
    ids=["all", "include-other", "exclude-other"],
)
def test_fieldmdp_of_a_prior_approval(pki: LabPki, pdf: bytes, spec: FieldMDPSpec, allowed: bool) -> None:
    original = approve(pdf, pki, "Approver", field_mdp=spec)
    if allowed:
        assert all_intact(finish(pki, prepare(pki, original))) == ["Approver"]
    else:
        refused(pki, original, "FieldMDP")


@pytest.mark.parametrize(
    ("spec", "allowed"),
    [
        (FieldMDPSpec(FieldMDPAction.INCLUDE, ["Parent"]), True),  # locks Parent.*, not the new field
        (FieldMDPSpec(FieldMDPAction.EXCLUDE, ["Parent"]), False),  # locks all but Parent.*
    ],
    ids=["include-parent", "exclude-parent"],
)
def test_fieldmdp_with_hierarchical_names(pki: LabPki, pdf: bytes, spec: FieldMDPSpec, allowed: bool) -> None:
    original = approve(add_empty_field(pdf, "Parent.Child"), pki, "Approver", field_mdp=spec)
    if allowed:
        finish(pki, prepare(pki, original))
    else:
        refused(pki, original, "FieldMDP")


def test_lock_p1_of_a_prior_approval_is_refused(pki: LabPki, pdf: bytes) -> None:
    """/Lock /P 1: pyHanko would prepare anyway (B9, spike S2.5)."""
    original = approve(
        pdf,
        pki,
        "Approver",
        field_mdp=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]),
        lock_p=MDPPerm.NO_CHANGES,
    )
    refused(pki, original, "DocMDP")


def test_lock_alone_is_enforced(pki: LabPki, pdf: bytes) -> None:
    """A FieldMDP present ONLY in the field's /Lock (no /Reference): pyHanko ignores it (S2.6)."""
    identity = ps.SignatureIdentity("Approver", (1, 0), (2, 0), (0, 1, 3, 1), 1, "00" * 32, "approval")
    lock_only = ps.PriorSignature(identity, None, None, None, FieldMDPSpec(FieldMDPAction.ALL))
    with pytest.raises(ps.PriorSignatureError, match="FieldMDP"):
        ps.check_new_field(ps.SignedDocument((lock_only,), frozenset({"Approver"})), NEW)
    original = approve(pdf, pki, "Approver", field_mdp=FieldMDPSpec(FieldMDPAction.ALL))
    described = ps.inspect_prior_signatures(original).signatures[0]
    assert described.lock is not None
    assert described.lock.action is FieldMDPAction.ALL


@pytest.mark.parametrize(
    ("layers", "allowed"),
    [
        (
            [
                ("certify", MDPPerm.FILL_FORMS),
                ("approve", FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]), None),
            ],
            True,
        ),
        ([("certify", MDPPerm.ANNOTATE), ("approve", FieldMDPSpec(FieldMDPAction.ALL), None)], False),
        (
            [
                ("certify", MDPPerm.ANNOTATE),
                ("approve", FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]), MDPPerm.NO_CHANGES),
            ],
            False,
        ),
        (
            [
                ("approve", FieldMDPSpec(FieldMDPAction.INCLUDE, ["X"]), None),
                ("approve2", FieldMDPSpec(FieldMDPAction.EXCLUDE, ["Y"]), None),
            ],
            False,
        ),
    ],
    ids=["p2+include", "p3+all", "p3+lock-p1", "include+exclude"],
)
def test_cumulative_restrictions(
    pki: LabPki, pdf: bytes, layers: list[tuple[Any, ...]], allowed: bool
) -> None:
    doc = pdf
    for layer in layers:
        if layer[0] == "certify":
            doc = certify(doc, pki, layer[1])
        else:
            doc = approve(doc, pki, layer[0].capitalize(), field_mdp=layer[1], lock_p=layer[2])
    if allowed:
        finish(pki, prepare(pki, doc))
    else:
        refused(pki, doc, "FieldMDP|DocMDP")


# ------------------------------------------------------------------ forbidden changes and post-conditions


def _append_page_change(pdf: bytes, *, new_field: str | None = None) -> bytes:
    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    page = writer.root["/Pages"]["/Kids"][0].get_object()
    stream = generic.StreamObject(stream_data=b"BT /F1 12 Tf 10 10 Td (ALTERED) Tj ET")
    page["/Contents"] = writer.add_object(stream)
    writer.update_container(page)
    if new_field is not None:
        from pyhanko.sign import fields
        from pyhanko.sign.fields import SigFieldSpec

        fields.append_signature_field(writer, SigFieldSpec(new_field))
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def test_forbidden_structural_change_after_a_prior_signature(pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "Approver")
    altered = _append_page_change(original, new_field=NEW)
    with pytest.raises(ps.PriorSignatureError, match=r"not permitted|exceed"):
        ps.verify_prior_signatures(altered, new_field_name=NEW)
    refused(pki, _append_page_change(original), "not permitted|exceed")  # already altered: refused


def test_postconditions_detect_changed_prefix_and_fields(pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "Approver")
    before = ps.inspect_prior_signatures(original)
    prepared = prepare(pki, original).prepared_pdf
    with pytest.raises(ps.PriorSignatureError, match="existing revisions"):
        ps.verify_prior_signatures(
            prepared, new_field_name=NEW, before=before, original=original[:-5] + b"XXXXX"
        )
    with pytest.raises(ps.PriorSignatureError, match="form fields"):
        ps.verify_prior_signatures(
            prepared,
            new_field_name=NEW,
            before=ps.SignedDocument(before.signatures, before.field_names | {"Gone"}),
        )
    with pytest.raises(ps.PriorSignatureError, match="new signature field is missing"):
        ps.verify_prior_signatures(original, new_field_name=NEW)


def test_finalization_rechecks_prior_signatures(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A preparation persisted WITHOUT the E6a checks (e.g. by the previous Engine) over a
    document whose approval locks every field: finalization must refuse the artifact."""
    original = approve(pdf, pki, "Approver", field_mdp=FieldMDPSpec(FieldMDPAction.ALL))

    def skip(*_a: object, **_k: object) -> None:
        return None

    monkeypatch.setattr(es, "check_new_field", skip)
    monkeypatch.setattr(es, "verify_prior_signatures", skip)
    prepared = prepare(pki, original)
    monkeypatch.undo()
    with pytest.raises(StateIntegrityError, match="prior signature check failed after finalization"):
        finish(pki, prepared)


def test_the_engine_never_certifies() -> None:
    tree = ast.parse(Path(es.__file__).read_text())
    calls = [
        kw
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        for kw in node.keywords
        if kw.arg == "certify"
    ]
    assert len(calls) == 1
    assert isinstance(calls[0].value, ast.Constant)
    assert calls[0].value.value is False


# ------------------------------------------------------------------ service, persistence, recovery, OpenSSL


def _svc_prepare(svc: PreparationService, pki: LabPki, pdf: bytes) -> PreparationView:
    return run(
        svc.prepare(
            pdf,
            document_version_id=DOCUMENT_VERSION_ID,
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            policy="icpbr-pades-rb",
        )
    )


def _svc_complete(svc: PreparationService, view: PreparationView, sig: bytes) -> Any:
    return run(
        svc.complete(
            view.record.preparation_id,
            attempt_id=ATTEMPT_ID,
            signature=sig,
            signature_algorithm=ALG,
            certificate_sha256=view.record.certificate_sha256,
        )
    )


def _field_of(svc: PreparationService, view: PreparationView) -> str:
    reader = PdfFileReader(BytesIO(_prepared_bytes(svc, view)), strict=True)
    names = [n for n, _v, _r in enumerate_sig_fields(reader, filled_status=True) if n.startswith("SignPort-")]
    assert len(names) == 1
    return names[0]


def _prepared_bytes(svc: PreparationService, view: PreparationView) -> bytes:
    from signport_engine.crypto.envelope import EnvelopeKind

    record = svc.repository.get(view.record.preparation_id)
    ref = f"prepared/{record.preparation_id}.bin"
    blobs = svc._blobs  # pyright: ignore[reportPrivateUsage]
    aad = svc._aad(record.preparation_id, record.prepared_pdf_sha256)  # pyright: ignore[reportPrivateUsage]
    return blobs.get(ref, EnvelopeKind.PREPARED_PDF, aad)


def test_service_prepare_and_complete_over_a_signed_document(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    svc = service(engine_env(tmp_path / "engine"))
    original = certify(pdf, pki, MDPPerm.FILL_FORMS)
    view = _svc_prepare(svc, pki, original)
    result = _svc_complete(svc, view, sign_view(pki.signer, view))
    assert result.record.status is PreparationStatus.COMPLETED
    signed = svc.read_artifact(view.record.preparation_id)
    assert signed.startswith(original)
    assert all_intact(signed, exclude=_field_of(svc, view)) == ["Author"]


def test_recovery_over_a_signed_document(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    """M14: crash after the artifact write; background recovery adopts it only after the
    semantic, structural and prior-signature checks."""
    clock = FakeClock()
    env = engine_env(tmp_path / "engine", ENGINE_COMPLETION_WAIT_MS="0")
    original = approve(pdf, pki, "Approver")
    view = _svc_prepare(service(env, clock=clock), pki, original)
    with pytest.raises(SimulatedCrash):
        _svc_complete(
            service(env, clock=clock, faults=CrashAt("after_artifact_write")),
            view,
            sign_view(pki.signer, view),
        )
    fresh = service(env, clock=clock)
    clock.advance(61)
    assert run(fresh.recover_stale()) == [view.record.preparation_id]
    assert fresh.get(view.record.preparation_id).record.status is PreparationStatus.COMPLETED
    signed = fresh.read_artifact(view.record.preparation_id)
    assert signed.startswith(original)
    assert all_intact(signed, exclude=_field_of(fresh, view)) == ["Approver"]


@pytest.mark.openssl
@pytest.mark.skipif(not OPENSSL_RUNNABLE, reason="openssl CLI not installed")
def test_openssl_verifies_the_prior_and_the_new_signature(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "Approver")
    signed = finish(pki, prepare(pki, original))
    (tmp_path / "new").mkdir()
    (tmp_path / "prior").mkdir()
    new = openssl_cms_verify(signed, pki.root.pem, tmp_path / "new")
    prior = openssl_cms_verify(signed[: len(original)], pki.root.pem, tmp_path / "prior")
    assert new.returncode == 0, new.stderr
    assert prior.returncode == 0, prior.stderr


def test_prior_document_timestamp_is_verified(pki: LabPki, pdf: bytes) -> None:
    """A /DocTimeStamp is checked too: token signature and messageImprint = ByteRange digest."""
    from support.reports import timestamped_pdfs

    _, with_doc_ts = timestamped_pdfs(pdf, pki)
    described = ps.inspect_prior_signatures(with_doc_ts).signatures
    assert [s.kind for s in described] == ["approval", "document-timestamp"]
    signed = finish(pki, prepare(pki, with_doc_ts))
    assert signed.startswith(with_doc_ts)
    tampered = bytearray(with_doc_ts)
    tail = bytes(tampered).rindex(b"/Contents")  # the timestamp is the last revision
    pos = bytes(tampered).index(b"<", tail) + 600
    tampered[pos : pos + 2] = b"00" if bytes(tampered[pos : pos + 2]) != b"00" else b"11"
    refused(pki, bytes(tampered), "integrity|structurally|invalid|tampered")


def _append_annotation(pdf: bytes) -> bytes:
    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    page = writer.root["/Pages"]["/Kids"][0].get_object()
    note = generic.DictionaryObject(
        {
            generic.NameObject("/Type"): generic.NameObject("/Annot"),
            generic.NameObject("/Subtype"): generic.NameObject("/Text"),
            generic.NameObject("/Rect"): generic.ArrayObject(
                [generic.NumberObject(v) for v in (10, 10, 30, 30)]
            ),
            generic.NameObject("/Contents"): generic.TextStringObject("synthetic note"),
        }
    )
    page["/Annots"] = generic.ArrayObject([writer.add_object(note)])
    writer.update_container(page)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


@pytest.mark.parametrize("perm", [MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE])
def test_annotation_after_a_certification_is_refused(pki: LabPki, pdf: bytes, perm: MDPPerm) -> None:
    """Beyond P=2 by definition. With P=3 pyHanko's StandardDiffPolicy cannot classify the page
    /Annots update (it "was not designed" for P=3, spike S2.3): an unclassified change is never
    assumed permitted, so it is refused too (documented limitation)."""
    refused(pki, _append_annotation(certify(pdf, pki, perm)), "not permitted|exceed")


def test_an_existing_violation_of_a_prior_lock_is_refused(pki: LabPki, pdf: bytes) -> None:
    """A later signature already violates an earlier approval's /Lock /P 1 (pyHanko let it be
    signed, B9): the document is refused as already compromised, judged against that
    signature's own DocMDP, before the new field is even considered."""
    locked = approve(
        pdf,
        pki,
        "First",
        field_mdp=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]),
        lock_p=MDPPerm.NO_CHANGES,
    )
    violated = approve(locked, pki, "Second")
    refused(pki, violated, "exceed")


@pytest.mark.parametrize("name", ["Parent.Child", "", "x" * 201, "Nome com espaço"])
def test_the_new_field_is_always_a_plain_top_level_name(pki: LabPki, pdf: bytes, name: str) -> None:
    with pytest.raises(EngineError) as err:
        prepare(pki, pdf, name)
    assert err.value.code is ErrorCode.INTERNAL_ERROR


# ------------------------------------------------------------------ decision rules (mutation review)


def _cms_end(pdf: bytes) -> int:
    """Offset (in the file) of the hex digit just before the end of the first CMS."""
    match = re.search(rb"/Contents\s*<([0-9a-fA-F]+)>", pdf)
    assert match is not None
    raw = bytes.fromhex(match.group(1).decode())
    n = raw[1] & 0x7F
    total = 2 + n + int.from_bytes(raw[2 : 2 + n], "big")
    return match.start(1) + 2 * total - 20  # inside the signature value, last field of SignerInfo


def test_corrupted_prior_signature_value_is_invalid(pki: LabPki, pdf: bytes) -> None:
    original = bytearray(approve(pdf, pki, "Approver"))
    pos = _cms_end(bytes(original))
    original[pos : pos + 2] = b"00" if bytes(original[pos : pos + 2]) != b"00" else b"11"
    refused(pki, bytes(original), "value is invalid")


def test_document_timestamp_imprint_must_match_the_byte_range(pki: LabPki, pdf: bytes) -> None:
    """Token intact, but a byte covered by the document timestamp (outside the token) changed."""
    from support.reports import timestamped_pdfs

    _, with_doc_ts = timestamped_pdfs(pdf, pki)
    tampered = bytearray(with_doc_ts)
    pos = bytes(tampered).rindex(b"/Adobe.PPKLite") + len(b"/Adobe.PPKLit")  # timestamp's /Filter
    tampered[pos : pos + 1] = b"f"  # covered by the timestamp, checked by nobody but the digest
    refused(pki, bytes(tampered), "tampered")


def test_an_unclassified_or_failed_diff_analysis_is_never_permitted(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Results pyHanko's API can return but these fixtures cannot provoke: a DiffResult of
    level OTHER, and an exception from the analysis. Both refuse."""
    from pyhanko.sign.diff_analysis import DiffResult, ModificationLevel

    signed_once = approve(pdf, pki, "Approver")
    original = approve(signed_once, pki, "Second")  # something appended after "Approver"

    def other(*_a: object, **_k: object) -> DiffResult:
        return DiffResult(ModificationLevel.OTHER, set())

    def boom(*_a: object, **_k: object) -> DiffResult:
        raise ValueError("synthetic analysis failure")

    monkeypatch.setattr(ps.DEFAULT_DIFF_POLICY, "review_file", other)
    refused(pki, original, "exceed")
    monkeypatch.setattr(ps.DEFAULT_DIFF_POLICY, "review_file", boom)
    refused(pki, original, "could not be analysed")


def test_preparation_post_condition_catches_what_the_pre_check_missed(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Second layer AT PREPARATION time (not only at finalization): with the new-field check
    bypassed, the diff analysis of the prepared PDF still refuses a field locked by /All."""

    def skip(*_a: object, **_k: object) -> None:
        return None

    original = approve(pdf, pki, "Approver", field_mdp=FieldMDPSpec(FieldMDPAction.ALL))
    monkeypatch.setattr(es, "check_new_field", skip)
    refused(pki, original, "not permitted")


def test_a_later_lock_does_not_change_the_restrictions(pki: LabPki, pdf: bytes) -> None:
    """E6-R01: a later revision rewrites a signed field's /Lock (here to an unknown /Action).
    The restrictions are read at the signed revision, and the rewrite itself is a forbidden
    change after that signature."""
    original = approve(pdf, pki, "Approver")
    writer = IncrementalPdfFileWriter(BytesIO(original))
    field = writer.root["/AcroForm"]["/Fields"][0].get_object()
    field["/Lock"] = generic.DictionaryObject(
        {
            generic.NameObject("/Type"): generic.NameObject("/SigFieldLock"),
            generic.NameObject("/Action"): generic.NameObject("/Bogus"),
        }
    )
    writer.update_container(field)
    out = BytesIO()
    writer.write(out)
    refused(pki, out.getvalue(), "not permitted")


@pytest.mark.parametrize(
    "lock",
    [
        {"/Type": generic.NameObject("/SigFieldLock"), "/Action": generic.NameObject("/Bogus")},
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/Include"),
            "/Fields": generic.ArrayObject(),
            "/P": generic.NumberObject(7),
        },
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/Include"),
            "/Fields": generic.ArrayObject(),
            "/P": generic.NameObject("/Two"),
        },
        # E6-REV-04: values convertible to a level, or a /Lock without its required entries,
        # are never read as "no restriction" nor converted
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/All"),
            "/P": generic.TextStringObject("2"),
        },
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/All"),
            "/P": generic.FloatObject("2.5"),
        },
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/All"),
            "/P": generic.BooleanObject(True),
        },
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/All"),
            "/P": generic.NumberObject(0),
        },
        {"/Type": generic.NameObject("/SigFieldLock"), "/P": generic.NumberObject(1)},
        {"/Type": generic.NameObject("/SigFieldLock")},
        {"/Type": generic.NameObject("/SigFieldLock"), "/Action": generic.TextStringObject("/All")},
        {"/Type": generic.NameObject("/SigFieldLock"), "/Action": generic.NameObject("/Include")},
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/Include"),
            "/Fields": generic.NumberObject(1),
        },
        {
            "/Type": generic.NameObject("/SigFieldLock"),
            "/Action": generic.NameObject("/Exclude"),
            "/Fields": generic.ArrayObject([generic.NumberObject(1)]),
        },
        generic.ArrayObject([generic.NameObject("/All")]),
    ],
    ids=[
        "unknown-action",
        "permission-7",
        "permission-not-a-number",
        "permission-string",
        "permission-real",
        "permission-boolean",
        "permission-0",
        "no-action-only-p",
        "empty-lock",
        "action-not-a-name",
        "include-without-fields",
        "fields-not-an-array",
        "fields-not-strings",
        "lock-not-a-dictionary",
    ],
)
def test_malformed_restrictions_at_the_signed_revision_are_refused(
    pki: LabPki, pdf: bytes, lock: dict[str, Any] | generic.ArrayObject
) -> None:
    from support.signed_pdfs import sign_field_with_raw_lock

    original = sign_field_with_raw_lock(pdf, pki.other_signer, chain(pki), "Approver", lock)
    refused(pki, original, "could not be read|invalid or unknown")


# ------------------------------------------------------------------ E6-R01 / R03: history and combinations


def test_divergent_lock_and_reference_fixture(pki: LabPki, pdf: bytes) -> None:
    """Integration fixture: /Lock and /Reference FieldMDP differ, both inside the signed revision."""
    from support.signed_pdfs import sign_with_divergent_lock

    include_other = FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"])
    lock_all = sign_with_divergent_lock(
        pdf,
        pki.other_signer,
        chain(pki),
        "Approver",
        lock=FieldMDPSpec(FieldMDPAction.ALL),
        reference=include_other,
    )
    described = ps.inspect_prior_signatures(lock_all).signatures[0]
    assert described.lock is not None and described.lock.action is FieldMDPAction.ALL  # noqa: PT018
    assert described.fieldmdp is not None and described.fieldmdp.action is FieldMDPAction.INCLUDE  # noqa: PT018
    refused(pki, lock_all, "FieldMDP")  # locked by the /Lock even though the /Reference allows it
    reference_all = sign_with_divergent_lock(
        pdf,
        pki.other_signer,
        chain(pki),
        "Approver",
        lock=include_other,
        reference=FieldMDPSpec(FieldMDPAction.ALL),
    )
    refused(pki, reference_all, "FieldMDP")  # and the other way round


def _rewrite(pdf: bytes, edit: Any) -> bytes:
    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    edit(writer)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def _described_first(pdf: bytes) -> ps.PriorSignature:
    """The restrictions of the first signature as the Engine resolves them (no diff analysis)."""
    reader = ps._reader(pdf)  # pyright: ignore[reportPrivateUsage]
    sig, field_ref = ps._embedded(reader, None)[0]  # pyright: ignore[reportPrivateUsage]
    return ps._describe(reader, sig, field_ref, "approval", len(pdf))  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize("change", ["relax-p", "remove-lock"])
def test_restrictions_come_from_the_signed_revision(pki: LabPki, pdf: bytes, change: str) -> None:
    """E6-R01: a later revision relaxes /Lock /P 1 to 3 or removes the /Lock. The Engine keeps
    the values of the revision the signature protects; the later rewrite is itself refused by
    the diff analysis (two independent layers)."""
    include_other = FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"])
    original = approve(pdf, pki, "Approver", field_mdp=include_other, lock_p=MDPPerm.NO_CHANGES)

    def rewrite(writer: IncrementalPdfFileWriter) -> None:
        field = writer.root["/AcroForm"]["/Fields"][0].get_object()
        if change == "relax-p":
            lock = field["/Lock"]
            lock["/P"] = generic.NumberObject(3)
            writer.update_container(lock)
        else:
            del field["/Lock"]
            writer.update_container(field)

    later = _rewrite(original, rewrite)
    described = _described_first(later)
    assert described.lock_p is MDPPerm.NO_CHANGES
    assert described.lock is not None
    assert described.lock.action is FieldMDPAction.INCLUDE
    refused(pki, later, "not permitted")


def test_a_later_redefinition_of_the_reference_is_refused(pki: LabPki, pdf: bytes) -> None:
    """The signature object (with its /Reference FieldMDP /All) is redefined later as /Include."""
    original = approve(pdf, pki, "Approver", field_mdp=FieldMDPSpec(FieldMDPAction.ALL))

    def redefine(writer: IncrementalPdfFileWriter) -> None:
        field = writer.root["/AcroForm"]["/Fields"][0].get_object()
        sig = field["/V"]
        reference = sig["/Reference"][0].get_object()
        reference["/TransformParams"] = FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]).as_transform_params()
        writer.update_container(sig)

    refused(pki, _rewrite(original, redefine), "redefined after signing")


@pytest.mark.parametrize("target", ["approval", "nothing"])
def test_wrong_perms_docmdp_association_is_refused(pki: LabPki, pdf: bytes, target: str) -> None:
    """After certification, /Perms /DocMDP is repointed to the approval, or removed."""
    certified = approve(certify(pdf, pki, MDPPerm.ANNOTATE), pki, "Approver")

    def repoint(writer: IncrementalPdfFileWriter) -> None:
        perms = writer.root["/Perms"]
        if target == "approval":
            approval = next(
                f for f in writer.root["/AcroForm"]["/Fields"] if f.get_object()["/T"] == "Approver"
            ).get_object()
            perms["/DocMDP"] = approval.raw_get("/V")
        else:
            del perms["/DocMDP"]
        writer.update_root()

    refused(pki, _rewrite(certified, repoint), "/Perms /DocMDP was changed after the certification")


@pytest.mark.parametrize("perm", [MDPPerm.NO_CHANGES, MDPPerm.FILL_FORMS, MDPPerm.ANNOTATE])
@pytest.mark.parametrize(
    "spec",
    [
        None,
        FieldMDPSpec(FieldMDPAction.ALL),
        FieldMDPSpec(FieldMDPAction.INCLUDE, ["Other"]),
        FieldMDPSpec(FieldMDPAction.EXCLUDE, ["Other"]),
    ],
    ids=["no-fieldmdp", "all", "include", "exclude"],
)
def test_docmdp_and_fieldmdp_combinations(
    pki: LabPki, pdf: bytes, perm: MDPPerm, spec: FieldMDPSpec | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Certification P1/P2/P3 followed by an approval with FieldMDP All/Include/Exclude (or none).
    A later signature can never relax an earlier restriction: with P=1 the approval itself
    already violates the certification (pyHanko's guard is lifted to build that document)."""
    from pyhanko.sign.signers.pdf_signer import PdfSigner

    certified = certify(pdf, pki, perm)
    with monkeypatch.context() as m:

        def no_guard(*_a: object) -> None:
            return None

        m.setattr(PdfSigner, "_enforce_certification_constraints", no_guard)
        doc = (
            approve(certified, pki, "Approver", field_mdp=spec)
            if spec is not None
            else approve(certified, pki, "Approver")
        )
    allowed = perm is not MDPPerm.NO_CHANGES and (spec is None or spec.action is FieldMDPAction.INCLUDE)
    if allowed:
        signed = finish(pki, prepare(pki, doc))
        assert all_intact(signed) == ["Author", "Approver"]
    else:
        refused(pki, doc, "DocMDP|FieldMDP|exceed")


# ------------------------------------------------------------------ E6-R02: identity of prior signatures


def _fields_of(writer: IncrementalPdfFileWriter) -> Any:
    return writer.root["/AcroForm"]["/Fields"]


def test_identity_records_what_makes_a_signature_the_same(pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "Approver")
    [identity] = ps.inspect_prior_signatures(original).identities
    assert identity.field_name == "Approver"
    assert identity.kind == "approval"
    assert identity.byte_range[0] == 0
    assert identity.byte_range[2] + identity.byte_range[3] == len(original)
    assert len(identity.cms_sha256) == 64
    prepared = prepare(pki, original).prepared_pdf
    assert ps.verify_prior_signatures(prepared, new_field_name=NEW).identities == (identity,)


@pytest.mark.parametrize("attack", ["hide", "replace-value", "duplicate-value"])
def test_an_update_cannot_hide_replace_or_misassociate_a_prior_signature(
    pki: LabPki, pdf: bytes, attack: str
) -> None:
    """Post-condition (prepared/finalized/recovered PDF): the prior signatures must be exactly the
    same signatures. Each attack is an incremental update that also adds the new field."""
    original = approve(approve(pdf, pki, "A"), pki, "B")
    before = ps.inspect_prior_signatures(original)

    def attack_update(writer: IncrementalPdfFileWriter) -> None:
        from pyhanko.sign import fields as pyhanko_fields
        from pyhanko.sign.fields import SigFieldSpec

        form = _fields_of(writer)
        a = next(f for f in form if f.get_object()["/T"] == "A").get_object()
        b = next(f for f in form if f.get_object()["/T"] == "B").get_object()
        if attack == "hide":
            form.remove(next(f for f in form if f.get_object()["/T"] == "A"))
            writer.update_container(form)
        elif attack == "replace-value":
            a["/V"] = b.raw_get("/V")  # A now shows B's signature
            writer.update_container(a)
        else:
            clone = generic.DictionaryObject(a)
            clone["/T"] = generic.TextStringObject("Clone")
            form.append(writer.add_object(clone))  # second field with A's signature object
            writer.update_container(form)
        pyhanko_fields.append_signature_field(writer, SigFieldSpec(NEW))

    after = _rewrite(original, attack_update)
    with pytest.raises(ps.PriorSignatureError):
        ps.verify_prior_signatures(after, new_field_name=NEW, before=before)


def test_finalization_compares_identities_against_the_prepared_pdf(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """verify_signed_artifact reconstructs the expected identities from the (authenticated)
    prepared PDF; a finalized PDF whose prior signature differs is refused."""
    original = approve(pdf, pki, "Approver")
    prepared = prepare(pki, original)
    real = ps._inspect  # pyright: ignore[reportPrivateUsage]
    calls = {"n": 0}

    def tampered_second_view(pdf_bytes: bytes, exclude: str | None) -> ps.SignedDocument:
        doc = real(pdf_bytes, exclude)
        calls["n"] += 1
        if calls["n"] == 2:  # the finalized PDF: pretend a prior signature changed
            changed = dataclasses.replace(doc.identities[0], cms_sha256="f" * 64)
            return ps.SignedDocument((ps.PriorSignature(changed, None, None, None, None),), doc.field_names)
        return doc

    monkeypatch.setattr(ps, "_inspect", tampered_second_view)
    with pytest.raises(StateIntegrityError, match="changed, removed or replaced"):
        finish(pki, prepared)


# ------------------------------------------------------------------ E6-R04: ByteRange bounds and order


def _byte_range_numbers(pdf: bytes) -> re.Match[bytes]:
    match = re.search(rb"/ByteRange\s*\[\s*0\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", pdf)
    assert match is not None
    return match


@pytest.mark.parametrize("case", ["overlap", "beyond-eof"])
def test_prior_byte_range_order_and_bounds(pki: LabPki, pdf: bytes, case: str) -> None:
    original = bytearray(approve(pdf, pki, "Approver"))
    match = _byte_range_numbers(bytes(original))
    a, _b, c = (int(match.group(i)) for i in (1, 2, 3))
    if case == "overlap":
        group, value = 2, a - 1  # second segment starts before the first ends
    else:
        group, value = 3, c + 10 ** (len(match.group(3)) - 1)  # ends beyond the file
    width = match.end(group) - match.start(group)
    text = str(value).encode()
    assert len(text) <= width, "fixture digits"
    original[match.start(group) : match.end(group)] = text.rjust(width)
    _ = a
    refused(pki, bytes(original), "out of order or out of bounds")


# ------------------------------------------------------------------ E6-R06: limits and malformed structures


def test_cyclic_field_hierarchy_is_refused(pki: LabPki, pdf: bytes) -> None:
    def cycle(writer: IncrementalPdfFileWriter) -> None:
        from pyhanko.sign import fields as pyhanko_fields
        from pyhanko.sign.fields import SigFieldSpec

        pyhanko_fields.append_signature_field(writer, SigFieldSpec("Parent.Child"))
        parent_ref = next(f for f in _fields_of(writer) if f.get_object()["/T"] == "Parent")
        child = parent_ref.get_object()["/Kids"][0].get_object()
        child["/Kids"] = generic.ArrayObject([parent_ref])  # child -> parent
        writer.update_container(child)

    refused(pki, _rewrite(pdf, cycle), "circular")


def test_too_deep_field_hierarchy_is_refused(pki: LabPki, pdf: bytes) -> None:
    deep = ".".join(f"L{i}" for i in range(ps.MAX_FIELD_DEPTH + 2))
    refused(pki, add_empty_field(pdf, deep), "too deep")


@pytest.mark.parametrize("junk_kind", ["direct-number", "indirect-number"])
def test_malformed_field_references_are_refused(pki: LabPki, pdf: bytes, junk_kind: str) -> None:
    """pyHanko skips such entries when reading but ASSERTS on them when inserting a field: the
    Engine refuses them before (found while writing this test, E6-R06)."""

    def junk(writer: IncrementalPdfFileWriter) -> None:
        from pyhanko.sign import fields as pyhanko_fields
        from pyhanko.sign.fields import SigFieldSpec

        pyhanko_fields.append_signature_field(writer, SigFieldSpec("Real"))
        form = _fields_of(writer)
        if junk_kind == "direct-number":
            form.append(generic.NumberObject(7))  # not an indirect reference
        else:
            form.append(writer.add_object(generic.NumberObject(8)))  # indirect, not a dictionary
        writer.update_container(form)

    refused(pki, _rewrite(pdf, junk), "malformed form field")


def test_limits_signatures_revisions_and_fields(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    many = pdf
    for i in range(ps.MAX_PRIOR_SIGNATURES + 1):
        many = approve(many, pki, f"S{i}")
    refused(pki, many, "too many prior signatures")

    revisions = pdf
    for _ in range(ps.MAX_REVISIONS + 1):
        revisions = _rewrite(revisions, lambda w: w.update_root())  # pyright: ignore[reportUnknownLambdaType]
    refused(pki, revisions, "too many revisions")

    monkeypatch.setattr(ps, "MAX_FIELDS", 3)
    fields_doc = pdf
    for name in ("F1", "F2", "F3", "F4"):
        fields_doc = add_empty_field(fields_doc, name)
    refused(pki, fields_doc, "too many form fields")


def test_certification_must_be_the_first_signature(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A certification added AFTER an approval (pyHanko's guard lifted to build the document)."""
    from pyhanko.sign.signers.pdf_signer import PdfSigner

    approved = approve(pdf, pki, "Approver")
    with monkeypatch.context() as m:

        def no_guard(*_a: object) -> None:
            return None

        m.setattr(PdfSigner, "_enforce_certification_constraints", no_guard)
        late_certification = certify(approved, pki, MDPPerm.ANNOTATE)
    refused(pki, late_certification, "not the first")


def test_two_fields_sharing_one_signature_object_are_refused(pki: LabPki, pdf: bytes) -> None:
    original = approve(pdf, pki, "A")

    def duplicate(writer: IncrementalPdfFileWriter) -> None:
        form = _fields_of(writer)
        clone = generic.DictionaryObject(form[0].get_object())
        clone["/T"] = generic.TextStringObject("Clone")
        form.append(writer.add_object(clone))
        writer.update_container(form)

    with pytest.raises(ps.PriorSignatureError, match="share the same signature object"):
        ps.inspect_prior_signatures(_rewrite(original, duplicate))


def _reference(method: str, params: dict[str, Any] | None = None) -> generic.DictionaryObject:
    entry: dict[generic.NameObject, generic.PdfObject] = {
        generic.NameObject("/TransformMethod"): generic.NameObject(method)
    }
    if params is not None:
        entry[generic.NameObject("/TransformParams")] = generic.DictionaryObject(
            {generic.NameObject(k): v for k, v in params.items()}
        )
    return generic.DictionaryObject(entry)


def _sig_with(*entries: generic.DictionaryObject) -> generic.DictionaryObject:
    return generic.DictionaryObject({generic.NameObject("/Reference"): generic.ArrayObject(entries)})


def test_reference_entries_are_parsed_strictly() -> None:
    refs = ps._references  # pyright: ignore[reportPrivateUsage]
    docmdp, fieldmdp = refs(_sig_with(_reference("/DocMDP", {})))
    assert docmdp is MDPPerm.FILL_FORMS  # /P absent -> 2 (ISO 32000-1)
    assert fieldmdp is None
    assert refs(_sig_with(_reference("/UR3", {}))) == (None, None)  # usage rights ignored
    all_fields = {"/Action": generic.NameObject("/All")}
    for bad in (
        _sig_with(_reference("/Bogus", {})),  # unknown method
        _sig_with(_reference("/Bogus", all_fields)),  # unknown method with FieldMDP-like params
        _sig_with(_reference("/Bogus", {"/P": generic.NumberObject(1)})),  # ... DocMDP-like params
        _sig_with(_reference("/FieldMDP", all_fields), _reference("/FieldMDP", all_fields)),  # ambiguous
        _sig_with(_reference("/DocMDP", {"/P": generic.NumberObject(9)})),  # unknown level
    ):
        with pytest.raises(ps.PriorSignatureError):
            refs(bad)


def test_a_field_cannot_take_over_another_signature(pki: LabPki, pdf: bytes) -> None:
    """A later revision makes field A show B's signature object and hides B: A's own signature
    disappears and B's would be attributed to A. Refused from the history of field A."""
    original = approve(approve(pdf, pki, "A"), pki, "B")

    def take_over(writer: IncrementalPdfFileWriter) -> None:
        form = _fields_of(writer)
        a = next(f for f in form if f.get_object()["/T"] == "A").get_object()
        b_ref = next(f for f in form if f.get_object()["/T"] == "B")
        a["/V"] = b_ref.get_object().raw_get("/V")
        form.remove(b_ref)
        writer.update_container(a)
        writer.update_container(form)

    with pytest.raises(ps.PriorSignatureError, match="field value changed after signing"):
        ps.inspect_prior_signatures(_rewrite(original, take_over))


def test_pyhanko_assertions_never_escape_as_internal_errors(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Second layer: with the inventory bypassed, a malformed /Fields entry reaches pyHanko,
    which asserts while inserting the new field; the caller still gets DOCUMENT_INVALID."""

    def junk(writer: IncrementalPdfFileWriter) -> None:  # the synthetic PDF has no form yet
        writer.root["/AcroForm"] = generic.DictionaryObject(
            {generic.NameObject("/Fields"): generic.ArrayObject([generic.NumberObject(7)])}
        )
        writer.update_root()

    def skip(*_a: object, **_k: object) -> Any:
        return ps.SignedDocument((), frozenset())

    monkeypatch.setattr(es, "inspect_prior_signatures", skip)
    with pytest.raises(EngineError) as err:
        prepare(pki, _rewrite(pdf, junk))
    assert err.value.code is ErrorCode.DOCUMENT_INVALID


def test_signature_limit_boundary_the_engine_never_produces_what_it_refuses(pki: LabPki, pdf: bytes) -> None:
    """E6-REV-03: MAX_PRIOR_SIGNATURES (20) bounds the signatures of a DOCUMENT, removed ones
    included, for preparation and validation alike. With 19 the Engine prepares and finalizes
    the 20th, and the result is accepted by the analysis validation uses; with 20 it refuses to
    add a 21st; a document with 21 is refused."""
    doc = pdf
    for i in range(ps.MAX_PRIOR_SIGNATURES - 1):
        doc = approve(doc, pki, f"S{i}")
    signed = finish(pki, prepare(pki, doc))
    assert len(ps.analyse_document(signed).signatures) == ps.MAX_PRIOR_SIGNATURES  # not refused
    refused(pki, signed, "too many signatures to add another one", field_name="SignPort-" + "f" * 32)
    with pytest.raises(ps.PriorSignatureError, match="too many prior signatures"):
        ps.analyse_document(approve(signed, pki, "Extra"))
