# SPDX-License-Identifier: AGPL-3.0-or-later
"""The document's XMP metadata is untrusted XML: when the Engine reads it, and when it refuses."""

from io import BytesIO
from typing import Any

import pytest
from conftest import run
from lxml import etree  # pyright: ignore[reportAttributeAccessIssue]
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from support import signed_pdfs
from support.pki import LabPki
from support.signed_pdfs import pyhanko_sign, rewrite

from signport_engine.pdf import metadata as md
from signport_engine.pdf import prior_signatures as ps
from signport_engine.pdf.external_signing import prepare_external_signature, sha256_hex

NEW = "SignPort-0123456789abcdef0123456789abcdef"
XMP = (
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
    '<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:format>{0}</dc:format>'
    "</rdf:Description></rdf:RDF></x:xmpmeta>"
)
DTD = '<!DOCTYPE x:xmpmeta [<!ENTITY a "b">]>'


@pytest.fixture
def reads(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """The size of every text given to the XML reader."""
    seen: list[int] = []
    real: Any = etree.fromstring

    def counting(text: Any, *args: Any, **kwargs: Any) -> Any:
        seen.append(len(text))
        return real(text, *args, **kwargs)

    monkeypatch.setattr(etree, "fromstring", counting)
    return seen


def with_xmp(pdf: bytes, content: bytes, *, version: str | None = None, kind: str = "/Metadata") -> bytes:
    """A later revision with this metadata, written without reading it."""
    writer = md.SigningWriter(BytesIO(pdf))
    stream = generic.StreamObject(
        {pdf_name("/Type"): pdf_name(kind), pdf_name("/Subtype"): pdf_name("/XML")},
        stream_data=content,
    )
    existing = writer.root.get("/Metadata")
    if existing is None:
        writer.root["/Metadata"] = writer.add_object(stream)
    else:
        root: Any = writer.root
        ref = root.raw_get("/Metadata").reference
        writer.objects[(ref.generation, ref.idnum)] = stream  # the same object, replaced
    if version is not None:
        writer.root["/Version"] = pdf_name(version)
    writer.update_root()
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def prepare(pki: LabPki, pdf: bytes) -> bytes:
    prepared = run(
        prepare_external_signature(
            pdf,
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            field_name=NEW,
        )
    )
    return prepared.prepared_pdf


def approve(pdf: bytes, pki: LabPki) -> bytes:
    return pyhanko_sign(pdf, pki.other_signer, (pki.intermediate,), "Approver")


def modifications(pdf: bytes) -> str:
    return ps.analyse_document(pdf, exclude=NEW).signatures[0].modifications.status


@pytest.mark.parametrize("version", [None, "/2.0"])
@pytest.mark.parametrize(
    "content", [XMP.format("x").encode(), DTD.encode() + XMP.format("&a;").encode(), b"<not xml"]
)
def test_signing_never_reads_the_metadata(
    pki: LabPki, pdf: bytes, reads: list[int], content: bytes, version: str | None
) -> None:
    original = with_xmp(pdf, content, version=version)
    prepared = prepare(pki, original)
    assert reads == []
    assert prepared.startswith(original)
    assert PdfFileReader(BytesIO(prepared)).root["/Metadata"].data == content


def test_signing_adds_no_metadata(pki: LabPki, pdf: bytes, reads: list[int]) -> None:
    assert "/Metadata" not in PdfFileReader(BytesIO(prepare(pki, pdf))).root
    assert reads == []


def test_a_second_signature_does_not_read_metadata_that_did_not_change(
    pki: LabPki, pdf: bytes, reads: list[int]
) -> None:
    signed = approve(with_xmp(pdf, XMP.format("x").encode()), pki)
    reads.clear()  # pyHanko's own signer reads it
    prepared = prepare(pki, signed)
    assert modifications(prepared) == "passed"
    assert reads == []


def test_metadata_changed_by_another_program_is_read_and_accepted(
    pki: LabPki, pdf: bytes, reads: list[int]
) -> None:
    signed = approve(with_xmp(pdf, XMP.format("x").encode()), pki)
    later = with_xmp(signed, XMP.format("y").encode())
    reads.clear()
    assert modifications(later) == "passed"
    assert reads != []


def test_metadata_refreshed_by_pyhanko_is_accepted(pki: LabPki, pdf: bytes) -> None:
    signed = approve(with_xmp(pdf, XMP.format("x").encode()), pki)

    def nothing(_writer: IncrementalPdfFileWriter) -> None:
        pass

    assert modifications(rewrite(signed, nothing)) == "passed"


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16-le", "utf-16-be", "utf-32-le"])
@pytest.mark.parametrize("declared_before", [True, False])
def test_changed_metadata_with_a_document_type_is_refused_unread(
    pki: LabPki,
    pdf: bytes,
    reads: list[int],
    monkeypatch: pytest.MonkeyPatch,
    encoding: str,
    declared_before: bool,
) -> None:
    monkeypatch.setattr(signed_pdfs, "IncrementalPdfFileWriter", md.SigningWriter)  # signs without reading
    plain, declared = XMP.format("x").encode(), (DTD + XMP.format("x")).encode(encoding)
    first, second = (declared, plain) if declared_before else (plain, declared)
    signed = approve(with_xmp(pdf, first), pki)
    assert modifications(signed) == "passed"
    assert modifications(with_xmp(signed, second)) == "failed"
    assert reads == []


def test_changed_metadata_that_is_not_xml_is_refused(pki: LabPki, pdf: bytes) -> None:
    signed = approve(with_xmp(pdf, XMP.format("x").encode()), pki)
    assert modifications(with_xmp(signed, b"<not xml")) == "failed"


def test_the_policy_is_pyhankos_but_for_the_metadata_rule() -> None:
    from pyhanko.sign.diff_analysis import DEFAULT_DIFF_POLICY as DEFAULT

    changed = [
        a for a, b in zip(md.DIFF_POLICY.global_rules, DEFAULT.global_rules, strict=True) if a is not b
    ]
    assert [type(getattr(rule, "rule", None)) for rule in changed] == [md.UnreadMetadataRule]
    assert md.DIFF_POLICY.form_rule is DEFAULT.form_rule


def test_the_same_content_in_a_rewritten_object_is_read(
    pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(signed_pdfs, "IncrementalPdfFileWriter", md.SigningWriter)
    signed = approve(with_xmp(pdf, b"<not xml"), pki)
    assert modifications(with_xmp(signed, b"<not xml")) == "passed"
    assert modifications(with_xmp(signed, b"<not xml", kind="/XObject")) == "failed"
