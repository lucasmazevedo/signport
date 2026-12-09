# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic adversarial PDF corpus (P1 E10.4 §16). Every document is generated in code; none
is real. The declared metadata (``/Count``, sizes, xref) is deliberately unreliable: the point
is that the Engine bounds the REAL cost of processing, whatever the document claims."""

import zlib
from collections.abc import Callable, Sequence

from support.pdfs import encrypted_pdf, synthetic_pdf

CATALOG = b"<< /Type /Catalog /Pages 2 0 R >>"
PAGES = b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
PAGE = b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >>"


def raw_pdf(objects: Sequence[bytes], *, trailer: bytes = b"") -> bytes:
    """A classic-xref PDF whose object ``i`` (1-based) is ``objects[i-1]``; root is object 1."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for number, body in enumerate(objects, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    for offset in offsets:
        out += b"%010d 00000 n \n" % offset
    out += b"trailer\n<< /Size %d /Root 1 0 R %s >>\nstartxref\n%d\n%%%%EOF\n" % (
        len(objects) + 1,
        trailer,
        xref,
    )
    return bytes(out)


def deep_nesting(depth: int = 100_000) -> bytes:
    fields = b"[" * depth + b"]" * depth
    return raw_pdf(
        [b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields " + fields + b" >> >>", PAGES, PAGE]
    )


def cyclic_page_tree() -> bytes:
    return raw_pdf([CATALOG, b"<< /Type /Pages /Kids [2 0 R 3 0 R] /Count 2 >>", PAGE])


def inconsistent_page_count() -> bytes:
    return raw_pdf([CATALOG, b"<< /Type /Pages /Kids [3 0 R] /Count 900 >>", PAGE])


def large_object_graph(n: int = 60_000) -> bytes:
    """``n`` page objects under one /Pages node: the real tree is far beyond the page limit."""
    kids = b" ".join(b"%d 0 R" % (i + 3) for i in range(n))
    pages = [b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 1 1] >>"] * n
    return raw_pdf([CATALOG, b"<< /Type /Pages /Kids [" + kids + b"] /Count 1 >>", *pages])


def broken_xref() -> bytes:
    pdf = bytearray(raw_pdf([CATALOG, PAGES, PAGE]))
    start = pdf.index(b"xref\n") + len(b"xref\n0 4\n0000000000 65535 f \n")
    pdf[start : start + 10] = b"9999999999"  # object 1 points far beyond the end of the file
    return bytes(pdf)


def excessive_revisions(count: int = 70) -> bytes:
    pdf = bytearray(raw_pdf([CATALOG, PAGES, PAGE]))
    prev = int(pdf[pdf.rindex(b"startxref\n") + 10 :].split(b"\n")[0])
    for _ in range(count):
        offset = len(pdf)
        pdf += b"3 0 obj\n" + PAGE + b"\nendobj\n"
        xref = len(pdf)
        pdf += b"xref\n3 1\n%010d 00000 n \ntrailer\n<< /Size 4 /Root 1 0 R /Prev %d >>\n" % (offset, prev)
        pdf += b"startxref\n%d\n%%%%EOF\n" % xref
        prev = xref
    return bytes(pdf)


def _xref_stream_pdf(xref_data: bytes, *, filtered: bool, size: int, extra: bytes = b"") -> bytes:
    """A PDF 1.5 cross-reference stream (no classic table) carrying ``xref_data``."""
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for number, body in enumerate([CATALOG, PAGES, PAGE], 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    xref = len(out)
    filt = b"/Filter /FlateDecode " if filtered else b""
    out += b"4 0 obj\n<< /Type /XRef /Size %d /W [1 4 2] /Root 1 0 R %s%s/Length %d >>\nstream\n" % (
        size,
        filt,
        extra,
        len(xref_data),
    )
    out += xref_data + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % xref
    return bytes(out)


def decompression_bomb(expanded_mib: int = 1024) -> bytes:
    """A valid PDF 1.5 whose AcroForm dictionary lives in a FlateDecode object stream of ~1 MiB
    that inflates to ``expanded_mib`` MiB: reading the form at all requires inflating it."""
    comp = zlib.compressobj(9)
    head = b"5 0 << /Fields [] >>"
    data = (
        comp.compress(head)
        + b"".join(comp.compress(b" " * (1024 * 1024)) for _ in range(expanded_mib))
        + comp.flush()
    )
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    bodies = {
        1: b"<< /Type /Catalog /Pages 2 0 R /AcroForm 5 0 R >>",
        2: PAGES,
        3: PAGE,
    }
    for number, body in bodies.items():
        offsets[number] = len(out)
        out += b"%d 0 obj\n" % number + body + b"\nendobj\n"
    offsets[4] = len(out)
    out += b"4 0 obj\n<< /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length %d >>\nstream\n" % len(data)
    out += data + b"\nendstream\nendobj\n"
    offsets[6] = len(out)
    rows = bytes([0]) + (0).to_bytes(4, "big") + (65535).to_bytes(2, "big")
    for number in (1, 2, 3, 4):
        rows += bytes([1]) + offsets[number].to_bytes(4, "big") + (0).to_bytes(2, "big")
    rows += bytes([2]) + (4).to_bytes(4, "big") + (0).to_bytes(2, "big")
    rows += bytes([1]) + offsets[6].to_bytes(4, "big") + (0).to_bytes(2, "big")
    out += b"6 0 obj\n<< /Type /XRef /Size 7 /W [1 4 2] /Root 1 0 R /Length %d >>\nstream\n" % len(rows)
    out += rows + b"\nendstream\nendobj\nstartxref\n%d\n%%%%EOF\n" % offsets[6]
    return bytes(out)


def malformed_object_stream() -> bytes:
    """An xref stream whose type-2 entries point into object 3, which is not an /ObjStm."""
    rows = b"".join(bytes([2]) + (3).to_bytes(4, "big") + i.to_bytes(2, "big") for i in range(5))
    return _xref_stream_pdf(rows, filtered=False, size=5)


def excessive_fields(n: int = 10_050) -> bytes:
    fields = b" ".join(b"<< /FT /Tx /T (f%d) >>" % i for i in range(n))
    return raw_pdf(
        [b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + fields + b"] >> >>", PAGES, PAGE]
    )


def excessive_signatures(n: int = 25) -> bytes:
    sig = (
        b"<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached"
        b" /ByteRange [0 10 20 10] /Contents <00> >>"
    )
    fields = b" ".join(b"<< /FT /Sig /T (s%d) /V %s >>" % (i, sig) for i in range(n))
    return raw_pdf(
        [b"<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [" + fields + b"] >> >>", PAGES, PAGE]
    )


def truncated() -> bytes:
    pdf = synthetic_pdf()
    return pdf[: len(pdf) // 2]


def invalid_byte_range(signed: bytes) -> bytes:
    start = signed.rindex(b"/ByteRange [") + len(b"/ByteRange [")
    end = signed.index(b"]", start)
    numbers = signed[start:end].split()
    numbers[1] = b"%d" % (int(numbers[1]) + 7)  # the first range now covers part of /Contents
    bad = b" ".join(numbers).ljust(end - start)
    return signed[:start] + bad + signed[end:]


def encrypted() -> bytes:
    return encrypted_pdf()


CORPUS: dict[str, Callable[[], bytes]] = {
    "deep-nesting": deep_nesting,
    "cyclic-page-tree": cyclic_page_tree,
    "inconsistent-page-count": inconsistent_page_count,
    "large-object-graph": large_object_graph,
    "broken-xref": broken_xref,
    "excessive-revisions": excessive_revisions,
    "malformed-object-stream": malformed_object_stream,
    "decompression-bomb": decompression_bomb,
    "excessive-fields": excessive_fields,
    "excessive-signatures": excessive_signatures,
    "truncated": truncated,
    "encrypted": encrypted,
}
