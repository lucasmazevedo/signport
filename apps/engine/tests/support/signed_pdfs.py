# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic already-signed PDFs for E6a, produced in memory with pyHanko's own signer (never
the Engine's flow, never a PDF in Git): approval and certification signatures, FieldMDP
(/Reference and /Lock), empty and hierarchical fields."""

from io import BytesIO
from typing import Any

from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from conftest import run
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import fields, signers
from pyhanko.sign.ades.api import CAdESSignedAttrSpec
from pyhanko.sign.fields import FieldMDPAction, FieldMDPSpec, MDPPerm, SigFieldSpec
from pyhanko_certvalidator.registry import SimpleCertificateStore
from support.pki import Issued

__all__ = ["FieldMDPAction", "FieldMDPSpec", "MDPPerm", "add_empty_field", "pyhanko_sign"]


def _key(issued: Issued) -> asn1_keys.PrivateKeyInfo:
    der = issued.key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return asn1_keys.PrivateKeyInfo.load(der)


def pyhanko_sign(
    pdf: bytes,
    signer: Issued,
    chain: tuple[Issued, ...],
    field_name: str,
    *,
    certify: bool = False,
    signed_attributes: CAdESSignedAttrSpec | None = None,
    docmdp: MDPPerm = MDPPerm.FILL_FORMS,
    field_mdp: FieldMDPSpec | None = None,
    lock_p: MDPPerm | None = None,
) -> bytes:
    """One incremental signature. ``field_mdp``/``lock_p`` create the field with a /Lock
    (pyHanko then also records the FieldMDP /Reference in the signature)."""
    simple = signers.SimpleSigner(
        signing_cert=asn1_x509.Certificate.load(signer.der),
        signing_key=_key(signer),
        cert_registry=SimpleCertificateStore.from_certs([asn1_x509.Certificate.load(c.der) for c in chain]),
    )
    meta = signers.PdfSignatureMetadata(
        field_name=field_name,
        subfilter=fields.SigSeedSubFilter.PADES,
        certify=certify,
        cades_signed_attr_spec=signed_attributes,
        docmdp_permissions=docmdp,
    )
    spec: Any = None
    if field_mdp is not None or lock_p is not None:
        spec = SigFieldSpec(field_name, field_mdp_spec=field_mdp, doc_mdp_update_value=lock_p)
    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    out = run(signers.PdfSigner(meta, signer=simple, new_field_spec=spec).async_sign_pdf(writer))
    return out.getvalue()


def sign_field_with_raw_lock(
    pdf: bytes, signer: Issued, chain: tuple[Issued, ...], field_name: str, lock: dict[str, Any] | Any
) -> bytes:
    """Create a field whose /Lock is written VERBATIM (possibly malformed or unknown), then sign
    it with pyHanko. pyHanko would refuse to sign over a /Lock it cannot read, so its own reading
    of the /Lock is suppressed while signing; the /Lock stays in the signed revision unchanged.
    Used to build synthetic documents other producers could emit."""
    from unittest import mock

    from pyhanko.pdf_utils import generic

    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    fields.append_signature_field(writer, SigFieldSpec(field_name))
    form = writer.root["/AcroForm"]["/Fields"]
    field = next(f.get_object() for f in form if f.get_object().get("/T") == field_name)
    if isinstance(lock, dict):  # pyright: ignore[reportUnnecessaryIsInstance]
        entries = {generic.NameObject(k): v for k, v in lock.items()}
        field["/Lock"] = writer.add_object(generic.DictionaryObject(entries))
    else:  # a /Lock that is not even a dictionary
        field["/Lock"] = writer.add_object(lock)
    writer.update_container(field)
    staged = BytesIO()
    writer.write(staged)

    def unreadable(_cls: object, _obj: object) -> FieldMDPSpec:
        raise KeyError("/Lock (suppressed while building the fixture)")

    with mock.patch.object(FieldMDPSpec, "from_pdf_object", classmethod(unreadable)):
        return pyhanko_sign(staged.getvalue(), signer, chain, field_name)


def sign_with_divergent_lock(
    pdf: bytes,
    signer: Issued,
    chain: tuple[Issued, ...],
    field_name: str,
    *,
    lock: FieldMDPSpec,
    reference: FieldMDPSpec,
) -> bytes:
    """A signed field whose /Lock (``lock``) and /Reference FieldMDP (``reference``) differ.
    pyHanko derives the /Reference from the /Lock it reads while signing; here it is made to
    read ``reference`` instead, while the field keeps ``lock``. The structures exist before the
    signature is computed, so both are covered by it."""
    from unittest import mock

    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    fields.append_signature_field(writer, SigFieldSpec(field_name, field_mdp_spec=lock))
    staged = BytesIO()
    writer.write(staged)

    def read_reference_instead(_cls: object, _obj: object) -> FieldMDPSpec:
        return reference

    with mock.patch.object(FieldMDPSpec, "from_pdf_object", classmethod(read_reference_instead)):
        return pyhanko_sign(staged.getvalue(), signer, chain, field_name)


def add_empty_field(pdf: bytes, field_name: str) -> bytes:
    """An empty signature field (incremental update), e.g. ``Parent.Child`` for a hierarchy."""
    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    fields.append_signature_field(writer, SigFieldSpec(field_name))
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def rewrite(pdf: bytes, edit: Any) -> bytes:
    """One incremental update made by ``edit(writer)`` (synthetic later revision)."""
    writer = IncrementalPdfFileWriter(BytesIO(pdf))
    edit(writer)
    out = BytesIO()
    writer.write(out)
    return out.getvalue()


def change_page_content(pdf: bytes) -> bytes:
    """A later revision that replaces the first page's content stream (a forbidden change)."""
    from pyhanko.pdf_utils import generic

    def edit(writer: IncrementalPdfFileWriter) -> None:
        page = writer.root["/Pages"]["/Kids"][0].get_object()
        page["/Contents"] = writer.add_object(generic.StreamObject(stream_data=b"BT (ALTERED) Tj ET"))
        writer.update_container(page)

    return rewrite(pdf, edit)


def hide_field(pdf: bytes, name: str) -> bytes:
    """A later revision that removes a (signed) field from /AcroForm /Fields."""

    def edit(writer: IncrementalPdfFileWriter) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        form.remove(next(f for f in form if f.get_object()["/T"] == name))
        writer.update_container(form)

    return rewrite(pdf, edit)
