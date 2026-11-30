# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5b test helpers: an Engine environment with a synthetic trust bundle, signed PDFs, and a
CMS stripped of its certificates (D14). Synthetic material only, generated at test time."""

import json
from pathlib import Path
from typing import Any

from asn1crypto import cms
from conftest import PROTOCOL_ROOT, run
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012
from support.engine import engine_env
from support.pki import Issued, LabPki
from support.revocation import write_bundle

from signport_engine.pdf.external_signing import (
    complete_external_signature,
    prepare_external_signature,
    sha256_hex,
)
from signport_engine.pdf.signature_field import extract_cms


def validation_env(tmp_path: Path, pki: LabPki, **extra: str) -> dict[str, str]:
    bundle = tmp_path / "trust"
    digest = write_bundle(bundle, [pki.root])
    return engine_env(
        tmp_path / "engine",
        ENGINE_TRUST_BUNDLE_DIR=str(bundle),
        ENGINE_TRUST_BUNDLE_SHA256=digest,
        **extra,
    )


def signed_pdf(pdf: bytes, signer: Issued, chain: tuple[bytes, ...]) -> bytes:
    p = run(
        prepare_external_signature(
            pdf, expected_document_sha256=sha256_hex(pdf), certificate_der=signer.der, chain_der=chain
        )
    )
    sig = signer.key.sign(p.signed_attributes_digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    return run(
        complete_external_signature(
            p, signature=sig, signature_algorithm="RSA_PKCS1_V1_5", certificate_sha256=p.certificate_sha256
        )
    )


def strip_cms_certificates(signed: bytes) -> bytes:
    """Remove every certificate from the (single) signature's CMS, keeping its byte layout."""
    start = signed.rindex(b"/Contents <") + len(b"/Contents ")
    end = signed.index(b">", start) + 1
    contents = bytes.fromhex(signed[start + 1 : end - 1].decode())
    der = extract_cms(contents)
    info = cms.ContentInfo.load(der)
    content: Any = info["content"]
    del content["certificates"]
    stripped = info.dump(force=True)
    hex_body = stripped.hex().encode()
    padded = hex_body + b"0" * (end - start - 2 - len(hex_body))
    return signed[:start] + b"<" + padded + b">" + signed[end:]


def p0_registry() -> Registry:
    docs = (json.loads(p.read_text()) for p in sorted((PROTOCOL_ROOT / "schemas").rglob("*.schema.json")))
    return Registry().with_resources(
        [(d["$id"], Resource.from_contents(d, default_specification=DRAFT202012)) for d in docs]
    )


def assert_p0(registry: Registry, ref: str, body: Any) -> None:
    v = Draft202012Validator(
        {"$ref": "https://signport.invalid/schemas/v1/engine/api.schema.json#/$defs/" + ref},
        registry=registry,
    )
    errors = [e.message for e in v.iter_errors(body)]
    assert errors == []


def _asn1_key(issued: Issued) -> Any:
    from asn1crypto import keys as asn1_keys
    from cryptography.hazmat.primitives import serialization

    der = issued.key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return asn1_keys.PrivateKeyInfo.load(der)


def timestamped_pdfs(pdf: bytes, pki: LabPki) -> tuple[bytes, bytes]:
    """(a PAdES signature carrying a signature timestamp, the same PDF plus a document timestamp),
    produced with pyHanko's test timestamper and a synthetic TSA. Never used as time evidence."""
    from io import BytesIO

    from asn1crypto import x509 as asn1_x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
    from pyhanko_certvalidator.registry import SimpleCertificateStore
    from support.revocation import leaf

    tsa = leaf(pki.intermediate, "SYNTHETIC TSA", ocsp_url=False, eku=(ExtendedKeyUsageOID.TIME_STAMPING,))

    def cert(issued: Issued) -> asn1_x509.Certificate:
        return asn1_x509.Certificate.load(issued.der)

    stamper = DummyTimeStamper(
        tsa_cert=cert(tsa),
        tsa_key=_asn1_key(tsa),
        certs_to_embed=SimpleCertificateStore.from_certs([cert(pki.intermediate), cert(pki.root)]),
    )
    signer = signers.SimpleSigner(
        signing_cert=cert(pki.signer),
        signing_key=_asn1_key(pki.signer),
        cert_registry=SimpleCertificateStore.from_certs([cert(pki.intermediate), cert(pki.root)]),
    )
    meta = signers.PdfSignatureMetadata(field_name="Sig1", subfilter=fields.SigSeedSubFilter.PADES)
    out = run(
        signers.async_sign_pdf(
            IncrementalPdfFileWriter(BytesIO(pdf)), meta, signer=signer, timestamper=stamper
        )
    )
    with_signature_ts = out.getvalue()
    doc = BytesIO()
    run(
        signers.PdfTimeStamper(stamper).async_timestamp_pdf(
            IncrementalPdfFileWriter(BytesIO(with_signature_ts)), md_algorithm="sha256", output=doc
        )
    )
    return with_signature_ts, doc.getvalue()


def pyhanko_signed(pdf: bytes, signer: Issued, chain: tuple[Issued, ...], field_name: str) -> bytes:
    """An incremental PAdES signature by a synthetic signer (pyHanko's SimpleSigner), so a PDF
    can carry several signatures. Test-only; the Engine's own signing flow is not involved."""
    from io import BytesIO

    from asn1crypto import x509 as asn1_x509
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import fields, signers
    from pyhanko_certvalidator.registry import SimpleCertificateStore

    signing = signers.SimpleSigner(
        signing_cert=asn1_x509.Certificate.load(signer.der),
        signing_key=_asn1_key(signer),
        cert_registry=SimpleCertificateStore.from_certs([asn1_x509.Certificate.load(c.der) for c in chain]),
    )
    meta = signers.PdfSignatureMetadata(field_name=field_name, subfilter=fields.SigSeedSubFilter.PADES)
    out = run(signers.async_sign_pdf(IncrementalPdfFileWriter(BytesIO(pdf)), meta, signer=signing))
    return out.getvalue()
