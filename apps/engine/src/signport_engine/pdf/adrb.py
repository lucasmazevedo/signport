# SPDX-License-Identifier: AGPL-3.0-or-later
"""Interrupted PAdES AD-RB generation (P1 E7b.2; plan D-01, D-02, D-03, D-08; ADR-0015).

Same interrupted flow as ``external_signing`` (E2-E6): signed attributes frozen once at
preparation, the external raw RSA signature verified over them before any CMS exists, ByteRange
never touched afterwards. What changes for the policy:

- **Preparation** uses pyHanko's documented low-level ``PdfCMSEmbedder`` (D-03) instead of
  ``PdfSigner``, because ``PdfSigner`` hard-codes ``/Filter /Adobe.PPKLite``. The steps
  ``PdfSigner`` performs for the Engine's case are reproduced: hybrid-xref refusal, a NEW
  invisible field, no certification, no ``/Lock``, no seed values, no appearance, ``/M``. The E6
  pre and post-conditions (prior signatures, DocMDP/FieldMDP/``/Lock``, revision prefix) are the
  same functions as before.
- **Dictionary** ``/Type /Sig``, ``/Filter`` and ``/SubFilter`` exactly as the registry entry
  (DOC-ICP-15.03 v9.1 Table A.18; PA extension ``br-ext-mandatedPdfSigDicEntries``), ``/M`` from
  the Engine clock (declared Tdec, never proof of time), and none of ``/Cert``, ``/R``,
  ``/Prop_AuthType``, ``/Reference``.
- **Signed attributes** exactly contentType, messageDigest, signingCertificateV2 and
  sigPolicyId (ETSI TS 102 778-3 4.5; DOC-ICP-15.03 A.14). The sigPolicyId is built from the
  registry (internal policy hash, SHA-256 without parameters, one ``spuri``) and checked
  byte-for-byte against ``expected_policy_attribute``. No signingTime.
- **CMS** assembled here with asn1crypto (no cryptographic primitive): SHA-2 AlgorithmIdentifiers
  WITHOUT parameters in ``SignedData.digestAlgorithms`` and ``SignerInfo.digestAlgorithm``
  (RFC 5754 §2), ``sha256WithRSAEncryption`` WITH NULL (RFC 4055 §5), detached id-data,
  issuerAndSerialNumber, no unsigned attributes. Deterministic: same inputs, same bytes.
"""

import datetime as dt
from io import BytesIO
from typing import cast

from asn1crypto import algos, cms
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.ades.api import CAdESSignedAttrSpec
from pyhanko.sign.fields import SigSeedSubFilter, enumerate_sig_fields
from pyhanko.sign.signers import cms_embedder
from pyhanko.sign.signers.pdf_byterange import PreparedByteRangeDigest, SignatureObject
from pyhanko.sign.signers.pdf_cms import PdfCMSSignedAttributes
from pyhanko.sign.signers.pdf_signer import PdfTBSDocument

from signport_engine.cms.raw_signature import (
    SUPPORTED_DIGEST_ALGORITHM,
    SUPPORTED_SIGNATURE_ALGORITHM,
    require_supported_algorithms,
    rsa_public_key,
    verify_raw_rsa_signature,
)
from signport_engine.eku import DOCUMENT_SIGNER_PURPOSES, document_signer_eku_compatible
from signport_engine.errors import EngineError, ErrorCode
from signport_engine.pdf.external_signing import (
    DEFAULT_MAX_PDF_BYTES,
    PreparedSignature,
    _external_signer,  # pyright: ignore[reportPrivateUsage]
    _load_certificates,  # pyright: ignore[reportPrivateUsage]
    _open_incremental,  # pyright: ignore[reportPrivateUsage]
    sha256_hex,
)
from signport_engine.pdf.policy_profile import (
    SignatureExpectation,
    check_cms_encoding,
    check_signature_dictionary,
    check_signed_attributes,
    expectation_for,
)
from signport_engine.pdf.prior_signatures import (
    PriorSignatureError,
    check_new_field,
    inspect_prior_signatures,
    verify_prior_signatures,
)
from signport_engine.policies.icp_brasil.registry import (
    MESSAGE_DIGEST_OID,
    SHA256_WITH_RSA_OID,
    SignaturePolicy,
    policy_identifier,
)

_MD = "sha256"


def _signature_dictionary(pdf: bytes, field_name: str) -> generic.DictionaryObject:
    reader = PdfFileReader(BytesIO(pdf), strict=True)
    matching = [v for n, v, _ in enumerate_sig_fields(reader, filled_status=None) if n == field_name]
    if len(matching) != 1 or matching[0] is None:
        raise ValueError("expected signature field not found exactly once")
    sig = matching[0].get_object()
    if not isinstance(sig, generic.DictionaryObject):
        raise ValueError("signature value is not a dictionary")
    return sig


def check_signer_certificate(cert: x509.Certificate, policy: SignaturePolicy, at: dt.datetime) -> None:
    """Local profile checks before anything is signed (plan §15 item 3, D-11): RSA key size and
    algorithm allowed by the policy, digitalSignature, not a CA, valid at the signing instant
    (DOC-ICP-15.01 2.2.2.7 leaves the rest to the application, except expiry). Trust, chain and
    revocation are validation concerns (E5/E7c), never assumed here."""
    key = rsa_public_key(cert)  # RSA 2048..4096 (Engine limits)
    allowed = dict(policy.signature_algorithms)
    if SHA256_WITH_RSA_OID not in allowed or key.key_size < allowed[SHA256_WITH_RSA_OID]:
        raise EngineError(ErrorCode.UNSUPPORTED_ALGORITHM, "Signature algorithm not allowed by the policy.")
    try:
        extensions = cert.extensions
        key_usage = extensions.get_extension_for_class(x509.KeyUsage).value
        try:
            constraints = extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound:
            constraints = None
    except (x509.ExtensionNotFound, ValueError, x509.DuplicateExtension):
        raise EngineError(
            ErrorCode.CERTIFICATE_INVALID, "Signer certificate lacks a usable Key Usage."
        ) from None
    if not key_usage.digital_signature or key_usage.key_cert_sign or key_usage.crl_sign:
        raise EngineError(
            ErrorCode.CERTIFICATE_INVALID, "Signer certificate Key Usage is not for signatures."
        )
    # E10.1 (#32): nothing is prepared for a certificate whose EKU excludes document signing
    if not document_signer_eku_compatible(cert, DOCUMENT_SIGNER_PURPOSES):
        raise EngineError(
            ErrorCode.CERTIFICATE_INVALID, "Signer certificate Extended Key Usage excludes document signing."
        )
    if constraints is not None and constraints.ca:
        raise EngineError(ErrorCode.CERTIFICATE_INVALID, "A CA certificate cannot sign documents.")
    if not cert.not_valid_before_utc <= at <= cert.not_valid_after_utc:
        raise EngineError(ErrorCode.CERTIFICATE_INVALID, "Signer certificate is expired or not yet valid.")


def assemble_cms(
    signed_attrs_der: bytes, signature: bytes, certificate_der: bytes, chain_der: tuple[bytes, ...]
) -> bytes:
    """Deterministic detached SignedData with the normative AlgorithmIdentifier encodings."""
    cert = asn1_x509.Certificate.load(certificate_der)
    info = cms.SignerInfo(
        {
            "version": "v1",
            "sid": cms.SignerIdentifier(
                {
                    "issuer_and_serial_number": cms.IssuerAndSerialNumber(
                        {"issuer": cert.issuer, "serial_number": cert.serial_number}
                    )
                }
            ),
            "digest_algorithm": algos.DigestAlgorithm({"algorithm": _MD, "parameters": None}),
            "signed_attrs": cms.CMSAttributes.load(signed_attrs_der),
            "signature_algorithm": algos.SignedDigestAlgorithm({"algorithm": "sha256_rsa"}),
            "signature": signature,
        }
    )
    certificates: list[bytes] = []
    for der in (certificate_der, *chain_der):
        if der not in certificates:
            certificates.append(der)
    signed_data = cms.SignedData(
        {
            "version": "v1",
            "digest_algorithms": [algos.DigestAlgorithm({"algorithm": _MD, "parameters": None})],
            "encap_content_info": {"content_type": "data"},
            "certificates": [asn1_x509.Certificate.load(c) for c in certificates],
            "signer_infos": [info],
        }
    )
    der = cms.ContentInfo({"content_type": "signed_data", "content": signed_data}).dump()
    check_cms_encoding(der, signed_attrs_der, signature)
    return der


async def prepare_adrb_signature(
    pdf: bytes,
    *,
    policy: SignaturePolicy,
    signing_time: dt.datetime,
    expected_document_sha256: str,
    certificate_der: bytes,
    chain_der: tuple[bytes, ...],
    field_name: str,
    digest_algorithm: str = SUPPORTED_DIGEST_ALGORITHM,
    signature_algorithm: str = SUPPORTED_SIGNATURE_ALGORITHM,
    max_pdf_bytes: int = DEFAULT_MAX_PDF_BYTES,
) -> PreparedSignature:
    require_supported_algorithms(digest_algorithm, signature_algorithm)
    if signing_time.tzinfo is None:
        raise ValueError("the signing instant must be timezone-aware")
    if len(pdf) > max_pdf_bytes:
        raise EngineError(ErrorCode.DOCUMENT_INVALID, "PDF exceeds the configured size limit.")
    document_sha256 = sha256_hex(pdf)
    if document_sha256 != expected_document_sha256:
        raise EngineError(
            ErrorCode.DOCUMENT_HASH_MISMATCH, "Stored document hash differs from the expected one."
        )
    crypto_cert, signer_cert, chain = _load_certificates(certificate_der, chain_der)
    check_signer_certificate(crypto_cert, policy, signing_time)
    expectation = expectation_for(policy)
    # E6a pre-conditions, unchanged (prior signatures intact; DocMDP/FieldMDP/Lock allow a new field)
    try:
        before = inspect_prior_signatures(pdf)
        check_new_field(before, field_name)
    except PriorSignatureError as exc:
        raise EngineError(ErrorCode.DOCUMENT_INVALID, f"Cannot add a signature: {exc}.") from None
    modulus_bytes = (rsa_public_key(crypto_cert).key_size + 7) // 8
    ext_signer = _external_signer(signer_cert, chain, signature_value=modulus_bytes)
    attr_settings = PdfCMSSignedAttributes(
        cades_signed_attrs=CAdESSignedAttrSpec(signature_policy_identifier=policy_identifier(policy))
    )
    # Reservation: the CMS is deterministic, so a dry run with zero digests has the final size;
    # the same 50% margin as pyHanko's estimate is kept (hex doubles the size).
    dummy = await ext_signer.signed_attrs(bytes(32), _MD, attr_settings=attr_settings, use_pades=True)
    test_len = 2 * len(assemble_cms(dummy.dump(), bytes(modulus_bytes), certificate_der, chain_der))
    bytes_reserved = test_len + 2 * (test_len // 4)

    writer = _open_incremental(pdf)
    if writer.prev.strict and writer.prev.xrefs.hybrid_xrefs_present:  # as PdfSigner refuses
        raise EngineError(ErrorCode.DOCUMENT_INVALID, "PDF with hybrid cross-references is not supported.")
    try:
        cms_writer = cms_embedder.PdfCMSEmbedder().write_cms(field_name=field_name, writer=writer)
        next(cms_writer)  # a NEW field (check_new_field guaranteed the name is free)
        sig_obj = SignatureObject(
            timestamp=signing_time, subfilter=SigSeedSubFilter.PBAD_PADES, bytes_reserved=bytes_reserved
        )
        sig_obj[generic.pdf_name("/Filter")] = generic.pdf_name(expectation.filter)
        if sig_obj.get("/SubFilter") != expectation.subfilter:
            raise EngineError(ErrorCode.INTERNAL_ERROR, "pyHanko /SubFilter differs from the policy.")
        cms_writer.send(cms_embedder.SigObjSetup(sig_placeholder=sig_obj))
        prep_digest, output = cast(
            tuple[PreparedByteRangeDigest, BytesIO],
            cms_writer.send(cms_embedder.SigIOSetup(md_algorithm=_MD, in_place=False)),
        )
    except (PdfError, ValueError, KeyError, TypeError, AssertionError):  # untrusted structure
        raise EngineError(ErrorCode.DOCUMENT_INVALID, "PDF could not be prepared for signing.") from None
    signed_attrs = await ext_signer.signed_attrs(
        prep_digest.document_digest, _MD, attr_settings=attr_settings, use_pades=True
    )
    signed_attrs_der = signed_attrs.dump()
    output.seek(0)
    prepared_pdf = output.read()
    try:
        check_signed_attributes(signed_attrs_der, expectation)
        check_signature_dictionary(_signature_dictionary(prepared_pdf, field_name), expectation)
    except (ValueError, PdfError):
        raise EngineError(ErrorCode.INTERNAL_ERROR, "Prepared signature does not match the policy.") from None
    # E6 post-conditions, unchanged
    try:
        verify_prior_signatures(prepared_pdf, new_field_name=field_name, before=before, original=pdf)
    except PriorSignatureError as exc:
        raise EngineError(ErrorCode.DOCUMENT_INVALID, f"Cannot add a signature: {exc}.") from None
    return PreparedSignature(
        field_name=field_name,
        document_sha256=document_sha256,
        prepared_pdf=prepared_pdf,
        prepared_pdf_sha256=sha256_hex(prepared_pdf),
        byte_range_digest=prep_digest.document_digest,
        reserved_region_start=prep_digest.reserved_region_start,
        reserved_region_end=prep_digest.reserved_region_end,
        signed_attrs_der=signed_attrs_der,
        certificate_der=certificate_der,
        chain_der=chain_der,
        certificate_sha256=sha256_hex(certificate_der),
    )


async def complete_adrb_signature(
    prepared: PreparedSignature,
    *,
    expectation: SignatureExpectation,
    signature: bytes,
    signature_algorithm: str,
    certificate_sha256: str,
    digest_algorithm: str = SUPPORTED_DIGEST_ALGORITHM,
) -> bytes:
    """Verify ``signature`` and return the signed PDF. Never regenerates signed attributes."""
    require_supported_algorithms(digest_algorithm, signature_algorithm)
    if certificate_sha256 != prepared.certificate_sha256:
        raise EngineError(
            ErrorCode.CERTIFICATE_MISMATCH, "Certificate differs from the one bound to the preparation."
        )
    if sha256_hex(prepared.prepared_pdf) != prepared.prepared_pdf_sha256:
        raise EngineError(ErrorCode.INTERNAL_ERROR, "Prepared document integrity check failed.")
    crypto_cert, _, _ = _load_certificates(prepared.certificate_der, prepared.chain_der)
    verify_raw_rsa_signature(crypto_cert, prepared.signed_attrs_der, signature)
    try:
        check_signed_attributes(prepared.signed_attrs_der, expectation)
    except ValueError:
        raise EngineError(
            ErrorCode.INTERNAL_ERROR, "Frozen signed attributes do not match the policy."
        ) from None
    attrs = cms.CMSAttributes.load(prepared.signed_attrs_der)
    digests = [a["values"][0].native for a in attrs if a["type"].dotted == MESSAGE_DIGEST_OID]
    if digests != [prepared.byte_range_digest]:
        raise EngineError(
            ErrorCode.INTERNAL_ERROR, "Signed attributes are not bound to the prepared ByteRange."
        )
    try:
        cms_der = assemble_cms(
            prepared.signed_attrs_der, signature, prepared.certificate_der, prepared.chain_der
        )
    except ValueError:
        raise EngineError(ErrorCode.INTERNAL_ERROR, "CMS assembly changed a frozen value.") from None
    if 2 * len(cms_der) > prepared.reserved_hex_capacity:
        raise EngineError(
            ErrorCode.CMS_RESERVATION_EXCEEDED, "CMS does not fit the reserved space; prepare again."
        )
    output = BytesIO(prepared.prepared_pdf)
    prep_digest = PreparedByteRangeDigest(
        document_digest=prepared.byte_range_digest,
        reserved_region_start=prepared.reserved_region_start,
        reserved_region_end=prepared.reserved_region_end,
    )
    await PdfTBSDocument.async_finish_signing(output, prep_digest, cms.ContentInfo.load(cms_der))
    return output.getvalue()
