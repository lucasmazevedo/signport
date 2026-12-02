# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authentication of the LPA (DOC-ICP-15.03 v9.1, Annex 3: 4.4 and 7.3; ADR-0015).

The LPA is AUTHENTICATED only when every condition holds:

1. the detached CMS signature verifies over the exact LPA bytes (contentType id-data,
   messageDigest of the LPA, RSA PKCS#1 v1.5 over the signed attributes);
2. the signer is the ITI: CNPJ in the ICP-Brasil otherName 2.16.76.1.3.3 (never Subject/CN/OU);
3. the certificate fits the role: ICP-Brasil legal-person certificate (otherNames 2.16.76.1.3.3
   and 2.16.76.1.3.4), signature certificate policy (A1 to A4 arcs), digitalSignature, and no EKU
   that excludes signing (EKU, when present, must allow clientAuth, emailProtection or any);
4. a PKIX path to an anchor allowed for the LPA, inside the explicit E5 trust store (no system
   roots; the certificates embedded in the CMS or provisioned are only path candidates);
5. strict revocation at the current time from provisioned evidence (no implicit fetching);
6. the current time is not after ``nextUpdate``;
7. the parsed content is the signed content (same bytes object, hashed and parsed).

A mathematically valid signature alone authenticates nothing.
"""

import datetime as dt
import hashlib
import hmac
from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from asn1crypto import algos, cms
from asn1crypto import core as asn1_core
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from signport_engine.policies.icp_brasil.bundle import PolicyBundle
from signport_engine.policies.icp_brasil.registry import ROOT_V5, ROOT_V12
from signport_engine.validation.certificate import (
    LibraryOutcome,
    ValidationExecutionError,
    assess_certificate,
)
from signport_engine.validation.checks import Decision
from signport_engine.validation.policy import RevocationEvidence, ValidationProfile
from signport_engine.validation.trust import TrustStore

# ITI CNPJ: otherName 2.16.76.1.3.3 of the official LPA signer, corroborated by the ITI's own
# page "Licitações e Contratos" (PNCP link). See sources.json, plan §21.3.
ITI_CNPJ = "04039532000193"
LPA_SIGNER_ANCHORS: tuple[str, ...] = (ROOT_V5, ROOT_V12)
CNPJ_OID = "2.16.76.1.3.3"
PJ_RESPONSIBLE_OID = "2.16.76.1.3.4"
_SIGNATURE_POLICY_ARCS = tuple(f"2.16.76.1.2.{n}." for n in (1, 2, 3, 4))  # A1..A4 (DOC-ICP-04 Tab. 3)
_ALLOWED_EKU = frozenset(
    {
        ExtendedKeyUsageOID.CLIENT_AUTH,
        ExtendedKeyUsageOID.EMAIL_PROTECTION,
        ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE,
    }
)
_DIGESTS: dict[str, type[hashes.HashAlgorithm]] = {"sha256": hashes.SHA256, "sha512": hashes.SHA512}
_DIMENSIONS = ("revocation", "validity_period", "key_usage", "chain")
_CAUSE = {
    LibraryOutcome.NO_PATH: "chain",
    LibraryOutcome.PATH_INVALID: "chain",
    LibraryOutcome.WEAK_ALGORITHM: "chain",
    LibraryOutcome.REVOKED: "revocation",
    LibraryOutcome.INSUFFICIENT_REVINFO: "revocation",
    LibraryOutcome.EXPIRED: "validity_period",
    LibraryOutcome.NOT_YET_VALID: "validity_period",
    LibraryOutcome.KEY_USAGE: "key_usage",
}
_SIG_ALGS = {"sha256_rsa": "sha256", "sha512_rsa": "sha512", "rsassa_pkcs1v15": None}

LPA_SIGNER_PROFILE = ValidationProfile(
    name="icp-brasil-lpa-signer",
    key_usage=frozenset({"digital_signature"}),
    forbidden_key_usage=frozenset({"key_cert_sign", "crl_sign"}),
    extended_key_usage=frozenset(),  # EKU restrictions are checked explicitly (condition 3)
    min_rsa_bits=2048,
    max_chain_length=6,
)


class LpaStatus(StrEnum):
    AUTHENTICATED = "authenticated"
    FAILED = "failed"  # proven not acceptable
    INDETERMINATE = "indeterminate"  # could not be established (e.g. revocation unknown)


@dataclass(frozen=True, slots=True)
class LpaAuthentication:
    status: LpaStatus
    reason: str  # stable machine-readable code
    lpa_sha256: str
    next_update: dt.datetime
    signer_certificate_sha256: str | None
    checked_at: dt.datetime

    @property
    def authenticated(self) -> bool:
        return self.status is LpaStatus.AUTHENTICATED


class _Refused(Exception):
    def __init__(self, status: LpaStatus, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


def _fail(reason: str) -> _Refused:
    return _Refused(LpaStatus.FAILED, reason)


def _attribute(attrs: cms.CMSAttributes, name: str) -> object:
    found = [a for a in attrs if a["type"].native == name]
    if len(found) != 1 or len(found[0]["values"]) != 1:
        raise _fail("LPA_SIGNATURE_ATTRIBUTES_INVALID")
    return found[0]["values"][0].native


def _signer(signed_data: cms.SignedData, info: cms.SignerInfo) -> asn1_x509.Certificate:
    certs = [
        cast(asn1_x509.Certificate, c.chosen) for c in signed_data["certificates"] if c.name == "certificate"
    ]
    sid = cast(cms.SignerIdentifier, info["sid"])
    matches: list[asn1_x509.Certificate] = []
    for cert in certs:
        if sid.name == "issuer_and_serial_number":
            if (
                cert.issuer == sid.chosen["issuer"]
                and cert.serial_number == sid.chosen["serial_number"].native
            ):
                matches.append(cert)
        elif cert.key_identifier == sid.chosen.native:
            matches.append(cert)
    distinct = {m.dump(): m for m in matches}  # the same certificate embedded twice is not ambiguous
    if len(distinct) != 1:
        raise _fail("LPA_SIGNER_NOT_IDENTIFIED")
    return next(iter(distinct.values()))


def _verify_cms(lpa_der: bytes, signature_der: bytes) -> tuple[bytes, list[bytes]]:
    """Condition 1 and 7. Returns the signer certificate DER and the other embedded certificates."""
    try:
        content_info = cms.ContentInfo.load(signature_der, strict=True)
        if content_info["content_type"].native != "signed_data":
            raise _fail("LPA_SIGNATURE_MALFORMED")
        signed_data = cast(cms.SignedData, content_info["content"])
        encap = cast(cms.EncapsulatedContentInfo, signed_data["encap_content_info"])
        if encap["content_type"].native != "data" or encap["content"].native is not None:
            raise _fail("LPA_SIGNATURE_MALFORMED")  # must be detached over the LPA file
        infos = cast(cms.SignerInfos, signed_data["signer_infos"])
        if len(infos) != 1:
            raise _fail("LPA_SIGNATURE_MALFORMED")
        info = cast(cms.SignerInfo, infos[0])
        attrs = cast(cms.CMSAttributes, info["signed_attrs"])
        if not isinstance(attrs, cms.CMSAttributes) or not len(attrs):  # pyright: ignore[reportUnnecessaryIsInstance]
            raise _fail("LPA_SIGNATURE_ATTRIBUTES_INVALID")
        digest_name = cast(str, cast(algos.DigestAlgorithm, info["digest_algorithm"])["algorithm"].native)
        sig_name = cast(
            str, cast(algos.SignedDigestAlgorithm, info["signature_algorithm"])["algorithm"].native
        )
        if digest_name not in _DIGESTS or sig_name not in _SIG_ALGS:
            raise _fail("LPA_SIGNATURE_ALGORITHM_UNSUPPORTED")
        if _SIG_ALGS[sig_name] not in (None, digest_name):
            raise _fail("LPA_SIGNATURE_ALGORITHM_UNSUPPORTED")
        if _attribute(attrs, "content_type") != "data":
            raise _fail("LPA_SIGNATURE_ATTRIBUTES_INVALID")
        digest = hashlib.new(digest_name, lpa_der).digest()
        if not hmac.compare_digest(cast(bytes, _attribute(attrs, "message_digest")), digest):
            raise _fail("LPA_CONTENT_MISMATCH")
        signer = _signer(signed_data, info)
        signed_attrs_der = attrs.untag().dump()
        signature = cast(bytes, info["signature"].native)
        signer_der = signer.dump()
        others = sorted(
            {c.chosen.dump() for c in signed_data["certificates"] if c.name == "certificate"} - {signer_der}
        )
    except _Refused:
        raise
    except (ValueError, TypeError, KeyError, AttributeError):
        raise _fail("LPA_SIGNATURE_MALFORMED") from None
    try:
        crypto = x509.load_der_x509_certificate(signer_der)
        key = crypto.public_key()
        if not isinstance(key, rsa.RSAPublicKey):
            raise _fail("LPA_SIGNATURE_ALGORITHM_UNSUPPORTED")
        key.verify(signature, signed_attrs_der, padding.PKCS1v15(), _DIGESTS[digest_name]())
    except InvalidSignature:
        raise _fail("LPA_SIGNATURE_INVALID") from None
    except ValueError:
        raise _fail("LPA_SIGNATURE_MALFORMED") from None
    return signer_der, others


def _other_name_text(raw: bytes) -> str | None:
    try:
        value = asn1_core.Asn1Value.load(raw, strict=True)
    except ValueError:
        return None
    if isinstance(value, asn1_core.OctetString):
        data = cast(bytes | None, value.native) or b""
    elif value.tag == 19 and value.class_ == 0:  # PrintableString
        data = value.contents or b""
    else:
        return None
    try:
        return data.decode("ascii")
    except UnicodeDecodeError:
        return None


def _check_identity_and_role(signer_der: bytes, expected_cnpj: str) -> None:
    """Conditions 2 and 3."""
    cert = x509.load_der_x509_certificate(signer_der)
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise _fail("LPA_SIGNER_IDENTITY_MISMATCH") from None
    others = san.get_values_for_type(x509.OtherName)
    cnpjs = [_other_name_text(o.value) for o in others if o.type_id.dotted_string == CNPJ_OID]
    if len(cnpjs) != 1 or cnpjs[0] is None or not hmac.compare_digest(cnpjs[0], expected_cnpj):
        raise _fail("LPA_SIGNER_IDENTITY_MISMATCH")
    if sum(1 for o in others if o.type_id.dotted_string == PJ_RESPONSIBLE_OID) != 1:
        raise _fail("LPA_SIGNER_NOT_LEGAL_PERSON")
    try:
        policies = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
        key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise _fail("LPA_SIGNER_ROLE_INVALID") from None
    oids = [p.policy_identifier.dotted_string for p in policies]
    if not any(o.startswith(_SIGNATURE_POLICY_ARCS) for o in oids):
        raise _fail("LPA_SIGNER_ROLE_INVALID")
    if not key_usage.digital_signature:
        raise _fail("LPA_SIGNER_ROLE_INVALID")
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return
    if not set(eku) & _ALLOWED_EKU:
        raise _fail("LPA_SIGNER_ROLE_INVALID")


def _restricted(trust: TrustStore, anchors: tuple[str, ...]) -> TrustStore | None:
    allowed = tuple(a for a in trust.anchors if a.sha256 in anchors)
    if not allowed:
        return None
    return TrustStore(trust.bundle_id, trust.version, trust.manifest_sha256, allowed)


async def authenticate_lpa(
    bundle: PolicyBundle,
    *,
    trust: TrustStore,
    now: dt.datetime,
    expected_cnpj: str = ITI_CNPJ,
    anchors: tuple[str, ...] = LPA_SIGNER_ANCHORS,
) -> LpaAuthentication:
    """Never raises for a verdict; ``ValidationExecutionError`` only when nothing could run."""
    if now.tzinfo is None:
        raise ValueError("the instant must be timezone-aware")
    lpa = bundle.lpa
    signer_sha: str | None = None

    def result(status: LpaStatus, reason: str) -> LpaAuthentication:
        return LpaAuthentication(status, reason, lpa.sha256, lpa.next_update, signer_sha, now)

    if not hmac.compare_digest(hashlib.sha256(bundle.lpa_der).hexdigest(), lpa.sha256):
        return result(LpaStatus.FAILED, "LPA_CONTENT_MISMATCH")  # condition 7 (defensive)
    try:
        signer_der, others = _verify_cms(bundle.lpa_der, bundle.lpa_signature)
        signer_sha = hashlib.sha256(signer_der).hexdigest()
        _check_identity_and_role(signer_der, expected_cnpj)
    except _Refused as refused:
        return result(refused.status, refused.reason)
    if now > lpa.next_update:
        return result(LpaStatus.FAILED, "LPA_EXPIRED")  # condition 6: no tolerance, whatever the signer
    restricted = _restricted(trust, anchors)
    if restricted is None:
        return result(LpaStatus.INDETERMINATE, "LPA_TRUST_UNAVAILABLE")
    try:
        assessment = await assess_certificate(
            signer_der,
            intermediates=(*bundle.certificates, *others),
            trust=restricted,
            profile=LPA_SIGNER_PROFILE,
            evidence=RevocationEvidence(crls=bundle.crls, ocsps=bundle.ocsps),
            moment=now,
            fetchers=None,  # never an implicit download (ADR-0015)
        )
    except ValidationExecutionError:
        return result(LpaStatus.INDETERMINATE, "LPA_SIGNER_NOT_VALIDATED")
    if assessment.decision is Decision.VALID:
        return result(LpaStatus.AUTHENTICATED, "LPA_AUTHENTICATED")
    status = LpaStatus.FAILED if assessment.decision is Decision.INVALID else LpaStatus.INDETERMINATE
    # the library outcome names the cause (several dimensions are affected by one cause)
    dimension = _CAUSE.get(assessment.library)
    if dimension is None:
        dimension = next(k for k in _DIMENSIONS if assessment.checks[k].status.value != "passed")
    return result(status, f"LPA_SIGNER_{dimension.upper()}_{status.value.upper()}")
