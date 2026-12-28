# SPDX-License-Identifier: AGPL-3.0-or-later
"""Authentication of the LPA (DOC-ICP-15.03 v9.1, Annex 3: 4.4 and 7.3; ADR-0015).

The LPA is AUTHENTICATED only when every condition holds:

1. the CMS signature verifies over the exact LPA bytes (contentType id-data, messageDigest of the
   LPA, RSA PKCS#1 v1.5 over the signed attributes). It is detached DER; the only other accepted
   forms are the ITI's two of 2026-12 (``lpa_cms``): attached BER, whose embedded content must equal
   the provisioned LPA bytes, and detached with BER wrappers. Both are reduced to detached DER before
   any of this runs, and the signed attributes must be DER in every form;
2. the signer is the ITI: CNPJ in the ICP-Brasil otherName 2.16.76.1.3.3 (never Subject/CN/OU);
3. the certificate fits the role: ICP-Brasil legal-person certificate (otherNames 2.16.76.1.3.3
   and 2.16.76.1.3.4), signature certificate policy (A1 to A4 arcs), digitalSignature, and no EKU
   that excludes signing (EKU, when present, must allow clientAuth, emailProtection or any);
4. a PKIX path to an anchor allowed for the LPA, inside the explicit E5 trust store (no system
   roots; the certificates embedded in the CMS or provisioned are only path candidates);
5. strict revocation at the current time from provisioned evidence (no implicit fetching);
6. the current time is not after ``nextUpdate``;
7. the parsed content is the signed content (same bytes object, hashed and parsed).

Plus one coherence rule (E7B1-R01), the Engine's **freshness horizon**: ``nextUpdate`` is at most
90 days after the current time and, when the signature declares a ``signingTime``, that time is not
in the future and precedes ``nextUpdate``. Incoherent dates are refused, never repaired. The horizon
is an internal bound [D] on how far ahead of the verification instant the end of the LPA's life may
lie. It is NOT a check of the maximum republication interval of DOC-ICP-15.03 Annex 3, 4.3 ("updated
at most every 90 days"): that interval binds the AC Raiz, the LPA carries no issue date from which a
verifier could measure it, and the CMS ``signingTime`` is not one (the ITI signs ahead of the cycle:
official LPA_PAdES signed 2026-09-15 for the cycle 2026-10-03 .. 2027-01-01; signed 2026-12-15 for
the cycle 2027-01-01 .. 2027-04-01). Acceptance inside the horizon therefore says that the LPA is
fresh enough to use now, not that its publication complied with 4.3. Revised in E8 (B-01, decision
A, 08/12/2026): the former "``signingTime`` at most 90 days before ``nextUpdate``" was removed.
See docs/architecture/notes/P2-D7-lpa-temporal-semantics.md.

The expected signer identity (CNPJ) and the allowed anchors come from ``current_basis()``: they
are constants of the build, never parameters or configuration (E7B1-R04).

Role of the signer certificate (E7B1-R04, conservative policy while no specific normative text
exists for the LPA signer; DOC-ICP-04 v8.3 7.1.2.4 f gives the profile of signature certificates):
- a CA certificate (``cA`` TRUE, keyCertSign or cRLSign) is never an LPA signer;
- an absent EKU does not refuse;
- a present EKU must include clientAuth, emailProtection or anyExtendedKeyUsage (incompatible
  otherwise);
- an EKU that cannot be read unambiguously (duplicated, malformed, empty) is never presumed
  compatible.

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
from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

from signport_engine.policies.icp_brasil.basis import ITI_CNPJ, LPA_SIGNER_ANCHORS, current_basis
from signport_engine.policies.icp_brasil.bundle import PolicyBundle
from signport_engine.policies.icp_brasil.lpa_cms import (
    AttachedCmsError,
    detach_attached_cms,
    has_indefinite_wrapper,
    normalize_detached_cms,
    require_canonical_attributes,
    require_definite_lengths,
)
from signport_engine.validation.certificate import (
    LibraryOutcome,
    ValidationExecutionError,
    assess_certificate,
)
from signport_engine.validation.checks import Decision
from signport_engine.validation.policy import RevocationEvidence, ValidationProfile
from signport_engine.validation.trust import TrustStore

__all__ = ["ITI_CNPJ", "LPA_SIGNER_ANCHORS", "LpaAuthentication", "LpaStatus", "authenticate_lpa"]

MAX_LPA_CYCLE = dt.timedelta(days=90)  # the freshness horizon [D], not the 4.3 republication interval
CNPJ_OID = "2.16.76.1.3.3"
PJ_RESPONSIBLE_OID = "2.16.76.1.3.4"
_SIGNATURE_POLICY_ARCS = tuple(f"2.16.76.1.2.{n}." for n in (1, 2, 3, 4))  # A1..A4 (DOC-ICP-04 Tab. 3)
_ALLOWED_EKU = frozenset(
    {
        ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string,
        ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string,
        ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE.dotted_string,
    }
)
_EKU_OID = "2.5.29.37"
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
    signed_at: dt.datetime | None = None  # signingTime declared in the detached signature, if any

    @property
    def authenticated(self) -> bool:
        return self.status is LpaStatus.AUTHENTICATED


class _Refused(Exception):
    def __init__(self, status: LpaStatus, reason: str) -> None:
        super().__init__(reason)
        self.status, self.reason = status, reason


def _fail(reason: str) -> _Refused:
    return _Refused(LpaStatus.FAILED, reason)


def _attribute(attrs: cms.CMSAttributes, name: str, *, optional: bool = False) -> object:
    found = [a for a in attrs if a["type"].native == name]
    if optional and not found:
        return None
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


def _is_attached(signature_der: bytes) -> bool:
    """True when the signature embeds its content. Only decides the route: a structure that cannot be
    read here takes the detached route and is refused there, exactly as before."""
    try:
        info = cms.ContentInfo.load(signature_der, strict=True)
        signed = cast(cms.SignedData, info["content"])
        encap = cast(cms.EncapsulatedContentInfo, signed["encap_content_info"])
        return info["content_type"].native == "signed_data" and encap["content"].native is not None
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def _verify_cms(lpa_der: bytes, signature_der: bytes) -> tuple[bytes, list[bytes], dt.datetime | None]:
    """Conditions 1 and 7. The ITI's two BER representations (2026-12) are first reduced, by the
    bounded reader of ``lpa_cms``, to the detached DER form that is verified below; embedded content
    is compared byte for byte with the provisioned LPA before that."""
    try:
        if _is_attached(signature_der):
            signature_der = detach_attached_cms(lpa_der, signature_der)
        elif has_indefinite_wrapper(signature_der):
            signature_der = normalize_detached_cms(signature_der)
        require_definite_lengths(signature_der)
    except AttachedCmsError as error:
        raise _fail(error.reason) from None
    except Exception:  # noqa: BLE001 - a defect of the reader is a refusal, never an acceptance
        raise _fail("LPA_SIGNATURE_MALFORMED") from None
    return _verify_detached(lpa_der, signature_der)


def _verify_detached(lpa_der: bytes, signature_der: bytes) -> tuple[bytes, list[bytes], dt.datetime | None]:
    """Returns the signer certificate DER, the other embedded certificates and the declared
    signingTime (None when absent)."""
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
        signed_at = _attribute(attrs, "signing_time", optional=True)
        if signed_at is not None and (not isinstance(signed_at, dt.datetime) or signed_at.tzinfo is None):
            raise _fail("LPA_SIGNATURE_ATTRIBUTES_INVALID")
        signer = _signer(signed_data, info)
        signed_attrs_der = attrs.untag().dump()
        # RFC 5652, 5.3: DER. The library re-encodes the attributes it knows; the walk covers the others.
        if cms.CMSAttributes.load(signed_attrs_der, strict=True).dump(force=True) != signed_attrs_der:
            raise _fail("LPA_SIGNATURE_ATTRIBUTES_INVALID")
        try:
            require_canonical_attributes(signed_attrs_der)
        except AttachedCmsError:
            raise _fail("LPA_SIGNATURE_ATTRIBUTES_INVALID") from None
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
    return signer_der, others, signed_at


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


def _eku_purposes(signer_der: bytes) -> frozenset[str] | None:
    """The EKU purposes read independently of ``cryptography`` (None when the extension is absent).
    Duplicated, malformed or empty EKU extensions are ambiguous: never presumed compatible."""
    try:
        cert = asn1_x509.Certificate.load(signer_der, strict=True)
        extensions = cert["tbs_certificate"]["extensions"]
        found = [e for e in extensions if e["extn_id"].dotted == _EKU_OID] if extensions else []
        if not found:
            return None
        if len(found) != 1:
            raise _fail("LPA_SIGNER_EKU_AMBIGUOUS")
        raw = cast(bytes, found[0]["extn_value"].contents)
        syntax = asn1_x509.ExtKeyUsageSyntax.load(raw, strict=True)
        purposes = [p.dotted for p in syntax]
    except _Refused:
        raise
    except (ValueError, TypeError, KeyError):
        raise _fail("LPA_SIGNER_EKU_AMBIGUOUS") from None
    if not purposes:
        raise _fail("LPA_SIGNER_EKU_AMBIGUOUS")
    return frozenset(purposes)


def _check_identity_and_role(signer_der: bytes, expected_cnpj: str) -> None:
    """Conditions 2 and 3."""
    eku = _eku_purposes(signer_der)
    try:
        cert = x509.load_der_x509_certificate(signer_der)
        extensions = cert.extensions  # parses every extension: malformed or duplicated ones raise
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        raise _fail("LPA_SIGNER_CERTIFICATE_MALFORMED") from None
    try:
        san = extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise _fail("LPA_SIGNER_IDENTITY_MISMATCH") from None
    others = san.get_values_for_type(x509.OtherName)
    cnpjs = [_other_name_text(o.value) for o in others if o.type_id.dotted_string == CNPJ_OID]
    if len(cnpjs) != 1 or cnpjs[0] is None or not hmac.compare_digest(cnpjs[0], expected_cnpj):
        raise _fail("LPA_SIGNER_IDENTITY_MISMATCH")
    if sum(1 for o in others if o.type_id.dotted_string == PJ_RESPONSIBLE_OID) != 1:
        raise _fail("LPA_SIGNER_NOT_LEGAL_PERSON")
    try:
        constraints = extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        constraints = None
    try:
        policies = extensions.get_extension_for_class(x509.CertificatePolicies).value
        key_usage = extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise _fail("LPA_SIGNER_ROLE_INVALID") from None
    if (constraints is not None and constraints.ca) or key_usage.key_cert_sign or key_usage.crl_sign:
        raise _fail("LPA_SIGNER_IS_CA")
    oids = [p.policy_identifier.dotted_string for p in policies]
    if not any(o.startswith(_SIGNATURE_POLICY_ARCS) for o in oids):
        raise _fail("LPA_SIGNER_ROLE_INVALID")
    if not key_usage.digital_signature:
        raise _fail("LPA_SIGNER_ROLE_INVALID")
    if eku is not None and not eku & _ALLOWED_EKU:
        raise _fail("LPA_SIGNER_EKU_INCOMPATIBLE")


def _dates_incoherent(next_update: dt.datetime, signed_at: dt.datetime | None, now: dt.datetime) -> bool:
    if next_update - now > MAX_LPA_CYCLE:
        return True
    if signed_at is None:
        return False
    return signed_at > now or signed_at >= next_update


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
) -> LpaAuthentication:
    """Never raises for a verdict; ``ValidationExecutionError`` only when nothing could run.
    The expected identity and anchors are the build's (``current_basis()``), never arguments."""
    if now.tzinfo is None:
        raise ValueError("the instant must be timezone-aware")
    basis = current_basis()
    lpa = bundle.lpa
    signer_sha: str | None = None
    signed_at: dt.datetime | None = None

    def result(status: LpaStatus, reason: str) -> LpaAuthentication:
        return LpaAuthentication(status, reason, lpa.sha256, lpa.next_update, signer_sha, now, signed_at)

    if not hmac.compare_digest(hashlib.sha256(bundle.lpa_der).hexdigest(), lpa.sha256):
        return result(LpaStatus.FAILED, "LPA_CONTENT_MISMATCH")  # condition 7 (defensive)
    try:
        signer_der, others, signed_at = _verify_cms(bundle.lpa_der, bundle.lpa_signature)
        signer_sha = hashlib.sha256(signer_der).hexdigest()
        _check_identity_and_role(signer_der, basis.lpa_signer_cnpj)
    except _Refused as refused:
        return result(refused.status, refused.reason)
    if now > lpa.next_update:
        return result(LpaStatus.FAILED, "LPA_EXPIRED")  # condition 6: no tolerance, whatever the signer
    if _dates_incoherent(lpa.next_update, signed_at, now):
        return result(LpaStatus.FAILED, "LPA_DATES_INCOHERENT")
    restricted = _restricted(trust, basis.lpa_signer_anchors)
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


# E7B-REV-07: pyhanko-certvalidator's default ValidationContext tolerance (the Engine never sets
# another one); every library comparison of the validation instant may be shifted by it.
LIBRARY_TIME_TOLERANCE = dt.timedelta(seconds=1)


def _utc(value: object) -> dt.datetime:
    if not isinstance(value, dt.datetime) or value.tzinfo is None:
        raise ValueError("not an aware instant")
    return value.astimezone(dt.UTC)


def _certificate_instants(cert: asn1_x509.Certificate) -> list[dt.datetime]:
    return [_utc(cert.not_valid_before), _utc(cert.not_valid_after)]


def _evidence_instants(bundle: PolicyBundle, trust: TrustStore) -> list[dt.datetime]:
    """Every instant of the normative inputs against which the evaluation instant is compared:
    validity of every certificate that may enter the LPA signer's path (bundle, LPA signature,
    OCSP responses, anchors) and every date of the revocation evidence (thisUpdate, nextUpdate,
    revocation and invalidity dates, producedAt). Over-inclusion only makes the horizon earlier."""
    instants: list[dt.datetime] = []
    certs = [asn1_x509.Certificate.load(d) for d in (*bundle.certificates, *(a.der for a in trust.anchors))]
    signed_data = cast(cms.SignedData, cms.ContentInfo.load(bundle.lpa_signature)["content"])
    for choice in signed_data["certificates"] or []:
        if choice.name == "certificate":
            certs.append(cast(asn1_x509.Certificate, choice.chosen))
    for der in bundle.crls:
        tbs = asn1_crl.CertificateList.load(der)["tbs_cert_list"]
        instants.append(_utc(tbs["this_update"].native))
        if tbs["next_update"].native is not None:
            instants.append(_utc(tbs["next_update"].native))
        for entry in tbs["revoked_certificates"] or []:
            instants.append(_utc(entry["revocation_date"].native))
            for ext in entry["crl_entry_extensions"] or []:
                if ext["extn_id"].native == "invalidity_date":
                    instants.append(_utc(ext["extn_value"].native))
    for der in bundle.ocsps:
        response = asn1_ocsp.OCSPResponse.load(der)
        if response["response_status"].native != "successful":
            continue  # never used by the library nor by the classification
        basic = response.basic_ocsp_response
        data = basic["tbs_response_data"]
        instants.append(_utc(data["produced_at"].native))
        for single in data["responses"]:
            instants.append(_utc(single["this_update"].native))
            if single["next_update"].native is not None:
                instants.append(_utc(single["next_update"].native))
            status = single["cert_status"]
            if status.name == "revoked":
                instants.append(_utc(status.chosen["revocation_time"].native))
        certs.extend(basic["certs"] or [])
    for cert in certs:
        instants.extend(_certificate_instants(cert))
    return instants


def stability_horizon(
    bundle: PolicyBundle, trust: TrustStore, *, signed_at: dt.datetime | None, at: dt.datetime
) -> dt.datetime:
    """E7B-REV-07: the earliest instant >= ``at`` at which any temporal predicate of the normative
    evaluation (``authenticate_lpa`` and ``policy_status``) may change its value.

    Every such predicate compares the evaluation instant with a constant taken from the inputs:
    the LPA (``nextUpdate``, ``signingTime``, the 90-day freshness horizon, each entry's period and
    revocation; compared by the Engine only, exactly), the certificates and the revocation
    evidence (``_evidence_instants``; compared by the Engine exactly and by the library shifted by
    ``LIBRARY_TIME_TOLERANCE``, so the three instants are boundaries). Between ``at`` and the returned
    instant (exclusive) none of them is crossed, so a context that was available at ``at`` is
    still available at every instant of ``[at, horizon)``. Inputs that cannot be read fail
    closed (``at``: nothing is inside the window). This bounds TIME only; it is not a PKIX
    evaluation, and the normative state itself is fixed by the maintenance lock."""
    lpa = bundle.lpa
    try:  # compared by the library (shifted by its tolerance) AND by the Engine's classification
        evidence = _evidence_instants(bundle, trust)
    except (ValueError, TypeError, KeyError, AttributeError):
        return at
    # compared only by the Engine, exactly (no tolerance): LPA and policy entry instants
    constants = [lpa.next_update, lpa.next_update - MAX_LPA_CYCLE]
    if signed_at is not None:
        constants.append(signed_at)
    for entry in lpa.entries:
        constants.extend(c for c in (entry.not_before, entry.not_after, entry.revoked_at) if c is not None)
    for c in evidence:
        constants += (c - LIBRARY_TIME_TOLERANCE, c, c + LIBRARY_TIME_TOLERANCE)
    return min((c for c in constants if c >= at), default=lpa.next_update)
