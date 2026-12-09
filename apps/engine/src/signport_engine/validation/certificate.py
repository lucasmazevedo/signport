# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificate path assessment (E5a): chain, validity period, revocation and key usage.

The library verdict (pyhanko-certvalidator, strict policy, explicit trust) is authoritative.
Own checks only add explanation and can only keep or downgrade it (D2):
- a dimension is ``passed`` only if the library validated the path AND the own checks agree;
- whatever the own checks say, a library rejection never ends as ``valid``.
"""

import datetime as dt
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum

from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding
from pyhanko_certvalidator import CertificateValidator
from pyhanko_certvalidator import errors as cv_errors

from signport_engine.eku import document_signer_eku_compatible
from signport_engine.errors import EngineError, ErrorCode
from signport_engine.network.fetchers import GuardedFetchers
from signport_engine.validation import checks as C
from signport_engine.validation.checks import Check, Decision, decide
from signport_engine.validation.context import build_validation_context
from signport_engine.validation.evidence import PathEvidence, Status, classify_path
from signport_engine.validation.policy import EvidenceLimits, RevocationEvidence, ValidationProfile
from signport_engine.validation.trust import TrustStore

DIMENSIONS = ("chain", "validity_period", "revocation", "key_usage")


class LibraryOutcome(StrEnum):
    OK = "ok"
    REVOKED = "revoked"
    INSUFFICIENT_REVINFO = "insufficient_revinfo"  # includes stale revocation information
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    WEAK_ALGORITHM = "weak_algorithm"
    NO_PATH = "no_path"
    PATH_INVALID = "path_invalid"
    KEY_USAGE = "key_usage"  # the path validated; the usage check failed


class ValidationExecutionError(Exception):
    """The validation could not be executed (not a verdict). Maps to report status ``failed``."""


@dataclass(frozen=True)
class CertificateAssessment:
    certificate_sha256: str
    checks: Mapping[str, Check]
    decision: Decision
    library: LibraryOutcome
    evidence: PathEvidence = field(repr=False)
    # SHA-256 of the trust anchor of the path the LIBRARY validated (E7c.1: policy anchors);
    # None when no path was validated, so an anchor is never taken from an own explanation path.
    anchor_sha256: str | None = None


def _classify_exception(exc: Exception) -> LibraryOutcome:
    # Order matters: RevokedError, StaleRevinfoError, ExpiredError... are PathValidationErrors.
    if isinstance(exc, cv_errors.RevokedError):
        return LibraryOutcome.REVOKED
    if isinstance(exc, cv_errors.InsufficientRevinfoError):
        return LibraryOutcome.INSUFFICIENT_REVINFO
    if isinstance(exc, cv_errors.ExpiredError):
        return LibraryOutcome.EXPIRED
    if isinstance(exc, cv_errors.NotYetValidError):
        return LibraryOutcome.NOT_YET_VALID
    if isinstance(exc, cv_errors.DisallowedAlgorithmError):
        return LibraryOutcome.WEAK_ALGORITHM
    if isinstance(exc, cv_errors.PathBuildingError):
        return LibraryOutcome.NO_PATH
    if isinstance(exc, cv_errors.ValidationError | cv_errors.PathError):
        return LibraryOutcome.PATH_INVALID
    raise ValidationExecutionError(type(exc).__name__) from exc


def _load(der: bytes, limits: EvidenceLimits) -> x509.Certificate:
    if len(der) > limits.max_certificate_bytes:
        raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "Certificate too large.")
    try:
        return x509.load_der_x509_certificate(der)
    except (ValueError, x509.InvalidVersion):  # InvalidVersion is not a ValueError (E10.4)
        raise EngineError(ErrorCode.CERTIFICATE_INVALID, "Certificate is not valid DER.") from None


def require_decodable(der: bytes) -> None:
    """E10.4 (found by property testing): ``cryptography`` parses lazily while the PKIX library
    (certvalidator, asn1crypto) decodes every field. A CLIENT-SUPPLIED certificate (certificate
    route) that either cannot read is malformed input (CERTIFICATE_INVALID, 422), never
    "validation could not run" (SERVICE_UNAVAILABLE). Certificates embedded in a PDF keep the
    E5/E6 semantics: they are judged per signature inside the report."""
    try:
        x509.load_der_x509_certificate(der)
        _ = asn1_x509.Certificate.load(der).native
    except (ValueError, TypeError, UnicodeDecodeError, OverflowError, x509.InvalidVersion):
        raise EngineError(ErrorCode.CERTIFICATE_INVALID, "Certificate is not valid DER.") from None


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(Encoding.DER)


def build_path(
    leaf: x509.Certificate, pool: Sequence[x509.Certificate], trust: TrustStore, max_length: int
) -> tuple[list[x509.Certificate], bool]:
    """Own path builder used ONLY to select certificates for explanation (evidence, validity)
    when the library could not return a path. Returns (path, reaches_anchor)."""
    anchors = [x509.load_der_x509_certificate(a.der) for a in trust.anchors]
    path = [leaf]
    while len(path) <= max_length:
        current = path[-1]
        if trust.contains(_der(current)):
            return path, True
        candidates = [c for c in anchors + list(pool) if c.subject == current.issuer and c not in path]
        issuer = None
        for candidate in candidates:
            try:
                current.verify_directly_issued_by(candidate)
            except (ValueError, TypeError, InvalidSignature):
                continue
            issuer = candidate
            break
        if issuer is None:
            return path, False
        path.append(issuer)
    return path, False


def _validity(path: Sequence[x509.Certificate], complete: bool, t: dt.datetime) -> Check:
    for cert in path:
        if t < cert.not_valid_before_utc:
            return Check.failed(C.CERT_NOT_YET_VALID)
        if t > cert.not_valid_after_utc:
            return Check.failed(C.CERT_EXPIRED)
    return Check.passed() if complete else Check.indeterminate(C.VALIDITY_NOT_EVALUATED)


def _key_usage(leaf: x509.Certificate, profile: ValidationProfile) -> Check:
    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return Check.failed(C.KEY_USAGE_INVALID)
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        return Check.failed(C.KEY_USAGE_INVALID)  # malformed extensions: never usable
    flags = {
        "digital_signature": ku.digital_signature,
        "non_repudiation": ku.content_commitment,
        "key_encipherment": ku.key_encipherment,
        "data_encipherment": ku.data_encipherment,
        "key_agreement": ku.key_agreement,
        "key_cert_sign": ku.key_cert_sign,
        "crl_sign": ku.crl_sign,
    }
    if not all(flags.get(name, False) for name in profile.key_usage):
        return Check.failed(C.KEY_USAGE_INVALID)
    if any(flags.get(name, False) for name in profile.forbidden_key_usage):
        return Check.failed(C.KEY_USAGE_FORBIDDEN)
    if profile.extended_key_usage:
        try:
            eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        except x509.ExtensionNotFound:
            return Check.failed(C.EXTENDED_KEY_USAGE_INVALID)
        if not {x509.ObjectIdentifier(o) for o in profile.extended_key_usage} <= set(eku):
            return Check.failed(C.EXTENDED_KEY_USAGE_INVALID)
    if profile.document_signer_purposes and not document_signer_eku_compatible(
        leaf, profile.document_signer_purposes
    ):
        return Check.failed(C.EXTENDED_KEY_USAGE_INVALID)
    return Check.passed()


def _weak_key(path: Sequence[x509.Certificate], profile: ValidationProfile) -> bool:
    return any(
        isinstance(k := c.public_key(), rsa.RSAPublicKey) and k.key_size < profile.min_rsa_bits for c in path
    )


def combine_revocation(library: LibraryOutcome, evidence: Status) -> Check:
    """Revocation dimension. A library rejection is never promoted (failed stays failed);
    the evidence classification only explains or downgrades. Invalid or merely non-current
    evidence never proves revocation; a hold is reported as such, never as permanent."""
    if evidence is Status.REVOKED:  # proven permanent revocation
        return Check.failed(C.REVOKED)
    if evidence is Status.SUSPENDED:  # proven, applicable suspension
        return Check.failed(C.CERTIFICATE_ON_HOLD)
    if library is LibraryOutcome.REVOKED:  # conclusive library rejection without proof from evidence
        return Check.failed(C.REVOCATION_REJECTED_BY_LIBRARY)
    explained = {
        Status.CONFLICT: C.REVOCATION_EVIDENCE_CONFLICT,
        Status.INVALID: C.REVOCATION_EVIDENCE_INVALID,
        Status.NOT_CURRENT: C.REVOCATION_EVIDENCE_NOT_CURRENT,
        Status.UNAVAILABLE: C.REVOCATION_SOURCE_UNAVAILABLE,
        Status.UNKNOWN: C.REVOCATION_STATUS_UNKNOWN,
    }
    if library in (LibraryOutcome.OK, LibraryOutcome.KEY_USAGE):  # the path, revocation included, validated
        return Check.passed() if evidence is Status.GOOD else Check.indeterminate(explained[evidence])
    if library is LibraryOutcome.INSUFFICIENT_REVINFO:
        return Check.indeterminate(explained.get(evidence, C.REVOCATION_CHECK_FAILED))
    return Check.indeterminate(explained.get(evidence, C.REVOCATION_NOT_EVALUATED))


def _chain(library: LibraryOutcome) -> Check:
    if library in (LibraryOutcome.OK, LibraryOutcome.KEY_USAGE):
        return Check.passed()
    return {
        LibraryOutcome.NO_PATH: Check.indeterminate(C.CHAIN_NOT_FOUND),
        LibraryOutcome.WEAK_ALGORITHM: Check.failed(C.WEAK_ALGORITHM),
        LibraryOutcome.PATH_INVALID: Check.failed(C.CHAIN_INVALID),
    }.get(library, Check.indeterminate(C.CHAIN_NOT_EVALUATED))


async def assess_certificate(
    certificate_der: bytes,
    *,
    intermediates: Sequence[bytes],
    trust: TrustStore,
    profile: ValidationProfile,
    evidence: RevocationEvidence,
    moment: dt.datetime,
    limits: EvidenceLimits | None = None,
    fetchers: GuardedFetchers | None = None,
    collected: RevocationEvidence | None = None,
) -> CertificateAssessment:
    """``evidence`` is what the client supplied (bounded by ``limits``). ``collected`` is evidence
    already fetched online (bounded by the network budget), evaluated together with it."""
    limits = limits or EvidenceLimits()
    evidence.check(limits)
    combined = evidence.merged(collected) if collected is not None else evidence
    if len(intermediates) > limits.max_certificates:
        raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "Too many certificates.")
    leaf = _load(certificate_der, limits)
    pool = [_load(d, limits) for d in intermediates]
    t = moment.astimezone(dt.UTC)
    context = build_validation_context(
        trust=trust,
        evidence=combined,
        other_certs=[asn1_x509.Certificate.load(_der(c)) for c in pool],
        moment=t,
        fetchers=fetchers,
    )
    validator = CertificateValidator(asn1_x509.Certificate.load(_der(leaf)), validation_context=context)
    library = LibraryOutcome.OK
    validated: list[x509.Certificate] | None = None
    try:
        lib_path = await validator.async_validate_path()
        root_first = list(lib_path.iter_certs(include_root=True))
        validated = [x509.load_der_x509_certificate(c.dump()) for c in reversed(root_first)]
    except Exception as exc:  # noqa: BLE001 - every library verdict is classified; unknown ones re-raise
        library = _classify_exception(exc)
    if library is LibraryOutcome.OK:
        try:
            await validator.async_validate_usage(
                set(profile.key_usage),
                set(profile.extended_key_usage) or None,
                extended_optional=not profile.extended_key_usage,
            )
        except cv_errors.InvalidCertificateError:
            library = LibraryOutcome.KEY_USAGE
    if validated is not None:
        path, complete = validated, True
    else:
        path, complete = build_path(leaf, pool, trust, profile.max_chain_length)
    if fetchers is not None:  # collection pass: also the CRLs the library did not ask for (S1)
        await fetchers.collect_crls([asn1_x509.Certificate.load(_der(c)) for c in path])
    # Supplied AND collected evidence go through exactly the same classification (E5a). With
    # ``fetchers`` this is only the collection pass, whose verdict the services discard.
    classified = classify_path(path, crls=combined.crls, ocsps=combined.ocsps, moment=t)
    chain = _chain(library)
    if _weak_key(path, profile):
        chain = Check.failed(C.WEAK_KEY)
    elif len(path) > profile.max_chain_length:
        chain = Check.failed(C.CHAIN_INVALID)
    validity = _validity(path, complete, t)
    if library is LibraryOutcome.EXPIRED and validity.status is not C.CheckStatus.FAILED:
        validity = Check.failed(C.CERT_EXPIRED)
    if library is LibraryOutcome.NOT_YET_VALID and validity.status is not C.CheckStatus.FAILED:
        validity = Check.failed(C.CERT_NOT_YET_VALID)
    key_usage = _key_usage(leaf, profile)
    if library is LibraryOutcome.KEY_USAGE and key_usage.status is C.CheckStatus.PASSED:
        key_usage = Check.failed(C.KEY_USAGE_INVALID)
    result = {
        "chain": chain,
        "validity_period": validity,
        "revocation": combine_revocation(library, classified.status),
        "key_usage": key_usage,
    }
    decision = decide(result.values())
    if decision is Decision.VALID and library is not LibraryOutcome.OK:  # never promote (D2)
        result["chain"] = Check.indeterminate(C.TRUST_CHECK_FAILED)
        decision = decide(result.values())
    return CertificateAssessment(
        certificate_sha256=hashlib.sha256(certificate_der).hexdigest(),
        checks=result,
        decision=decision,
        library=library,
        evidence=classified,
        anchor_sha256=hashlib.sha256(_der(validated[-1])).hexdigest() if validated else None,
    )
