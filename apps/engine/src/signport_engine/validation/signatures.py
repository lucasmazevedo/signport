# SPDX-License-Identifier: AGPL-3.0-or-later
"""PDF signature assessment — E5a subset: integrity plus the certificate dimensions.

Coverage, modifications (DocMDP/FieldMDP), policy and timestamp, and the P0 report mapping
come in E5b/E6. pyHanko validates the CMS with a context from the single factory; the
signer certificate is then assessed by ``assess_certificate`` with the same trust, profile
and evidence. pyHanko's own trust verdict is a cross-check that can only downgrade.
"""

import datetime as dt
import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO
from typing import Any

from asn1crypto import x509 as asn1_x509
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import async_validate_pdf_signature
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko.sign.validation.status import SignatureCoverageLevel

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.network.fetchers import GuardedFetchers
from signport_engine.validation import checks as C
from signport_engine.validation.certificate import ValidationExecutionError, assess_certificate
from signport_engine.validation.checks import Check, Decision, decide
from signport_engine.validation.context import build_validation_context
from signport_engine.validation.policy import EvidenceLimits, RevocationEvidence, ValidationProfile
from signport_engine.validation.report import (
    COVERAGE_INCOMPLETE,
    MODIFICATIONS_NOT_EVALUATED,
    NOT_EVALUATED,
    SIGNER_CERTIFICATE_EXTERNAL,
    TIMESTAMP_NOT_EVALUATED,
)
from signport_engine.validation.trust import TrustStore

MAX_SIGNATURES = 20


@dataclass(frozen=True)
class SignatureAssessment:
    field_name: str
    signer_certificate_sha256: str | None  # None: no identifiable signer certificate (D14)
    checks: Mapping[str, Check]  # integrity, coverage, modifications, chain, validity, revocation, KU
    decision: Decision
    diagnostics: tuple[str, ...] = ()


def _coverage(level: SignatureCoverageLevel | None) -> tuple[Check, Check]:
    """(coverage, modifications). Later revisions are classified in E6; until then a signature
    that does not cover the whole file can never be approved automatically."""
    if level is SignatureCoverageLevel.ENTIRE_FILE:
        return Check.passed(), Check.passed()  # no revision after this signature
    if level is SignatureCoverageLevel.ENTIRE_REVISION:
        return Check.passed(), Check.indeterminate(MODIFICATIONS_NOT_EVALUATED)
    return Check.failed(COVERAGE_INCOMPLETE), Check.indeterminate(MODIFICATIONS_NOT_EVALUATED)


def _find_signer(sig: EmbeddedPdfSignature, sources: Sequence[bytes]) -> bytes | None:
    """D14: the CMS carries no signer certificate. Look for an UNAMBIGUOUS match of the
    SignerInfo identifier among explicitly supplied certificates; never invent one."""
    signer_infos: Any = sig.signed_data["signer_infos"]  # asn1crypto (untyped)
    sid = signer_infos[0]["sid"]
    matches: list[bytes] = []
    for der in sources:
        cert = asn1_x509.Certificate.load(der)
        if sid.name == "issuer_and_serial_number":
            ok = (
                cert.issuer == sid.chosen["issuer"]
                and cert.serial_number == sid.chosen["serial_number"].native
            )
        else:
            ok = cert.key_identifier is not None and cert.key_identifier == sid.chosen.native
        if ok and der not in matches:
            matches.append(der)
    return matches[0] if len(matches) == 1 else None


def _has_signature_timestamp(sig: EmbeddedPdfSignature) -> bool:
    signer_infos: Any = sig.signed_data["signer_infos"]
    unsigned = signer_infos[0]["unsigned_attrs"]
    if unsigned.native is None:  # absent optional field (asn1crypto Void)
        return False
    return any(a["type"].native == "signature_time_stamp_token" for a in unsigned)


async def _document_timestamp(
    sig: EmbeddedPdfSignature,
    trust: TrustStore,
    profile: ValidationProfile,
    evidence: RevocationEvidence,
    t: dt.datetime,
    limits: EvidenceLimits,
) -> SignatureAssessment:
    """A document timestamp (/DocTimeStamp) is reported, never dropped, but timestamps are not
    validated in the P1: it is never approved and never used as temporal evidence."""
    not_evaluated = Check.indeterminate(NOT_EVALUATED)
    try:
        tsa = sig.signer_cert.dump()
    except ValueError:
        return SignatureAssessment(
            sig.field_name, None, {"integrity": Check.failed(C.SIGNER_CERTIFICATE_MISSING)}, Decision.INVALID
        )
    checks = {
        "integrity": not_evaluated,
        "coverage": not_evaluated,
        "modifications": not_evaluated,
        "chain": not_evaluated,
        "validity_period": not_evaluated,
        "revocation": not_evaluated,
        "key_usage": not_evaluated,
        "timestamp": Check.indeterminate(TIMESTAMP_NOT_EVALUATED),
    }
    _ = (trust, profile, evidence, t, limits)
    return SignatureAssessment(
        sig.field_name,
        hashlib.sha256(tsa).hexdigest(),
        checks,
        Decision.INDETERMINATE,
        ("document-timestamp",),
    )


async def assess_pdf_signatures(
    pdf: bytes,
    *,
    trust: TrustStore,
    profile: ValidationProfile,
    evidence: RevocationEvidence,
    moment: dt.datetime,
    extra_certificates: Sequence[bytes] = (),
    limits: EvidenceLimits | None = None,
    fetchers: GuardedFetchers | None = None,
    collected: RevocationEvidence | None = None,
) -> list[SignatureAssessment]:
    """With ``fetchers`` this is the online COLLECTION pass (its verdicts are discarded by the
    services). The definitive evaluation is offline, over ``evidence`` plus ``collected``."""
    limits = limits or EvidenceLimits()
    evidence.check(limits)
    combined = evidence.merged(collected) if collected is not None else evidence
    try:
        reader = PdfFileReader(BytesIO(pdf), strict=True)
        embedded = list(reader.embedded_signatures)
    except (PdfError, ValueError):
        raise EngineError(ErrorCode.DOCUMENT_INVALID, "PDF could not be parsed.") from None
    if len(embedded) > MAX_SIGNATURES:
        raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "Too many signatures.")
    t = moment.astimezone(dt.UTC)
    results: list[SignatureAssessment] = []
    for sig in embedded:
        if sig.sig_object_type == "/DocTimeStamp":
            results.append(await _document_timestamp(sig, trust, profile, evidence, t, limits))
            continue
        try:
            signer = sig.signer_cert
            cms_certs = [c.dump() for c in sig.other_embedded_certs]  # raises like signer_cert
            intermediates = [*cms_certs, *extra_certificates]
        except ValueError:  # pyHanko CMSExtractionError / SignatureValidationError
            intermediates = list(extra_certificates)  # the CMS carries no usable certificates
            found = _find_signer(sig, extra_certificates)
            if found is None:
                results.append(
                    SignatureAssessment(
                        sig.field_name,
                        None,
                        {"integrity": Check.failed(C.SIGNER_CERTIFICATE_MISSING)},
                        Decision.INVALID,
                    )
                )
                continue
            # The certificate came from outside the CMS: identity and trust can be assessed, but
            # pyHanko cannot verify the integrity, so this signature is never approved.
            cert = await assess_certificate(
                found,
                intermediates=intermediates,
                trust=trust,
                profile=profile,
                evidence=evidence,
                moment=t,
                limits=limits,
                collected=collected,
            )
            checks = {
                "integrity": Check.indeterminate(SIGNER_CERTIFICATE_EXTERNAL),
                "coverage": Check.indeterminate(NOT_EVALUATED),
                "modifications": Check.indeterminate(NOT_EVALUATED),
                **cert.checks,
            }
            results.append(
                SignatureAssessment(
                    sig.field_name,
                    cert.certificate_sha256,
                    checks,
                    decide(checks.values()),
                    ("signer-certificate-from-request",),
                )
            )
            continue
        context = build_validation_context(
            trust=trust,
            evidence=combined,
            other_certs=[
                *sig.other_embedded_certs,
                *(asn1_x509.Certificate.load(d) for d in extra_certificates),
            ],
            moment=t,
            fetchers=fetchers,
        )
        try:
            status = await async_validate_pdf_signature(
                sig,
                signer_validation_context=context,
                key_usage_settings=profile.key_usage_constraints(),
                skip_diff=True,  # modifications: E6
            )
        except (PdfError, ValueError) as exc:
            raise ValidationExecutionError(type(exc).__name__) from exc
        if not status.intact:
            integrity = Check.failed(C.DIGEST_MISMATCH)
        elif not status.valid:
            integrity = Check.failed(C.SIGNATURE_INVALID)
        else:
            integrity = Check.passed()
        cert = await assess_certificate(
            signer.dump(),
            intermediates=intermediates,
            trust=trust,
            profile=profile,
            evidence=evidence,
            moment=t,
            limits=limits,
            fetchers=fetchers,
            collected=collected,
        )
        coverage, modifications = _coverage(status.coverage)
        checks = {"integrity": integrity, "coverage": coverage, "modifications": modifications, **cert.checks}
        if _has_signature_timestamp(sig):  # present but not validated: never temporal evidence
            checks["timestamp"] = Check.indeterminate(TIMESTAMP_NOT_EVALUATED)
        decision = decide(checks.values())
        if decision is Decision.VALID and not status.trusted:  # pyHanko disagrees: never promote
            checks["chain"] = Check.indeterminate(C.TRUST_CHECK_FAILED)
            decision = decide(checks.values())
        diagnostics = tuple(sorted({r for c in cert.evidence.certificates for r in c.reasons}))
        diagnostics += (f"library:{cert.library.value}",)
        results.append(
            SignatureAssessment(sig.field_name, cert.certificate_sha256, checks, decision, diagnostics)
        )
    return results
