# SPDX-License-Identifier: AGPL-3.0-or-later
"""PDF signature assessment — E5a subset: integrity plus the certificate dimensions.

Coverage, modifications (DocMDP/FieldMDP), policy and timestamp, and the P0 report mapping
come in E5b/E6. pyHanko validates the CMS with a context from the single factory; the
signer certificate is then assessed by ``assess_certificate`` with the same trust, profile
and evidence. pyHanko's own trust verdict is a cross-check that can only downgrade.
"""

import datetime as dt
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from io import BytesIO

from asn1crypto import x509 as asn1_x509
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import async_validate_pdf_signature

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.validation import checks as C
from signport_engine.validation.certificate import ValidationExecutionError, assess_certificate
from signport_engine.validation.checks import Check, Decision, decide
from signport_engine.validation.context import build_validation_context
from signport_engine.validation.policy import EvidenceLimits, RevocationEvidence, ValidationProfile
from signport_engine.validation.trust import TrustStore

MAX_SIGNATURES = 20


@dataclass(frozen=True)
class SignatureAssessment:
    field_name: str
    signer_certificate_sha256: str | None  # None: no signer certificate in the CMS (D14, E5b)
    checks: Mapping[str, Check]  # integrity, chain, validity_period, revocation, key_usage
    decision: Decision


async def assess_pdf_signatures(
    pdf: bytes,
    *,
    trust: TrustStore,
    profile: ValidationProfile,
    evidence: RevocationEvidence,
    moment: dt.datetime,
    extra_certificates: Sequence[bytes] = (),
    limits: EvidenceLimits | None = None,
) -> list[SignatureAssessment]:
    limits = limits or EvidenceLimits()
    evidence.check(limits)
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
        cms_certs = [c.dump() for c in sig.other_embedded_certs]
        try:
            signer = sig.signer_cert
        except ValueError:  # pyHanko CMSExtractionError / SignatureValidationError
            results.append(
                SignatureAssessment(
                    sig.field_name,
                    None,
                    {"integrity": Check.failed(C.SIGNER_CERTIFICATE_MISSING)},
                    Decision.INVALID,
                )
            )
            continue
        intermediates = [*cms_certs, *extra_certificates]
        context = build_validation_context(
            trust=trust,
            evidence=evidence,
            other_certs=[
                *sig.other_embedded_certs,
                *(asn1_x509.Certificate.load(d) for d in extra_certificates),
            ],
            moment=t,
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
        )
        checks = {"integrity": integrity, **cert.checks}
        decision = decide(checks.values())
        if decision is Decision.VALID and not status.trusted:  # pyHanko disagrees: never promote
            checks["chain"] = Check.indeterminate(C.TRUST_CHECK_FAILED)
            decision = decide(checks.values())
        results.append(SignatureAssessment(sig.field_name, cert.certificate_sha256, checks, decision))
    return results
