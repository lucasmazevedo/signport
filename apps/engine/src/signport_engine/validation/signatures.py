# SPDX-License-Identifier: AGPL-3.0-or-later
"""PDF signature assessment — E5a subset: integrity plus the certificate dimensions.

Coverage, modifications (DocMDP/FieldMDP), policy and timestamp, and the P0 report mapping
come in E5b/E6. pyHanko validates the CMS with a context from the single factory; the
signer certificate is then assessed by ``assess_certificate`` with the same trust, profile
and evidence. pyHanko's own trust verdict is a cross-check that can only downgrade.
"""

import datetime as dt
import hashlib
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from asn1crypto import x509 as asn1_x509
from pyhanko.pdf_utils.misc import PdfError
from pyhanko.sign.validation import async_validate_pdf_signature
from pyhanko.sign.validation.pdf_embedded import EmbeddedPdfSignature
from pyhanko.sign.validation.status import SignatureCoverageLevel

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.network.fetchers import GuardedFetchers
from signport_engine.pdf import prior_signatures as pdfsig
from signport_engine.policies.icp_brasil import evaluator as normative
from signport_engine.policies.icp_brasil.basis import current_basis
from signport_engine.policies.icp_brasil.registry import by_oid
from signport_engine.validation import checks as C
from signport_engine.validation.certificate import ValidationExecutionError, assess_certificate
from signport_engine.validation.checks import Check, Decision, decide
from signport_engine.validation.context import build_validation_context
from signport_engine.validation.policy import (
    ICP_BRASIL_PROFILE,
    EvidenceLimits,
    RevocationEvidence,
    ValidationProfile,
)
from signport_engine.validation.report import (
    COVERAGE_INCOMPLETE,
    NOT_EVALUATED,
    SIGNER_CERTIFICATE_EXTERNAL,
    TIMESTAMP_NOT_EVALUATED,
)
from signport_engine.validation.trust import TrustStore

SIGNATURE_KIND = "signature"  # approval or certification: has a signer
TIMESTAMP_KIND = "document-timestamp"  # /DocTimeStamp: has a TSA, never a signer

log = logging.getLogger("signport_engine.validation")


@dataclass(frozen=True)
class SignatureAssessment:
    field_name: str
    signer_certificate_sha256: str | None  # None: no identifiable signer certificate (D14)
    checks: Mapping[str, Check]  # integrity, coverage, modifications, chain, validity, revocation, KU
    decision: Decision
    diagnostics: tuple[str, ...] = ()
    signed_revision: int | None = None  # None: removed signature whose object is unreadable
    kind: str = SIGNATURE_KIND
    # E7c: what the normative evaluator reads (None: nothing readable, e.g. a removed signature
    # whose object is gone) and the anchor of the path the library validated (None: no path).
    policy_input: normative.PolicyInput | None = None
    anchor_sha256: str | None = None


def profile_for(data: normative.PolicyInput | None, base: ValidationProfile) -> ValidationProfile:
    """E7c.1 (D-11): a signature that declares a policy of the ICP-Brasil registry is assessed
    with the normative ``icp-brasil`` certificate profile; any other keeps the service profile."""
    oid = data.policy_oid() if data is not None else None
    if oid is not None and by_oid(oid, current_basis().registry) is not None:
        return ICP_BRASIL_PROFILE
    return base


def _coverage(level: SignatureCoverageLevel | None) -> Check:
    """pyHanko's coverage verdict; the shared E6 analysis refines it (bytes after the last
    revision, ByteRange bounds, redefinitions) and decides ``modifications``."""
    if level in (SignatureCoverageLevel.ENTIRE_FILE, SignatureCoverageLevel.ENTIRE_REVISION):
        return Check.passed()
    return Check.failed(COVERAGE_INCOMPLETE)


def _as_check(outcome: pdfsig.Outcome) -> Check:
    if outcome.passed:
        return Check.passed()
    if outcome.status == pdfsig.FAILED:
        return Check.failed(outcome.code or pdfsig.SIGNATURE_STRUCTURE_INVALID)
    return Check.indeterminate(outcome.code or pdfsig.MODIFICATION_UNCLASSIFIED)


def _pdf_checks(
    a: pdfsig.SignatureAnalysis,
    analysis: pdfsig.DocumentAnalysis,
    *,
    integrity: Check,
    coverage: Check,
) -> tuple[Check, Check, Check, tuple[str, ...]]:
    """(integrity, coverage, modifications, diagnostics) of one signature from the E6 analysis.
    Integrity combines pyHanko's verdict with the analysis and never promotes either. When the
    analysis did NOT evaluate integrity (structure rejected first), the caller's verdict stands
    only if it was itself executed (pyHanko's validation); a caller without one passes the
    analysis's own outcome, so nothing unevaluated is ever reported as passed (E6-REV-01)."""
    executed = a.integrity.code != pdfsig.NOT_EVALUATED
    if executed and not a.integrity.passed and integrity.status is C.CheckStatus.PASSED:
        integrity = _as_check(a.integrity)
    diagnostics: tuple[str, ...] = (f"signed-revision:{a.embedded.signed_revision}",)
    if a.prior is not None:
        diagnostics += (f"kind:{a.prior.kind}",)
    if not a.structure.passed:
        return integrity, _as_check(a.structure), Check.indeterminate(NOT_EVALUATED), diagnostics
    outcome = a.modifications_check if analysis.document.passed else analysis.document
    return integrity, coverage, _as_check(outcome), diagnostics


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
    a: pdfsig.SignatureAnalysis, analysis: pdfsig.DocumentAnalysis
) -> SignatureAssessment:
    """A document timestamp (/DocTimeStamp) is reported, never dropped, but timestamps are not
    validated in the P1: it is never approved and never used as temporal evidence. Its
    integrity (token signature, messageImprint), coverage and later modifications come from the
    E6 analysis: a mathematically valid token is integrity, not temporal trust. The TSA
    certificate is reported as its certificate, never compared with the expected signer."""
    sig = a.embedded
    not_evaluated = Check.indeterminate(NOT_EVALUATED)
    try:
        tsa = sig.signer_cert.dump()
    except ValueError:
        return SignatureAssessment(
            sig.field_name, None, {"integrity": Check.failed(C.SIGNER_CERTIFICATE_MISSING)}, Decision.INVALID
        )
    integrity, coverage, modifications, diagnostics = _pdf_checks(
        a, analysis, integrity=_as_check(a.integrity), coverage=Check.passed()
    )  # no second layer for a timestamp: its integrity is exactly what the analysis evaluated
    checks = {
        "integrity": integrity,
        "coverage": coverage,
        "modifications": modifications,
        "chain": not_evaluated,
        "validity_period": not_evaluated,
        "revocation": not_evaluated,
        "key_usage": not_evaluated,
        "timestamp": Check.indeterminate(TIMESTAMP_NOT_EVALUATED),
    }
    decision = decide(checks.values())  # at best indeterminate: never approved
    return SignatureAssessment(
        sig.field_name,
        hashlib.sha256(tsa).hexdigest(),
        checks,
        decision,
        ("document-timestamp", *diagnostics),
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
    analysis: pdfsig.DocumentAnalysis | None = None,
) -> list[SignatureAssessment]:
    """With ``fetchers`` this is the online COLLECTION pass (its verdicts are discarded by the
    services). The definitive evaluation is offline, over ``evidence`` plus ``collected``.

    The signatures are the inventory of the shared E6 analysis (``analysis``, computed here when
    the caller has not computed it once for both passes): one parse, one interpretation of the
    PDF rules, every filled signature field of the current revision plus the signatures removed
    or hidden by later revisions, identified by their objects and returned in revision order."""
    limits = limits or EvidenceLimits()
    evidence.check(limits)
    combined = evidence.merged(collected) if collected is not None else evidence
    if analysis is None:
        analysis = analyse_pdf(pdf)  # limits, cycles and structure before any CMS is validated
    t = moment.astimezone(dt.UTC)
    results: list[SignatureAssessment] = []
    for a in analysis.signatures:
        sig = a.embedded
        if fetchers is not None and not _worth_collecting(a):
            continue  # nothing to fetch for it: no external request for a rejected signature
        if not a.recognized:  # pyHanko's enumeration would skip it: never dropped silently (D14)
            assessed = await _unrecognized_signature(a, trust, profile, evidence, t, limits, collected)
        elif a.is_timestamp:
            assessed = await _document_timestamp(a, analysis)
        else:
            assessed = await _signature(
                a,
                analysis,
                trust,
                profile,
                combined,
                evidence,
                t,
                limits,
                extra_certificates,
                fetchers,
                collected,
            )
        kind = TIMESTAMP_KIND if a.is_timestamp else SIGNATURE_KIND
        results.append(replace(assessed, signed_revision=sig.signed_revision, kind=kind))
    if fetchers is None:
        for removed in analysis.removed:
            assessed = await _removed_signature(removed, trust, profile, evidence, t, limits, collected)
            if removed.embedded is not None:
                timestamp = removed.embedded.sig_object_type == "/DocTimeStamp"
                assessed = replace(
                    assessed,
                    signed_revision=removed.embedded.signed_revision,
                    kind=TIMESTAMP_KIND if timestamp else SIGNATURE_KIND,
                )
            results.append(assessed)
    # Document (revision) order; a removed signature whose object is unreadable comes first.
    return sorted(results, key=lambda r: -1 if r.signed_revision is None else r.signed_revision)


def analyse_pdf(pdf: bytes) -> pdfsig.DocumentAnalysis:
    """The E6 analysis shared with incremental signing (one interpretation of the PDF rules).
    Offline and deterministic; a document-level rejection is raised before any network use."""
    try:
        return pdfsig.analyse_document(pdf)
    except pdfsig.PriorSignatureError as exc:
        if exc.limit:
            raise EngineError(
                ErrorCode.PAYLOAD_TOO_LARGE, "PDF structure exceeds the configured limits."
            ) from None
        raise EngineError(ErrorCode.DOCUMENT_INVALID, "PDF signatures could not be analysed.") from None


def _worth_collecting(a: pdfsig.SignatureAnalysis) -> bool:
    """Only a recognized signer signature whose structure and integrity were not rejected needs
    revocation evidence; the others are invalid or never approved whatever the network says."""
    return a.recognized and not a.is_timestamp and a.structure.passed and a.integrity.status != pdfsig.FAILED


async def _signature(
    a: pdfsig.SignatureAnalysis,
    analysis: pdfsig.DocumentAnalysis,
    trust: TrustStore,
    profile: ValidationProfile,
    combined: RevocationEvidence,
    evidence: RevocationEvidence,
    t: dt.datetime,
    limits: EvidenceLimits,
    extra_certificates: Sequence[bytes],
    fetchers: GuardedFetchers | None,
    collected: RevocationEvidence | None,
) -> SignatureAssessment:
    """An approval or certification signature: pyHanko's CMS validation, the certificate
    dimensions (E5) and the E6 structure, integrity and modification outcomes."""
    sig = a.embedded
    data = normative.capture(sig, dictionary_trusted=a.structure.passed)
    profile = profile_for(data, profile)
    try:
        signer = sig.signer_cert
        cms_certs = [c.dump() for c in sig.other_embedded_certs]  # raises like signer_cert
        intermediates = [*cms_certs, *extra_certificates]
    except ValueError:  # pyHanko CMSExtractionError / SignatureValidationError
        intermediates = list(extra_certificates)  # the CMS carries no usable certificates
        found = _find_signer(sig, extra_certificates)
        if found is None:
            missing = {"integrity": Check.failed(C.SIGNER_CERTIFICATE_MISSING)}
            return SignatureAssessment(sig.field_name, None, missing, Decision.INVALID)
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
        integrity, coverage, modifications, _ = _pdf_checks(
            a,
            analysis,
            integrity=Check.indeterminate(SIGNER_CERTIFICATE_EXTERNAL),
            coverage=_coverage(sig_coverage(sig)),
        )
        checks = {"integrity": integrity, "coverage": coverage, "modifications": modifications, **cert.checks}
        return SignatureAssessment(
            sig.field_name,
            cert.certificate_sha256,
            checks,
            decide(checks.values()),
            ("signer-certificate-from-request",),
            policy_input=data,
            anchor_sha256=cert.anchor_sha256,
        )
    try:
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
    except (ValueError, TypeError, UnicodeDecodeError, OverflowError) as exc:
        # E10.4 (found by property testing; pre-existing since E5): certificate material
        # embedded in the CMS that asn1crypto cannot decode used to escape as an unexpected
        # exception (HTTP 500). Only this decoding step is guarded: a malformed document,
        # refused as a whole, never a verdict; the cause is logged by type only.
        log.warning("embedded certificates not decodable", extra={"error_type": type(exc).__name__})
        raise EngineError(ErrorCode.DOCUMENT_INVALID, "PDF signatures could not be analysed.") from None
    try:
        status = await async_validate_pdf_signature(
            sig,
            signer_validation_context=context,
            key_usage_settings=profile.key_usage_constraints(),
            skip_diff=True,  # modifications: the shared E6 analysis
        )
    except (PdfError, ValueError, AttributeError, TypeError) as exc:
        # AttributeError/TypeError: pyHanko defects on malformed CMS (e.g. a corrupted digest
        # algorithm OID reaches ``compute_digest`` without ``external_md_algorithm``; found by
        # property testing in E10.4): a validation that could not run, never a verdict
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
    integrity, coverage, modifications, pdf_diagnostics = _pdf_checks(
        a, analysis, integrity=integrity, coverage=_coverage(status.coverage)
    )
    checks = {"integrity": integrity, "coverage": coverage, "modifications": modifications, **cert.checks}
    if _has_signature_timestamp(sig):  # present but not validated: never temporal evidence
        checks["timestamp"] = Check.indeterminate(TIMESTAMP_NOT_EVALUATED)
    decision = decide(checks.values())
    if decision is Decision.VALID and not status.trusted:  # pyHanko disagrees: never promote
        checks["chain"] = Check.indeterminate(C.TRUST_CHECK_FAILED)
        decision = decide(checks.values())
    diagnostics = tuple(sorted({r for c in cert.evidence.certificates for r in c.reasons}))
    diagnostics += (f"library:{cert.library.value}", *pdf_diagnostics)
    return SignatureAssessment(
        sig.field_name,
        cert.certificate_sha256,
        checks,
        decision,
        diagnostics,
        policy_input=data,
        anchor_sha256=cert.anchor_sha256,
    )


def sig_coverage(sig: EmbeddedPdfSignature) -> SignatureCoverageLevel | None:
    try:
        return sig.evaluate_signature_coverage()
    except Exception:  # noqa: BLE001 - unreadable coverage is reported as incomplete
        return None


async def _unrecognized_signature(
    a: pdfsig.SignatureAnalysis,
    trust: TrustStore,
    profile: ValidationProfile,
    evidence: RevocationEvidence,
    t: dt.datetime,
    limits: EvidenceLimits,
    collected: RevocationEvidence | None,
) -> SignatureAssessment:
    """A filled signature field pyHanko does not treat as a signature (unsupported /SubFilter):
    reported with what the shared analysis knows, never approved."""
    structure = (
        _as_check(a.structure) if not a.structure.passed else Check.failed(pdfsig.SIGNATURE_STRUCTURE_INVALID)
    )
    diagnostics = ("signature-not-recognized",)
    data = normative.capture(a.embedded, dictionary_trusted=False)
    profile = profile_for(data, profile)
    try:
        signer = a.embedded.signer_cert.dump()
        intermediates = [c.dump() for c in a.embedded.other_embedded_certs]
    except Exception:  # noqa: BLE001 - no usable signer certificate: never invent one (D14)
        checks = {"integrity": _as_check(a.integrity), "coverage": structure}
        return SignatureAssessment(a.field_name, None, checks, Decision.INVALID, diagnostics)
    cert = await assess_certificate(
        signer,
        intermediates=intermediates,
        trust=trust,
        profile=profile,
        evidence=evidence,
        moment=t,
        limits=limits,
        collected=collected,
    )
    checks = {
        "integrity": _as_check(a.integrity),
        "coverage": structure,
        "modifications": Check.indeterminate(NOT_EVALUATED),
        **cert.checks,
    }
    return SignatureAssessment(
        a.field_name,
        cert.certificate_sha256,
        checks,
        Decision.INVALID,
        diagnostics,
        policy_input=data,
        anchor_sha256=cert.anchor_sha256,
    )


async def _removed_signature(
    removed: pdfsig.RemovedSignature,
    trust: TrustStore,
    profile: ValidationProfile,
    evidence: RevocationEvidence,
    t: dt.datetime,
    limits: EvidenceLimits,
    collected: RevocationEvidence | None,
) -> SignatureAssessment:
    """A signature that existed in an earlier revision and was removed, emptied or hidden by a
    later one: never dropped silently. It is reported with what can still be said about it and
    ``modifications=failed/SIGNATURE_REMOVED``, so its decision is invalid."""
    gone = Check.failed(pdfsig.SIGNATURE_REMOVED)
    diagnostics = ("signature-removed", f"last-seen-revision:{removed.last_revision}")
    sig = removed.embedded
    if sig is None:
        checks = {"integrity": Check.indeterminate(pdfsig.INTEGRITY_NOT_VERIFIED), "modifications": gone}
        return SignatureAssessment(removed.field_name, None, checks, Decision.INVALID, diagnostics)
    try:
        signer = sig.signer_cert.dump()
        intermediates = [c.dump() for c in sig.other_embedded_certs]
    except Exception:  # noqa: BLE001 - no usable signer certificate: never invent one (D14)
        checks = {"integrity": Check.indeterminate(pdfsig.INTEGRITY_NOT_VERIFIED), "modifications": gone}
        return SignatureAssessment(removed.field_name, None, checks, Decision.INVALID, diagnostics)
    data = normative.capture(sig, dictionary_trusted=False)  # its object may come from any revision
    profile = profile_for(data, profile)
    cert = await assess_certificate(
        signer,
        intermediates=intermediates,
        trust=trust,
        profile=profile,
        evidence=evidence,
        moment=t,
        limits=limits,
        collected=collected,
    )
    checks = {
        "integrity": _as_check(pdfsig.integrity_outcome(sig)),
        "coverage": Check.indeterminate(NOT_EVALUATED),
        "modifications": gone,
        **cert.checks,
    }
    return SignatureAssessment(
        removed.field_name,
        cert.certificate_sha256,
        checks,
        Decision.INVALID,
        diagnostics,
        policy_input=data,
        anchor_sha256=cert.anchor_sha256,
    )
