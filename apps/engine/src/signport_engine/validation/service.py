# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validation and certificate services (E5b). No HTTP layer: that is E9.

``ValidationService`` validates a signed PDF (bytes, or an artifact produced by this Engine),
builds a ``ValidationReport`` and persists it sealed (AES-256-GCM, ``validation-report`` HKDF
purpose). The submitted PDF is never persisted. ``CertificateService`` inspects and validates
certificates with the same trust, profile and revocation rules.

Request errors (hash mismatch, unparsable PDF, oversize input, a signature whose signer
certificate cannot be identified) are raised and produce no report. Execution failures
(timeout, library failure) produce a persisted report with ``status=failed`` and no decision.
"""

import asyncio
import datetime as dt
import hashlib
import re
import ssl
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from signport_engine.clock import Clock, to_rfc3339
from signport_engine.config import EngineSettings
from signport_engine.crypto.envelope import EnvelopeKind
from signport_engine.errors import EngineError, ErrorCode, StateIntegrityError
from signport_engine.ids import require_uuid, uuid7
from signport_engine.network.client import FetchLimits, GuardedHttpClient, Lookup
from signport_engine.network.fetchers import GuardedFetchers
from signport_engine.network.policy import EgressPolicy
from signport_engine.pdf.prior_signatures import DocumentAnalysis
from signport_engine.persistence.repository import ValidationRow, ValidationStatus
from signport_engine.policies.icp_brasil import evaluator as normative
from signport_engine.policies.icp_brasil.basis import current_basis
from signport_engine.policies.icp_brasil.holder import HolderStatus, holder_identity
from signport_engine.policies.icp_brasil.registry import by_oid, registry_sha256
from signport_engine.policies.icp_brasil.state import ContextStatus, PolicyContext
from signport_engine.service import SUPPORTED_POLICIES, PreparationService, validation_aad
from signport_engine.validation.certificate import (
    ValidationExecutionError,
    assess_certificate,
    require_decodable,
)
from signport_engine.validation.checks import Check, CheckStatus, Decision, decide
from signport_engine.validation.lab_evidence import load_lab_evidence, require_profile_matches_trust
from signport_engine.validation.policy import (
    SYNTHETIC_PROFILE,
    EvidenceLimits,
    RevocationEvidence,
    ValidationProfile,
)
from signport_engine.validation.report import (
    EXPECTED_CERTIFICATE_MISMATCH,
    P0_CHECKS,
    POLICY_NOT_EVALUATED,
    NormativeContext,
    ReportContext,
    SignatureResult,
    ValidationReport,
    reported_field_names,
)
from signport_engine.validation.signatures import (
    SIGNATURE_KIND,
    TIMESTAMP_KIND,
    SignatureAssessment,
    analyse_pdf,
    assess_pdf_signatures,
)
from signport_engine.validation.trust import TrustStore, load_trust_store_from_env

_ARTIFACT_REF = re.compile(r"^artifacts/([0-9a-f-]{36})/([0-9a-f]{64})\.bin$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_NOT_APPLICABLE = Check(CheckStatus.NOT_APPLICABLE)


def _signature_result(
    a: SignatureAssessment,
    reported_name: str,
    *,
    is_expected_target: bool,
    expected_policy: str | None,
    expected_certificate_sha256: str | None,
    context: PolicyContext | None,
    tref: dt.datetime,
) -> SignatureResult:
    if a.signer_certificate_sha256 is None:  # D14: never invent a fingerprint, never drop a signature
        raise EngineError(
            ErrorCode.DOCUMENT_INVALID, "A signature's signer certificate cannot be identified."
        )
    evidence: normative.PolicyEvidence | None = None
    expectation = (
        normative.Expectation(expected_policy) if expected_policy is not None and is_expected_target else None
    )
    if a.kind == TIMESTAMP_KIND:
        policy = _NOT_APPLICABLE  # a TSA token has no signature policy
    elif a.policy_input is None:  # nothing readable (e.g. a removed signature whose object is gone)
        policy = Check.indeterminate(POLICY_NOT_EVALUATED) if expectation is not None else _NOT_APPLICABLE
    else:  # E7c: every signature is evaluated on its own (never only the first one)
        evidence = normative.evaluate(
            a.policy_input,
            certificate=normative.CertificateFacts(
                key_usage=a.checks.get("key_usage", Check.indeterminate(POLICY_NOT_EVALUATED)),
                anchor_sha256=a.anchor_sha256,
            ),
            expectation=expectation,
            context=context,
            tref=tref,
        )
        policy = evidence.check
    if (
        expected_certificate_sha256 is not None
        and is_expected_target
        and (a.signer_certificate_sha256 != expected_certificate_sha256)
    ):
        policy = Check.failed(EXPECTED_CERTIFICATE_MISMATCH)  # D4: identity, not integrity
    overrides = {"policy": policy, "timestamp": a.checks.get("timestamp", _NOT_APPLICABLE)}
    checks = {name: overrides.get(name) or a.checks[name] for name in P0_CHECKS}
    return SignatureResult(
        field_name=reported_name,
        signer_certificate_sha256=a.signer_certificate_sha256,
        checks=checks,
        decision=decide(checks.values()),
        diagnostics=a.diagnostics,
        policy_evidence=evidence,
    )


def _needs_normative_context(assessed: Sequence[SignatureAssessment]) -> bool:
    """Only a signature that declares a policy of the registry needs the LPA context (no LPA
    authentication cost, and no dependency, for generic PAdES)."""
    registry = current_basis().registry
    for a in assessed:
        oid = a.policy_input.policy_oid() if a.policy_input is not None else None
        if oid is not None and by_oid(oid, registry) is not None:
            return True
    return False


def expected_targets(assessed: Sequence[SignatureAssessment]) -> frozenset[int]:
    """The signatures the expected certificate is compared with (D4, E6b-R01): the signer
    signature(s) of the LATEST signed revision, by the document's structure, not by list position.
    A /DocTimeStamp has a TSA, never the expected signer, so it is never a target. Removed or
    unrecognized signatures stay candidates: when the latest signature cannot be evaluated, an
    earlier one is never selected in its place. Several signer signatures in that revision
    (structurally ambiguous) are all compared, never one chosen silently."""
    signers = [i for i, a in enumerate(assessed) if a.kind == SIGNATURE_KIND]
    if not signers:
        return frozenset()
    revisions = [assessed[i].signed_revision for i in signers]
    if None in revisions:  # an unreadable removed signature: its revision is unknown
        return frozenset(signers)
    latest = max(r for r in revisions if r is not None)
    return frozenset(i for i in signers if assessed[i].signed_revision == latest)


def _document_decision(signatures: Sequence[SignatureResult]) -> Decision:
    if not signatures:
        return Decision.INVALID  # D5
    decisions = {s.decision for s in signatures}
    if Decision.INVALID in decisions:
        return Decision.INVALID
    if Decision.INDETERMINATE in decisions:
        return Decision.INDETERMINATE
    return Decision.VALID


def _document_diagnostics(
    signatures: Sequence[SignatureResult], *, missing_expected: bool
) -> tuple[str, ...]:
    if not signatures:
        return ("no-signatures",)
    return ("expected-signature-not-found",) if missing_expected else ()


@dataclass(frozen=True)
class NetworkOptions:
    """Egress configuration. Production uses the defaults; tests inject a controlled resolver,
    a widened policy for their local servers and a TLS context trusting their synthetic CA.
    None of these can be set from the environment."""

    policy: EgressPolicy = field(default_factory=EgressPolicy)
    lookup: Lookup | None = None
    ssl_context: ssl.SSLContext | None = None

    def client(self, settings: EngineSettings) -> GuardedHttpClient:
        limits = FetchLimits(
            request_timeout=settings.revocation_request_timeout_seconds,
            total_timeout=settings.revocation_total_timeout_seconds,
            concurrency=settings.revocation_concurrency,
            max_requests=settings.revocation_max_requests,
            max_crl_bytes=settings.revocation_max_crl_bytes,
            max_ocsp_bytes=settings.revocation_max_ocsp_bytes,
            process_concurrency=settings.revocation_process_concurrency,
            max_total_raw_bytes=settings.revocation_max_total_raw_bytes,
            max_total_decoded_bytes=settings.revocation_max_total_decoded_bytes,
        )
        return GuardedHttpClient(self.policy, limits, lookup=self.lookup, ssl_context=self.ssl_context)


class ValidationService:
    def __init__(
        self,
        engine: PreparationService,
        trust: TrustStore,
        *,
        profile: ValidationProfile = SYNTHETIC_PROFILE,
        limits: EvidenceLimits | None = None,
        network: NetworkOptions | None = None,
        lab_evidence: RevocationEvidence | None = None,
    ) -> None:
        self._engine = engine
        self._trust = trust
        self._lab_evidence = lab_evidence  # laboratory profile only (validation/lab_evidence.py)
        self._profile = profile
        self._limits = limits or EvidenceLimits()
        self._network = network or NetworkOptions()

    @property
    def trust_bundle_version(self) -> str:
        return self._trust.version

    async def validate_artifact(
        self,
        artifact_ref: str,
        *,
        expected_sha256: str,
        expected_policy: str | None = None,
        expected_certificate_sha256: str | None = None,
        evidence: RevocationEvidence | None = None,
        extra_certificates: Sequence[bytes] = (),
        validation_id: str | None = None,
    ) -> ValidationReport:
        """Validate a signed artifact stored by this Engine (``artifacts/<id>/<sha>.bin``)."""
        match = _ARTIFACT_REF.fullmatch(artifact_ref)
        if match is None:
            raise EngineError(ErrorCode.NOT_FOUND, "Unknown artifact reference.")
        pid, sha = match.groups()
        require_uuid(pid, "artifact_ref")
        if sha != expected_sha256:
            raise EngineError(ErrorCode.DOCUMENT_HASH_MISMATCH, "Artifact does not match the expected hash.")
        record = self._engine.get(pid).record
        if record.artifact_ref != artifact_ref:
            raise EngineError(ErrorCode.NOT_FOUND, "Unknown artifact reference.")
        pdf = self._engine.read_artifact(pid)
        return await self.validate_pdf(
            pdf,
            expected_sha256=expected_sha256,
            expected_policy=expected_policy,
            expected_certificate_sha256=expected_certificate_sha256,
            evidence=evidence,
            extra_certificates=extra_certificates,
            validation_id=validation_id,
        )

    async def _collect(
        self,
        pdf: bytes,
        evidence: RevocationEvidence,
        extra_certificates: Sequence[bytes],
        clock: Clock,
        gathered: list[RevocationEvidence],
        analysis: DocumentAnalysis,
    ) -> None:
        """Online COLLECTION pass: walks every signature with the guarded fetchers only to gather
        evidence; its verdicts are discarded. Whatever was fetched is appended to ``gathered``
        (local to one validation) even if the pass fails, for the report; the failure propagates."""
        fetchers: GuardedFetchers | None = None
        try:
            async with self._network.client(self._engine.settings) as http:
                fetchers = GuardedFetchers(http)
                await assess_pdf_signatures(
                    pdf,
                    trust=self._trust,
                    profile=self._profile,
                    evidence=evidence,
                    moment=clock.now(),
                    extra_certificates=extra_certificates,
                    limits=self._limits,
                    fetchers=fetchers,
                    analysis=analysis,
                )
        finally:
            if fetchers is not None:
                gathered.append(RevocationEvidence(*fetchers.fetched_evidence()))

    async def validate_pdf(
        self,
        pdf: bytes,
        *,
        expected_sha256: str,
        expected_policy: str | None = None,
        expected_certificate_sha256: str | None = None,
        evidence: RevocationEvidence | None = None,
        extra_certificates: Sequence[bytes] = (),
        validation_id: str | None = None,
    ) -> ValidationReport:
        """``validation_id`` (E9): chosen before the effect for idempotent HTTP requests; a second
        report with the same id is refused (CONFLICT), never duplicated."""
        settings = self._engine.settings
        if validation_id is not None:
            require_uuid(validation_id, "validation_id")
        if len(pdf) > settings.max_pdf_bytes:
            raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "PDF exceeds the configured limit.")
        if not _SHA256.fullmatch(expected_sha256):
            raise EngineError(ErrorCode.VALIDATION_FAILED, "expected_sha256 must be a SHA-256 hex digest.")
        if expected_certificate_sha256 is not None and not _SHA256.fullmatch(expected_certificate_sha256):
            raise EngineError(ErrorCode.VALIDATION_FAILED, "expected_certificate_sha256 is malformed.")
        if expected_policy is not None and expected_policy not in SUPPORTED_POLICIES:
            raise EngineError(ErrorCode.VALIDATION_FAILED, "Unsupported policy.")
        artifact_sha256 = hashlib.sha256(pdf).hexdigest()
        if artifact_sha256 != expected_sha256:
            raise EngineError(ErrorCode.DOCUMENT_HASH_MISMATCH, "PDF does not match the expected hash.")
        evidence = evidence or RevocationEvidence()
        if self._lab_evidence is not None:
            evidence = evidence.merged(self._lab_evidence)
        # E6b: the structural analysis runs ONCE, offline, before any network use; a document
        # rejected at document level (limits, cycles, malformed form tree) raises here, with no
        # external request. Both passes reuse it.
        # E6-REV-05: it is synchronous and CPU-bound, and runs OUTSIDE ``validation_timeout``;
        # asyncio.timeout cannot interrupt synchronous work anyway. It is bounded only by the
        # structural limits (64 revisions, 20 signatures, 10,000 fields per revision, depth 32)
        # and the PDF size limit. Effective CPU/memory limits, a whole-processing deadline and
        # isolation of untrusted documents are E10 backlog (plan §19), related to P8.
        analysis = analyse_pdf(pdf)
        online = settings.revocation_fetch  # validate_pdf is always a current-time validation
        gathered: list[RevocationEvidence] = []
        clock: Clock = self._engine.clock
        created = clock.now()
        vid = validation_id or uuid7()
        try:
            async with asyncio.timeout(settings.validation_timeout_seconds):
                if online:  # no HTTP session at all in offline mode
                    try:
                        async with asyncio.timeout(settings.revocation_total_timeout_seconds):
                            await self._collect(pdf, evidence, extra_certificates, clock, gathered, analysis)
                    except (ValidationExecutionError, TimeoutError):
                        pass  # collection incomplete: what was gathered is still evaluated
                    # E5-REV-01: the definitive instant is taken AFTER every fetch, so evidence
                    # produced during the operation is not "issued after" the evaluated instant.
                    # Library, complementary classification and report all use this one instant.
                    created = clock.now()
                # E5-REV-02: one definitive OFFLINE evaluation over everything gathered, so a
                # revocation proven by evidence fetched for a later signature is never ignored.
                assessed = await assess_pdf_signatures(
                    pdf,
                    trust=self._trust,
                    profile=self._profile,
                    evidence=evidence,
                    collected=gathered[0] if gathered else None,
                    moment=created,
                    extra_certificates=extra_certificates,
                    limits=self._limits,
                    analysis=analysis,
                )
        except (ValidationExecutionError, TimeoutError):
            assessed = None
        collected = gathered[0] if gathered else RevocationEvidence()
        policy_context: PolicyContext | None = None
        normative_context: NormativeContext | None = None
        if assessed is not None and _needs_normative_context(assessed):
            policy_context, normative_context = await self._normative_context(created)
        context = ReportContext(
            trust_bundle_id=self._trust.bundle_id,
            trust_bundle_version=self._trust.version,
            trust_manifest_sha256=self._trust.manifest_sha256,
            profile=self._profile.name,
            revocation_source="online" if online else "offline",
            evidence_sha256=tuple(
                sorted(
                    {
                        hashlib.sha256(item).hexdigest()
                        for item in (*evidence.crls, *evidence.ocsps, *collected.crls, *collected.ocsps)
                    }
                )
            ),
            expected_certificate_sha256=expected_certificate_sha256,
        )
        if assessed is None:
            report = ValidationReport(
                validation_id=vid,
                status=ValidationStatus.FAILED,
                artifact_sha256=artifact_sha256,
                decision=None,
                signatures=(),
                trust_bundle_version=self._trust.version,
                checked_at=None,
                created_at=created,
                expected_policy=expected_policy,
                diagnostics=("execution-failed",),
                context=context,
            )
        else:
            names = reported_field_names([a.field_name for a in assessed])
            targets = expected_targets(assessed)
            # An expected signer with no signer signature at all (e.g. only a document timestamp)
            # is a document-level failure, never a comparison with the TSA certificate.
            missing_expected = bool(assessed) and expected_certificate_sha256 is not None and not targets
            signatures = tuple(
                _signature_result(
                    a,
                    names[i],
                    is_expected_target=i in targets,
                    expected_policy=expected_policy,
                    expected_certificate_sha256=expected_certificate_sha256,
                    context=policy_context,
                    tref=created,
                )
                for i, a in enumerate(assessed)
            )
            report = ValidationReport(
                validation_id=vid,
                status=ValidationStatus.COMPLETED,
                artifact_sha256=artifact_sha256,
                decision=Decision.INVALID if missing_expected else _document_decision(signatures),
                signatures=signatures,
                trust_bundle_version=self._trust.version,
                checked_at=created,
                created_at=created,
                expected_policy=expected_policy,
                diagnostics=_document_diagnostics(signatures, missing_expected=missing_expected),
                context=context,
                normative=normative_context,
            )
        self._persist(report)
        return report

    async def _normative_context(self, at: dt.datetime) -> tuple[PolicyContext | None, NormativeContext]:
        """E7c.3: the accepted LPA re-authenticated at ``at`` (the report's single instant), read
        under the shared maintenance lock like every normative decision (E7b). Read-only: nothing
        is written, fetched or accepted. A context that cannot be established is reported as such
        and never approves a policy."""
        engine = self._engine
        runtime = engine.normative
        registry_hash = registry_sha256(current_basis().registry)
        try:
            with engine.operation():
                context = await runtime.context(engine.repository, at)
        except ValidationExecutionError:
            return None, NormativeContext(
                registry_hash, at, ContextStatus.NOT_AUTHENTICATED.value, "LPA_AUTHENTICATION_NOT_EXECUTED"
            )
        acceptance = context.acceptance
        return context, NormativeContext(
            registry_sha256=registry_hash,
            evaluated_at=at,
            context_status=context.status.value,
            context_reason=context.reason,
            policy_bundle_manifest_sha256=runtime.bundle.manifest_sha256 if runtime.bundle else None,
            lpa_sha256=acceptance.lpa_sha256 if acceptance else None,
            lpa_next_update=acceptance.next_update if acceptance else None,
            lpa_sequence=acceptance.sequence if acceptance else None,
        )

    def _persist(self, report: ValidationReport) -> None:
        engine = self._engine
        with engine.operation():
            pending = ValidationRow(
                validation_id=report.validation_id,
                status=report.status,
                decision=report.decision.value if report.decision else None,
                artifact_sha256=report.artifact_sha256,
                created_at=report.created_at,
                report_envelope=None,
                report_key_id=None,
            )
            aad = validation_aad(engine.settings.instance_id, pending)
            envelope = engine.cipher.seal(EnvelopeKind.VALIDATION_REPORT, report.encode(), aad)
            row = ValidationRow(
                validation_id=pending.validation_id,
                status=pending.status,
                decision=pending.decision,
                artifact_sha256=pending.artifact_sha256,
                created_at=pending.created_at,
                report_envelope=envelope,
                report_key_id=engine.cipher.active_key_id,
            )
            engine.repository.create_validation(row)

    def get(self, validation_id: str) -> ValidationReport:
        require_uuid(validation_id, "validation_id")
        engine = self._engine
        with engine.operation():
            row = engine.repository.get_validation(validation_id)
            if row.report_removed_at is not None:  # intentional, not a loss (REV-12 pattern)
                raise EngineError(
                    ErrorCode.NOT_FOUND, "Validation report was removed by the retention policy."
                )
            if row.report_envelope is None:
                raise StateIntegrityError("validation report is missing")
            plain = engine.cipher.open(
                EnvelopeKind.VALIDATION_REPORT,
                row.report_envelope,
                validation_aad(engine.settings.instance_id, row),
            )
            report = ValidationReport.decode(plain)
            consistent = (
                report.validation_id == row.validation_id
                and report.status is row.status
                and (report.decision.value if report.decision else None) == row.decision
                and report.artifact_sha256 == row.artifact_sha256
                and report.created_at == row.created_at
            )
            if not consistent:
                raise StateIntegrityError("validation report does not match its metadata")
            return report


class CertificateService:
    """Certificate inspection and validation (P0 ``CertificateInfo`` / ``CertificateValidation``)."""

    def __init__(
        self,
        trust: TrustStore,
        clock: Clock,
        *,
        profile: ValidationProfile = SYNTHETIC_PROFILE,
        limits: EvidenceLimits | None = None,
        settings: EngineSettings | None = None,
        network: NetworkOptions | None = None,
        lab_evidence: RevocationEvidence | None = None,
    ) -> None:
        self._trust = trust
        self._lab_evidence = lab_evidence  # laboratory profile only (validation/lab_evidence.py)
        self._clock = clock
        self._profile = profile
        self._limits = limits or EvidenceLimits()
        self._settings = settings
        self._network = network or NetworkOptions()

    def inspect(self, certificate_der: bytes) -> dict[str, object]:
        if len(certificate_der) > self._limits.max_certificate_bytes:
            raise EngineError(ErrorCode.PAYLOAD_TOO_LARGE, "Certificate too large.")
        try:
            cert = x509.load_der_x509_certificate(certificate_der)
        except (ValueError, x509.InvalidVersion):  # InvalidVersion is not a ValueError (E10.4)
            raise EngineError(ErrorCode.CERTIFICATE_INVALID, "Certificate is not valid DER.") from None
        if cert.public_bytes(Encoding.DER) != certificate_der:
            raise EngineError(ErrorCode.CERTIFICATE_INVALID, "Certificate is not canonical DER.")
        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            algorithm, bits = "RSA", key.key_size
        elif isinstance(key, ec.EllipticCurvePublicKey):
            algorithm, bits = "EC", key.key_size
        elif isinstance(key, ed25519.Ed25519PublicKey):
            algorithm, bits = "OTHER", 256
        elif isinstance(key, ed448.Ed448PublicKey):
            algorithm, bits = "OTHER", 456
        elif isinstance(key, dsa.DSAPublicKey):
            algorithm, bits = "OTHER", key.key_size
        else:
            algorithm, bits = "OTHER", 1
        info: dict[str, object] = {
            "certificate_sha256": hashlib.sha256(certificate_der).hexdigest(),
            "subject": _display(cert.subject.rfc4514_string()),
            "issuer": _display(cert.issuer.rfc4514_string()),
            "serial_number_hex": format(cert.serial_number, "x")[-64:],
            "not_before": to_rfc3339(cert.not_valid_before_utc),
            "not_after": to_rfc3339(cert.not_valid_after_utc),
            "key": {"algorithm": algorithm, "size_bits": min(max(bits, 1), 16384)},
            "key_usage": _key_usage_names(cert),
        }
        # E7c.1 (D-12): the holder CPF of a natural-person ICP-Brasil certificate, only from the
        # otherName 2.16.76.1.3.1 and only when well formed. Structural: it proves nothing about
        # trust, validity or revocation (that is CertificateValidation). Never logged.
        holder = holder_identity(certificate_der)
        if holder.status is HolderStatus.PF_CPF and holder.cpf is not None:
            info["icp_brasil_holder_cpf"] = holder.cpf
        return info

    async def validate(
        self,
        certificate_der: bytes,
        chain_der: Sequence[bytes],
        *,
        validation_time: dt.datetime | None = None,
        evidence: RevocationEvidence | None = None,
    ) -> dict[str, object]:
        """Client-supplied roots are ignored: trust comes only from the bundle (P0 contract)."""
        for der in (certificate_der, *chain_der):
            if len(der) <= self._limits.max_certificate_bytes:  # larger: refused by the assessment
                require_decodable(der)
        moment = validation_time or self._clock.now()
        if moment.tzinfo is None:
            raise EngineError(ErrorCode.VALIDATION_FAILED, "validation_time must be timezone-aware.")
        # Online fetching only for CURRENT-time validation (D11); a historic instant uses only the
        # evidence explicitly supplied.
        online = self._settings is not None and self._settings.revocation_fetch and validation_time is None
        supplied = evidence or RevocationEvidence()
        if self._lab_evidence is not None:
            supplied = supplied.merged(self._lab_evidence)
        try:
            collected: RevocationEvidence | None = None
            if online:
                assert self._settings is not None  # noqa: S101
                fetchers: GuardedFetchers | None = None
                try:
                    async with (
                        asyncio.timeout(self._settings.revocation_total_timeout_seconds),
                        self._network.client(self._settings) as http,
                    ):
                        fetchers = GuardedFetchers(http)
                        await assess_certificate(  # COLLECTION pass only; its verdict is discarded
                            certificate_der,
                            intermediates=list(chain_der),
                            trust=self._trust,
                            profile=self._profile,
                            evidence=supplied,
                            moment=moment,
                            limits=self._limits,
                            fetchers=fetchers,
                        )
                except (ValidationExecutionError, TimeoutError):
                    pass  # collection incomplete: what was gathered is still evaluated
                if fetchers is not None:
                    collected = RevocationEvidence(*fetchers.fetched_evidence())
                moment = self._clock.now()  # E5-REV-01: the definitive instant follows every fetch
            a = await assess_certificate(  # definitive, offline, over supplied + collected
                certificate_der,
                intermediates=list(chain_der),
                trust=self._trust,
                profile=self._profile,
                evidence=supplied,
                moment=moment,
                limits=self._limits,
                collected=collected,
            )
        except ValidationExecutionError:
            raise EngineError(
                ErrorCode.SERVICE_UNAVAILABLE, "Certificate validation could not run."
            ) from None
        return {
            "certificate_sha256": a.certificate_sha256,
            "decision": a.decision.value,
            "checks": {
                name: _p0(a.checks[name]) for name in ("chain", "validity_period", "revocation", "key_usage")
            },
            "trust_bundle_version": self._trust.version,
            "checked_at": to_rfc3339(moment.astimezone(dt.UTC)),
        }


def _p0(check: Check) -> dict[str, str]:
    from signport_engine.validation.report import p0_code

    out = {"status": check.status.value}
    if check.code is not None:
        out["code"] = p0_code(check.code)
    return out


def _display(value: str) -> str:
    """P0 ``DisplayText``: no control characters, 1..500 characters (escaped, then bounded)."""
    cleaned = "".join(ch if 0x20 <= ord(ch) != 0x7F else f"\\x{ord(ch):02x}" for ch in value) or "-"
    return cleaned if len(cleaned) <= 500 else cleaned[:499] + "…"


_KU = (
    ("digital_signature", "digitalSignature"),
    ("content_commitment", "nonRepudiation"),
    ("key_encipherment", "keyEncipherment"),
    ("data_encipherment", "dataEncipherment"),
    ("key_agreement", "keyAgreement"),
    ("key_cert_sign", "keyCertSign"),
    ("crl_sign", "cRLSign"),
)


def _key_usage_names(cert: x509.Certificate) -> list[str]:
    try:
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return []
    names = [p0 for attr, p0 in _KU if getattr(ku, attr)]
    if ku.key_agreement:  # encipher_only / decipher_only are only defined with keyAgreement
        names += [
            n for n, flag in (("encipherOnly", ku.encipher_only), ("decipherOnly", ku.decipher_only)) if flag
        ]
    return names


def open_validation(
    env: Mapping[str, str], engine: PreparationService
) -> tuple[ValidationService, CertificateService]:
    """Build both services. The trust bundle is mandatory and verified (fail safe)."""
    trust = load_trust_store_from_env(env)
    require_profile_matches_trust(env, trust)  # a laboratory bundle only in the test profile
    lab_evidence = load_lab_evidence(env, trust)
    return (
        ValidationService(engine, trust, lab_evidence=lab_evidence),
        CertificateService(trust, engine.clock, settings=engine.settings, lab_evidence=lab_evidence),
    )
