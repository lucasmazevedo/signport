# SPDX-License-Identifier: AGPL-3.0-or-later
"""Validation report model (E5b) and its explicit mapping to the P0 contracts.

Separated concepts (never conflated):
- execution ``status`` (``completed`` / ``failed``) vs. the ``decision`` (``valid`` /
  ``invalid`` / ``indeterminate``): ``completed`` never means ``valid``;
- per-signature dimensions: integrity, coverage, chain, validity period, revocation, key usage,
  modifications, expected policy and timestamp, each with its own status and code;
- diagnostics (internal reasons such as evidence classification details) are kept in the
  sealed report only and never exposed through the P0 view.

The persisted form is canonical JSON inside a ``validation-report`` envelope; it carries the
internal codes, which are mapped one by one to P0 ``Check.code`` values by ``P0_CODES``.

Formats (internal, versioned): 1 = E5b/E6 (no normative evaluation); 2 = E7c, which adds the
per-signature normative evidence (``policy_evidence``) and the normative context of the report
(``normative``). A format-1 report is decoded as such (``report_format`` 1, no evidence): it is
never presented as carrying an E7c evaluation. Each format is decoded strictly with its own key
set; a format-2 report missing a member is an integrity failure, never defaulted.
"""

import datetime as dt
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, cast

from signport_engine.clock import from_rfc3339, to_rfc3339
from signport_engine.errors import StateIntegrityError
from signport_engine.pdf import prior_signatures as pdfsig
from signport_engine.persistence.repository import ValidationStatus
from signport_engine.policies.icp_brasil import evaluator as normative
from signport_engine.policies.icp_brasil.evaluator import PolicyEvidence, RuleName, RuleResult
from signport_engine.validation import checks as C
from signport_engine.validation.checks import Check, CheckStatus, Decision

REPORT_FORMAT = 2
LEGACY_REPORT_FORMAT = 1  # E5b/E6, read-only
P0_CHECKS = (
    "integrity",
    "coverage",
    "chain",
    "validity_period",
    "revocation",
    "key_usage",
    "policy",
    "timestamp",
    "modifications",
)

# Codes introduced by E5b (report level).
COVERAGE_INCOMPLETE = "COVERAGE_INCOMPLETE"
MODIFICATIONS_NOT_EVALUATED = "MODIFICATIONS_NOT_EVALUATED"  # pre-E6 reports only (kept to decode them)
POLICY_NOT_EVALUATED = "POLICY_NOT_EVALUATED"  # ICP-Brasil policy is E7: never "passed" before
EXPECTED_CERTIFICATE_MISMATCH = "EXPECTED_CERTIFICATE_MISMATCH"
SIGNER_CERTIFICATE_EXTERNAL = "SIGNER_CERTIFICATE_EXTERNAL"
NOT_EVALUATED = "NOT_EVALUATED"
TIMESTAMP_NOT_EVALUATED = "TIMESTAMP_NOT_EVALUATED"  # present, not validated: never temporal evidence

# Internal code -> P0 Check.code. Explicit and closed: an unmapped code cannot reach a report.
P0_CODES: Mapping[str, str] = {
    code: code
    for code in (
        C.CHAIN_NOT_FOUND,
        C.CHAIN_INVALID,
        C.CHAIN_NOT_EVALUATED,
        C.WEAK_ALGORITHM,
        C.WEAK_KEY,
        C.CERT_EXPIRED,
        C.CERT_NOT_YET_VALID,
        C.VALIDITY_NOT_EVALUATED,
        C.KEY_USAGE_INVALID,
        C.KEY_USAGE_FORBIDDEN,
        C.EXTENDED_KEY_USAGE_INVALID,
        C.REVOKED,
        C.CERTIFICATE_ON_HOLD,
        C.REVOCATION_REJECTED_BY_LIBRARY,
        C.REVOCATION_SOURCE_UNAVAILABLE,
        C.REVOCATION_EVIDENCE_INVALID,
        C.REVOCATION_EVIDENCE_NOT_CURRENT,
        C.REVOCATION_EVIDENCE_CONFLICT,
        C.REVOCATION_STATUS_UNKNOWN,
        C.REVOCATION_CHECK_FAILED,
        C.REVOCATION_NOT_EVALUATED,
        C.DIGEST_MISMATCH,
        C.SIGNATURE_INVALID,
        C.TRUST_CHECK_FAILED,
        COVERAGE_INCOMPLETE,
        MODIFICATIONS_NOT_EVALUATED,
        POLICY_NOT_EVALUATED,
        EXPECTED_CERTIFICATE_MISMATCH,
        SIGNER_CERTIFICATE_EXTERNAL,
        NOT_EVALUATED,
        TIMESTAMP_NOT_EVALUATED,
        # E6b: structure per revision and modifications (pdf/prior_signatures.py)
        pdfsig.BYTE_RANGE_INVALID,
        pdfsig.SIGNATURE_STRUCTURE_INVALID,
        pdfsig.INTEGRITY_NOT_VERIFIED,
        pdfsig.MODIFICATION_NOT_PERMITTED,
        pdfsig.DOCMDP_VIOLATION,
        pdfsig.FIELDMDP_VIOLATION,
        pdfsig.MODIFICATION_UNCLASSIFIED,
        pdfsig.SIGNATURE_REMOVED,
        # E7c: normative policy evaluation (policies/icp_brasil/evaluator.py)
        *normative.CODES,
    )
}
_SHORT_TEXT = re.compile(r"^[^\x00-\x1f\x7f]{1,200}$")


def p0_code(code: str) -> str:
    try:
        return P0_CODES[code]
    except KeyError:
        raise ValueError(f"internal code {code!r} has no P0 mapping") from None


@dataclass(frozen=True)
class SignatureResult:
    field_name: str  # the name reported through P0 (possibly a deterministic substitute, D14)
    signer_certificate_sha256: str  # never invented: a signature without one is refused upstream
    checks: Mapping[str, Check]  # exactly P0_CHECKS
    decision: Decision
    diagnostics: tuple[str, ...] = ()
    policy_evidence: PolicyEvidence | None = None  # E7c (format 2); None in format-1 reports

    def __post_init__(self) -> None:
        # the expected-certificate identity failure (D4) is the only override of the evidence
        if (
            self.policy_evidence is not None
            and self.policy_evidence.check != self.checks.get("policy")
            and self.checks.get("policy") != Check.failed(EXPECTED_CERTIFICATE_MISMATCH)
        ):
            raise ValueError("the policy dimension must be the one the evidence supports")
        if tuple(self.checks) != P0_CHECKS:
            raise ValueError("a signature result carries exactly the P0 dimensions, in order")
        if not re.fullmatch(r"[0-9a-f]{64}", self.signer_certificate_sha256):
            raise ValueError("signer certificate fingerprint must be a SHA-256 hex digest")


@dataclass(frozen=True)
class ReportContext:
    """The context a historical report was produced in. It is sealed with the report and never
    recomputed, so a later trust-bundle or configuration change does not alter old reports."""

    trust_bundle_id: str
    trust_bundle_version: str
    trust_manifest_sha256: str
    profile: str
    revocation_source: str  # "offline" (E5a/E5b) or "online" (E5c, current-time only)
    evidence_sha256: tuple[str, ...]  # supplied (and, online, fetched) CRL/OCSP items
    expected_certificate_sha256: str | None = None

    def encode(self) -> dict[str, object]:
        return {
            "trust_bundle_id": self.trust_bundle_id,
            "trust_bundle_version": self.trust_bundle_version,
            "trust_manifest_sha256": self.trust_manifest_sha256,
            "profile": self.profile,
            "revocation_source": self.revocation_source,
            "evidence_sha256": list(self.evidence_sha256),
            "expected_certificate_sha256": self.expected_certificate_sha256,
        }

    @classmethod
    def decode(cls, doc: dict[str, Any]) -> "ReportContext":
        if set(doc) != set(cls("", "", "", "", "", ()).encode()):
            raise ValueError("unexpected context fields")
        if doc["revocation_source"] not in ("offline", "online"):
            raise ValueError("unknown revocation mode")
        expected = doc["expected_certificate_sha256"]
        return cls(
            trust_bundle_id=_text(doc["trust_bundle_id"]),
            trust_bundle_version=_text(doc["trust_bundle_version"]),
            trust_manifest_sha256=_text(doc["trust_manifest_sha256"]),
            profile=_text(doc["profile"]),
            revocation_source=_text(doc["revocation_source"]),
            evidence_sha256=tuple(_text(e) for e in doc["evidence_sha256"]),
            expected_certificate_sha256=_text(expected) if expected is not None else None,
        )


@dataclass(frozen=True)
class NormativeContext:
    """The normative context one report was evaluated with (E7c), sealed with it: the registry,
    the operator's policy bundle and the accepted, re-authenticated LPA at ``evaluated_at`` (the
    report's ``checked_at``: one instant for every dimension). No personal data."""

    registry_sha256: str
    evaluated_at: dt.datetime
    context_status: str  # policies.icp_brasil.state.ContextStatus value
    context_reason: str
    policy_bundle_manifest_sha256: str | None = None
    lpa_sha256: str | None = None
    lpa_next_update: dt.datetime | None = None
    lpa_sequence: int | None = None

    def encode(self) -> dict[str, object]:
        return {
            "registry_sha256": self.registry_sha256,
            "evaluated_at": to_rfc3339(self.evaluated_at),
            "context_status": self.context_status,
            "context_reason": self.context_reason,
            "policy_bundle_manifest_sha256": self.policy_bundle_manifest_sha256,
            "lpa_sha256": self.lpa_sha256,
            "lpa_next_update": to_rfc3339(self.lpa_next_update) if self.lpa_next_update else None,
            "lpa_sequence": self.lpa_sequence,
        }

    @classmethod
    def decode(cls, doc: dict[str, Any]) -> "NormativeContext":
        if set(doc) != _NORMATIVE_KEYS:
            raise ValueError("unexpected normative context fields")
        sequence = doc["lpa_sequence"]
        if sequence is not None and (not isinstance(sequence, int) or isinstance(sequence, bool)):
            raise ValueError("bad LPA sequence")
        return cls(
            registry_sha256=_text(doc["registry_sha256"]),
            evaluated_at=from_rfc3339(_text(doc["evaluated_at"])),
            context_status=_text(doc["context_status"]),
            context_reason=_text(doc["context_reason"]),
            policy_bundle_manifest_sha256=_optional_text(doc["policy_bundle_manifest_sha256"]),
            lpa_sha256=_optional_text(doc["lpa_sha256"]),
            lpa_next_update=from_rfc3339(_text(doc["lpa_next_update"])) if doc["lpa_next_update"] else None,
            lpa_sequence=sequence,
        )


_NORMATIVE_KEYS = {
    "registry_sha256",
    "evaluated_at",
    "context_status",
    "context_reason",
    "policy_bundle_manifest_sha256",
    "lpa_sha256",
    "lpa_next_update",
    "lpa_sequence",
}


def _encode_evidence(e: PolicyEvidence) -> dict[str, object]:
    return {
        "check": [e.check.status.value, e.check.code],
        "policy_oid": e.policy_oid,
        "policy_internal_id": e.policy_internal_id,
        "policy_version": e.policy_version,
        "registry_sha256": e.registry_sha256,
        "rules": [[r.rule.value, r.check.status.value, r.check.code] for r in e.rules],
        "diagnostics": list(e.diagnostics),
    }


_EVIDENCE_KEYS = {
    "check",
    "policy_oid",
    "policy_internal_id",
    "policy_version",
    "registry_sha256",
    "rules",
    "diagnostics",
}


def _decode_check(raw: object) -> Check:
    if not isinstance(raw, list) or len(raw) != 2:  # pyright: ignore[reportUnknownArgumentType]
        raise ValueError("bad check")
    status, code = cast(list[Any], raw)
    return Check(CheckStatus(status), _optional_text(code))


def _decode_evidence(doc: dict[str, Any]) -> PolicyEvidence:
    if set(doc) != _EVIDENCE_KEYS:
        raise ValueError("unexpected policy evidence fields")
    rules: list[RuleResult] = []
    for item in doc["rules"]:
        if not isinstance(item, list) or len(item) != 3:  # pyright: ignore[reportUnknownArgumentType]
            raise ValueError("bad rule")
        name, status, code = cast(list[Any], item)
        rules.append(RuleResult(RuleName(name), Check(CheckStatus(status), _optional_text(code))))
    return PolicyEvidence(
        check=_decode_check(doc["check"]),
        policy_oid=_optional_text(doc["policy_oid"]),
        policy_internal_id=_optional_text(doc["policy_internal_id"]),
        policy_version=_optional_text(doc["policy_version"]),
        registry_sha256=_optional_text(doc["registry_sha256"]),
        rules=tuple(rules),
        diagnostics=tuple(_text(d) for d in doc["diagnostics"]),
    )


@dataclass(frozen=True)
class ValidationReport:
    validation_id: str
    status: ValidationStatus
    artifact_sha256: str
    decision: Decision | None
    signatures: tuple[SignatureResult, ...]
    trust_bundle_version: str
    checked_at: dt.datetime | None
    created_at: dt.datetime
    expected_policy: str | None = None
    diagnostics: tuple[str, ...] = field(default=())
    context: ReportContext | None = None  # always set by the service; sealed, never in the P0 view
    normative: NormativeContext | None = None  # E7c: set when a signature needed the LPA context
    report_format: int = REPORT_FORMAT  # LEGACY_REPORT_FORMAT only for reports decoded from storage

    def __post_init__(self) -> None:
        if self.report_format not in (REPORT_FORMAT, LEGACY_REPORT_FORMAT):
            raise ValueError("unknown report format")
        legacy = self.report_format == LEGACY_REPORT_FORMAT
        if legacy and (self.normative is not None or any(s.policy_evidence for s in self.signatures)):
            raise ValueError("a format-1 report carries no normative evaluation")
        completed = self.status is ValidationStatus.COMPLETED
        if completed != (self.decision is not None) or completed != (self.checked_at is not None):
            raise ValueError("completed reports carry a decision and checked_at; failed ones carry neither")
        if not completed and self.signatures:
            raise ValueError("a failed validation carries no signature results")
        if completed and not self.signatures and self.decision is not Decision.INVALID:
            raise ValueError("a document without signatures is invalid (D5)")

    # ------------------------------------------------------------------ P0 view
    def to_p0(self) -> dict[str, object]:
        out: dict[str, object] = {
            "validation_id": self.validation_id,
            "status": self.status.value,
            "artifact_sha256": self.artifact_sha256,
            "decision": self.decision.value if self.decision is not None else None,
            "signatures": [
                {
                    "field_name": s.field_name,
                    "signer_certificate_sha256": s.signer_certificate_sha256,
                    "decision": s.decision.value,
                    "checks": {name: _p0_check(s.checks[name]) for name in P0_CHECKS},
                }
                for s in self.signatures
            ],
            "trust_bundle_version": self.trust_bundle_version,
            "checked_at": to_rfc3339(self.checked_at) if self.checked_at else None,
        }
        if self.expected_policy is not None:
            out["policy"] = self.expected_policy
        return out

    # ------------------------------------------------------------------ persisted (sealed) form
    def encode(self) -> bytes:
        if self.report_format != REPORT_FORMAT:
            raise ValueError("only current-format reports are written")
        doc = {
            "format": REPORT_FORMAT,
            "validation_id": self.validation_id,
            "status": self.status.value,
            "artifact_sha256": self.artifact_sha256,
            "decision": self.decision.value if self.decision is not None else None,
            "trust_bundle_version": self.trust_bundle_version,
            "checked_at": to_rfc3339(self.checked_at) if self.checked_at else None,
            "created_at": to_rfc3339(self.created_at),
            "expected_policy": self.expected_policy,
            "diagnostics": list(self.diagnostics),
            "context": self.context.encode() if self.context is not None else None,
            "normative": self.normative.encode() if self.normative is not None else None,
            "signatures": [
                {
                    "field_name": s.field_name,
                    "signer_certificate_sha256": s.signer_certificate_sha256,
                    "decision": s.decision.value,
                    "checks": {n: [c.status.value, c.code] for n, c in s.checks.items()},
                    "diagnostics": list(s.diagnostics),
                    "policy_evidence": (
                        _encode_evidence(s.policy_evidence) if s.policy_evidence is not None else None
                    ),
                }
                for s in self.signatures
            ],
        }
        return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")

    @classmethod
    def decode(cls, data: bytes) -> "ValidationReport":
        """Strict: any unknown field, value or missing key is an integrity failure."""
        try:
            doc: dict[str, Any] = json.loads(data.decode("ascii"), object_pairs_hook=_no_duplicates)
            fmt = doc.pop("format")
            if isinstance(fmt, bool) or fmt not in (REPORT_FORMAT, LEGACY_REPORT_FORMAT):
                raise ValueError("unknown report format")
            current = fmt == REPORT_FORMAT
            if set(doc) != (_REPORT_KEYS | {"normative"} if current else _REPORT_KEYS):
                raise ValueError("unexpected report fields")
            signatures = tuple(_decode_signature(s, current=current) for s in doc["signatures"])
            normative_doc = doc["normative"] if current else None
            return cls(
                validation_id=_text(doc["validation_id"]),
                status=ValidationStatus(doc["status"]),
                artifact_sha256=_text(doc["artifact_sha256"]),
                decision=Decision(doc["decision"]) if doc["decision"] is not None else None,
                signatures=signatures,
                trust_bundle_version=_text(doc["trust_bundle_version"]),
                checked_at=from_rfc3339(doc["checked_at"]) if doc["checked_at"] else None,
                created_at=from_rfc3339(doc["created_at"]),
                expected_policy=doc["expected_policy"],
                diagnostics=tuple(_text(d) for d in doc["diagnostics"]),
                context=ReportContext.decode(doc["context"]) if doc["context"] is not None else None,
                normative=NormativeContext.decode(normative_doc) if normative_doc is not None else None,
                report_format=REPORT_FORMAT if current else LEGACY_REPORT_FORMAT,
            )
        except (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError):
            raise StateIntegrityError("validation report is malformed") from None


_REPORT_KEYS = {
    "validation_id",
    "status",
    "artifact_sha256",
    "decision",
    "trust_bundle_version",
    "checked_at",
    "created_at",
    "expected_policy",
    "diagnostics",
    "signatures",
    "context",
}


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key")
        out[key] = value
    return out


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("expected text")
    return value


def _optional_text(value: object) -> str | None:
    return None if value is None else _text(value)


_SIGNATURE_KEYS = {"field_name", "signer_certificate_sha256", "decision", "checks", "diagnostics"}


def _decode_signature(s: dict[str, Any], *, current: bool) -> SignatureResult:
    if set(s) != (_SIGNATURE_KEYS | {"policy_evidence"} if current else _SIGNATURE_KEYS):
        raise ValueError("unexpected signature fields")
    raw = s["checks"]
    if set(raw) != set(P0_CHECKS):
        raise ValueError("unexpected check names")
    checks = {name: Check(CheckStatus(raw[name][0]), raw[name][1]) for name in P0_CHECKS}  # P0 order
    return SignatureResult(
        field_name=_text(s["field_name"]),
        signer_certificate_sha256=_text(s["signer_certificate_sha256"]),
        checks=checks,
        decision=Decision(s["decision"]),
        diagnostics=tuple(_text(d) for d in s["diagnostics"]),
        policy_evidence=(
            _decode_evidence(s["policy_evidence"]) if current and s["policy_evidence"] is not None else None
        ),
    )


def _p0_check(check: Check) -> dict[str, str]:
    out = {"status": check.status.value}
    if check.code is not None:
        out["code"] = p0_code(check.code)
    return out


def reported_field_names(names: Sequence[str]) -> list[str]:
    """D14: deterministic substitutes for names that are not a valid P0 ``ShortText``
    (control characters or more than 200 characters). The real name is never altered for the
    structural analysis. Substitutes are unique and cannot collide with a valid real name."""
    out: list[str] = []
    taken = {n for n in names if _SHORT_TEXT.fullmatch(n)}
    for index, name in enumerate(names):
        if _SHORT_TEXT.fullmatch(name) and name not in out:
            out.append(name)
            continue
        digest = hashlib.sha256(name.encode("utf-8", "surrogatepass")).hexdigest()
        width = 12
        candidate = f"field-{index + 1}-{digest[:width]}"
        while candidate in taken or candidate in out:
            width += 4
            candidate = f"field-{index + 1}-{digest[:width]}"
        out.append(candidate)
    return out
