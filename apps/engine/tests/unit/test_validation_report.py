# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5b: report model invariants, strict sealed encoding and the explicit P0 code mapping."""

import dataclasses
import datetime as dt
import json
from typing import Any

import pytest

from signport_engine.errors import StateIntegrityError
from signport_engine.persistence.repository import ValidationStatus
from signport_engine.validation import checks as C
from signport_engine.validation.checks import Check, CheckStatus, Decision
from signport_engine.validation.report import P0_CHECKS, P0_CODES, SignatureResult, ValidationReport, p0_code

T = dt.datetime(2026, 11, 30, 12, tzinfo=dt.UTC)
SHA = "a" * 64


def sig(**over: object) -> SignatureResult:
    checks = {n: Check.passed() for n in P0_CHECKS} | {
        "policy": Check(CheckStatus.NOT_APPLICABLE),
        "timestamp": Check(CheckStatus.NOT_APPLICABLE),
    }
    base: dict[str, object] = {
        "field_name": "Sig1",
        "signer_certificate_sha256": SHA,
        "checks": checks,
        "decision": Decision.VALID,
        "diagnostics": ("library:ok",),
    }
    return SignatureResult(**(base | over))  # type: ignore[arg-type]


def report(**over: object) -> ValidationReport:
    base: dict[str, object] = {
        "validation_id": "01936f3c-0000-7000-8000-0000000000cc",
        "status": ValidationStatus.COMPLETED,
        "artifact_sha256": SHA,
        "decision": Decision.VALID,
        "signatures": (sig(),),
        "trust_bundle_version": "v1",
        "checked_at": T,
        "created_at": T,
    }
    return ValidationReport(**(base | over))  # type: ignore[arg-type]


def test_roundtrip_is_exact() -> None:
    r = report(diagnostics=("x",), expected_policy="icpbr-pades-rb")
    assert ValidationReport.decode(r.encode()) == r


@pytest.mark.parametrize(
    "over",
    [
        {"status": ValidationStatus.COMPLETED, "decision": None},  # completed needs a decision
        {"status": ValidationStatus.FAILED},  # failed carries no decision...
        {"status": ValidationStatus.FAILED, "decision": None, "checked_at": None},  # ...nor signatures
        {"signatures": (), "decision": Decision.INDETERMINATE},  # no signatures -> invalid (D5)
        {"checked_at": None},
    ],
)
def test_invariants(over: dict[str, object]) -> None:
    with pytest.raises(ValueError):  # noqa: PT011 - each case raises its own message
        report(**over)


def test_signature_needs_all_dimensions_and_a_real_fingerprint() -> None:
    with pytest.raises(ValueError, match="P0 dimensions"):
        sig(checks={"integrity": Check.passed()})
    with pytest.raises(ValueError, match="fingerprint"):
        sig(signer_certificate_sha256="not-a-hash")


def _mutate(doc: dict[str, Any], case: str) -> None:
    first: dict[str, Any] = doc["signatures"][0]
    if case == "extra":
        doc["extra"] = 1
    elif case == "format":
        doc["format"] = 3
    elif case == "pending":
        doc["status"] = "pending"
    elif case == "missing_check":
        first["checks"].pop("policy")
    elif case == "bad_status":
        first["checks"]["integrity"][0] = "maybe"
    else:
        first["extra"] = True


@pytest.mark.parametrize(
    "case", ["extra", "format", "pending", "missing_check", "bad_status", "signature_extra"]
)
def test_decoding_is_strict(case: str) -> None:
    doc = json.loads(report().encode())
    _mutate(doc, case)
    with pytest.raises(StateIntegrityError):
        ValidationReport.decode(json.dumps(doc).encode())
    with pytest.raises(StateIntegrityError):
        ValidationReport.decode(b'{"format":1,"format":1}')


def test_p0_view_hides_diagnostics_and_maps_codes() -> None:
    checks = dict(sig().checks) | {"revocation": Check.indeterminate(C.REVOCATION_EVIDENCE_NOT_CURRENT)}
    r = report(
        signatures=(sig(checks=checks, decision=Decision.INDETERMINATE),), decision=Decision.INDETERMINATE
    )
    p0 = r.to_p0()
    assert "diagnostics" not in json.dumps(p0)
    assert p0["signatures"][0]["checks"]["revocation"] == {  # type: ignore[index]
        "status": "indeterminate",
        "code": "REVOCATION_EVIDENCE_NOT_CURRENT",
    }
    assert p0["checked_at"] == "2026-11-30T12:00:00Z"


def test_every_internal_code_has_an_explicit_p0_mapping() -> None:
    internal = {v for k, v in vars(C).items() if k.isupper() and isinstance(v, str)}
    internal -= {C.SIGNER_CERTIFICATE_MISSING}  # never reported: such a request is refused (D14)
    assert internal <= set(P0_CODES)
    assert all(len(code) <= 64 for code in P0_CODES.values())
    with pytest.raises(ValueError, match="no P0 mapping"):
        p0_code("UNMAPPED_CODE")
    _ = dataclasses
