# SPDX-License-Identifier: AGPL-3.0-or-later
"""Internal check model. Mirrors P0 `Check`/`Decision` values; the JSON mapping is E5b.

Codes follow the P0 pattern ``^[A-Z][A-Z0-9_]*$`` (at most 64 characters).
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

_CODE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


class CheckStatus(StrEnum):
    PASSED = "passed"
    FAILED = "failed"
    INDETERMINATE = "indeterminate"
    NOT_APPLICABLE = "not_applicable"


class Decision(StrEnum):
    VALID = "valid"
    INVALID = "invalid"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True, slots=True)
class Check:
    status: CheckStatus
    code: str | None = None

    def __post_init__(self) -> None:
        if self.code is not None and not _CODE.fullmatch(self.code):
            raise ValueError(f"invalid check code {self.code!r}")
        if self.status is CheckStatus.PASSED and self.code is not None:
            raise ValueError("a passed check carries no code")

    @classmethod
    def passed(cls) -> "Check":
        return cls(CheckStatus.PASSED)

    @classmethod
    def failed(cls, code: str) -> "Check":
        return cls(CheckStatus.FAILED, code)

    @classmethod
    def indeterminate(cls, code: str) -> "Check":
        return cls(CheckStatus.INDETERMINATE, code)


def decide(checks: Iterable[Check]) -> Decision:
    """Any failed -> invalid; else any indeterminate -> indeterminate; else valid.

    ``not_applicable`` is neutral. An empty set of checks is never valid.
    """
    statuses = [c.status for c in checks]
    if not statuses or all(s is CheckStatus.NOT_APPLICABLE for s in statuses):
        return Decision.INDETERMINATE
    if CheckStatus.FAILED in statuses:
        return Decision.INVALID
    if CheckStatus.INDETERMINATE in statuses:
        return Decision.INDETERMINATE
    return Decision.VALID


# Codes used by E5a (stable identifiers; documented in the E5a note).
CHAIN_NOT_FOUND = "CHAIN_NOT_FOUND"
CHAIN_INVALID = "CHAIN_INVALID"
CHAIN_NOT_EVALUATED = "CHAIN_NOT_EVALUATED"
WEAK_ALGORITHM = "WEAK_ALGORITHM"
WEAK_KEY = "WEAK_KEY"
CERT_EXPIRED = "CERT_EXPIRED"
CERT_NOT_YET_VALID = "CERT_NOT_YET_VALID"
VALIDITY_NOT_EVALUATED = "VALIDITY_NOT_EVALUATED"
KEY_USAGE_INVALID = "KEY_USAGE_INVALID"
KEY_USAGE_FORBIDDEN = "KEY_USAGE_FORBIDDEN"
EXTENDED_KEY_USAGE_INVALID = "EXTENDED_KEY_USAGE_INVALID"
REVOKED = "REVOKED"
REVOCATION_SOURCE_UNAVAILABLE = "REVOCATION_SOURCE_UNAVAILABLE"
REVOCATION_EVIDENCE_INVALID = "REVOCATION_EVIDENCE_INVALID"
REVOCATION_STATUS_UNKNOWN = "REVOCATION_STATUS_UNKNOWN"
REVOCATION_EVIDENCE_NOT_CURRENT = "REVOCATION_EVIDENCE_NOT_CURRENT"
REVOCATION_EVIDENCE_CONFLICT = "REVOCATION_EVIDENCE_CONFLICT"
CERTIFICATE_ON_HOLD = "CERTIFICATE_ON_HOLD"
# The library rejected the path as revoked, but no evidence item proves a permanent revocation
# or an applicable hold (e.g. it read an incoherent or unsupported item): failed, never "proven".
REVOCATION_REJECTED_BY_LIBRARY = "REVOCATION_REJECTED_BY_LIBRARY"
REVOCATION_CHECK_FAILED = "REVOCATION_CHECK_FAILED"
REVOCATION_NOT_EVALUATED = "REVOCATION_NOT_EVALUATED"
DIGEST_MISMATCH = "DIGEST_MISMATCH"
SIGNATURE_INVALID = "SIGNATURE_INVALID"
SIGNER_CERTIFICATE_MISSING = "SIGNER_CERTIFICATE_MISSING"
TRUST_CHECK_FAILED = "TRUST_CHECK_FAILED"
