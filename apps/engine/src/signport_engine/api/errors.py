# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP errors of the Engine API (P1 E9): the P0 ``HttpError`` body, status and ``retryable``
taken from the canonical error registry (``packages/protocol/errors/registry.json``).

Messages are fixed per code: internal messages (SQLite, OpenSSL, pyHanko, cryptography, input
values) never reach the client. Unknown failures become INTERNAL_ERROR.
"""

from signport_engine.errors import EngineError

MESSAGES = {
    "VALIDATION_FAILED": "The request violates the contract.",
    "UNAUTHENTICATED": "Missing or invalid service credential.",
    "FORBIDDEN": "The request is not allowed on this transport or for this caller.",
    "NOT_FOUND": "Resource not found.",
    "CONFLICT": "The resource state does not allow this operation.",
    "IDEMPOTENCY_CONFLICT": "Idempotency-Key reused with a different request.",
    "PREPARATION_EXPIRED": "The preparation expired; prepare again.",
    "STORAGE_REF_INVALID": "Storage reference unknown or not authorized.",
    "DOCUMENT_HASH_MISMATCH": "The document does not match the expected SHA-256.",
    "DOCUMENT_INVALID": "The PDF is malformed, unsupported or exceeds a structural limit.",
    "CERTIFICATE_INVALID": "The certificate is invalid or not eligible.",
    "CERTIFICATE_MISMATCH": "The certificate differs from the one bound to the preparation.",
    "UNSUPPORTED_POLICY": "The signature policy is unknown or not available.",
    "UNSUPPORTED_ALGORITHM": "The digest or signature algorithm is not supported.",
    "SIGNATURE_INVALID": "The signature does not verify against the bound certificate.",
    "CMS_RESERVATION_EXCEEDED": "The CMS does not fit the reservation; prepare again.",
    "PAYLOAD_TOO_LARGE": "The request or the referenced document exceeds a configured limit.",
    "RATE_LIMITED": "Too many requests.",
    "INTERNAL_ERROR": "Unexpected failure.",
    "SERVICE_UNAVAILABLE": "The service or a required dependency is unavailable; retry later.",
}


class ApiError(Exception):
    """A contract error to return as ``HttpError`` (code from ``HttpErrorCode``)."""

    def __init__(self, code: str, details: tuple[dict[str, str], ...] = ()) -> None:
        super().__init__(code)
        self.code = code
        self.details = details

    @classmethod
    def from_engine(cls, error: EngineError) -> "ApiError":
        return cls(error.code.value)
