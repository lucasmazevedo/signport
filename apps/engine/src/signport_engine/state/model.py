# SPDX-License-Identifier: AGPL-3.0-or-later
"""Explicit, versioned plaintext of the preparation-state envelope (no pickle).

The prepared PDF is stored separately as its own encrypted blob; the state carries
its SHA-256. Compatibility policy (REV-14): a preparation may only be completed by the
exact pyHanko version that created it (``COMPATIBLE_PYHANKO_VERSIONS`` lists extra
versions explicitly verified to produce identical CMS/PDF bytes; empty in P1).
Parsing is strict: exact member set, no duplicates, typed values, strict Base64.

Versions (E7b.1, errata E-1): ``v1`` carries no policy binding; ``v2`` adds the normative identity
of the policy the preparation was bound to (contract and internal id, OID, version, hash algorithm,
internal and file hash), the generation profile, the registry hash and the LPA context. A v1 state
is never reinterpreted as v2, missing members are never filled in, and unknown versions are refused.
"""

import base64
import binascii
import json
import re
from dataclasses import dataclass
from importlib.metadata import version
from typing import Any

from signport_engine.clock import from_rfc3339
from signport_engine.errors import StateIntegrityError
from signport_engine.pdf.external_signing import PreparedSignature

SCHEMA = "signport-engine/preparation-state/v1"
SCHEMA_V2 = "signport-engine/preparation-state/v2"
COMPATIBLE_PYHANKO_VERSIONS: frozenset[str] = frozenset()


def current_pyhanko_version() -> str:
    return version("pyhanko")


def is_compatible_pyhanko(stored: str) -> bool:
    return stored == current_pyhanko_version() or stored in COMPATIBLE_PYHANKO_VERSIONS


_STR = (
    "schema",
    "pyhanko_version",
    "field_name",
    "document_sha256",
    "prepared_pdf_sha256",
    "certificate_sha256",
    "digest_algorithm",
    "signature_algorithm",
    "byte_range_digest_b64",
    "signed_attrs_der_b64",
    "certificate_der_b64",
)
_INT = ("reserved_region_start", "reserved_region_end")
_KEYS = frozenset((*_STR, *_INT, "chain_der_b64"))
_POLICY = (
    "policy_id",
    "policy_internal_id",
    "policy_oid",
    "policy_version",
    "policy_hash_algorithm",
    "policy_hash_hex",
    "policy_file_sha256",
    "generation_profile",
    "policy_registry_sha256",
    "lpa_sha256",
    "lpa_next_update",
)
_KEYS_V2 = frozenset((*_KEYS, *_POLICY))
_PATTERNS = {
    "policy_id": re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$"),
    "policy_internal_id": re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$"),
    "policy_oid": re.compile(r"^[0-2](\.(0|[1-9][0-9]*))+$"),
    "policy_version": re.compile(r"^[0-9]+(\.[0-9]+){0,3}$"),
    "policy_hash_algorithm": re.compile(r"^[0-2](\.(0|[1-9][0-9]*))+$"),
    "policy_hash_hex": re.compile(r"^[0-9a-f]{64}$"),
    "policy_file_sha256": re.compile(r"^[0-9a-f]{64}$"),
    "generation_profile": re.compile(r"^[a-z0-9][a-z0-9-]{0,62}/[0-9]{1,6}$"),
    "policy_registry_sha256": re.compile(r"^[0-9a-f]{64}$"),
    "lpa_sha256": re.compile(r"^[0-9a-f]{64}$"),
    "lpa_next_update": re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"),
}


def _valid_member(name: str, value: object) -> bool:
    if not isinstance(value, str) or not _PATTERNS[name].fullmatch(value):
        return False
    if name == "lpa_next_update":  # a real instant, not only the shape of one (E7B1-R08)
        try:
            from_rfc3339(value)
        except ValueError:
            return False
    return True


@dataclass(frozen=True, slots=True)
class PolicyBinding:
    """Normative identity frozen with a v2 preparation (authenticated by the state AEAD)."""

    policy_id: str
    policy_internal_id: str
    policy_oid: str
    policy_version: str
    policy_hash_algorithm: str
    policy_hash_hex: str
    policy_file_sha256: str
    generation_profile: str
    policy_registry_sha256: str
    lpa_sha256: str
    lpa_next_update: str  # RFC 3339 UTC, as recorded in the accepted LPA


@dataclass(frozen=True, slots=True)
class DecodedState:
    prepared: PreparedSignature
    pyhanko_version: str
    schema: str
    policy: PolicyBinding | None  # None exactly for v1


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: object) -> bytes:
    if not isinstance(value, str):
        raise StateIntegrityError("state field is not a string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise StateIntegrityError("state field is not strict Base64") from None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise StateIntegrityError("duplicate member in state")
        out[k] = v
    return out


def encode_state(prepared: PreparedSignature, policy: PolicyBinding | None = None) -> bytes:
    """v1 without ``policy``; v2 with it (the only producer of v2 is AD-RB generation, E7b.2)."""
    doc: dict[str, Any] = {
        "schema": SCHEMA if policy is None else SCHEMA_V2,
        "pyhanko_version": current_pyhanko_version(),
        "field_name": prepared.field_name,
        "document_sha256": prepared.document_sha256,
        "prepared_pdf_sha256": prepared.prepared_pdf_sha256,
        "byte_range_digest_b64": _b64(prepared.byte_range_digest),
        "reserved_region_start": prepared.reserved_region_start,
        "reserved_region_end": prepared.reserved_region_end,
        "signed_attrs_der_b64": _b64(prepared.signed_attrs_der),
        "certificate_der_b64": _b64(prepared.certificate_der),
        "chain_der_b64": [_b64(c) for c in prepared.chain_der],
        "certificate_sha256": prepared.certificate_sha256,
        "digest_algorithm": prepared.digest_algorithm,
        "signature_algorithm": prepared.signature_algorithm,
    }
    if policy is not None:
        for name in _POLICY:
            value = getattr(policy, name)
            if not _valid_member(name, value):
                raise StateIntegrityError(f"invalid policy binding member: {name}")
            doc[name] = value
    return json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")


def decode_state(data: bytes, prepared_pdf: bytes) -> tuple[PreparedSignature, str]:
    """Return the prepared signature and the pyHanko version that produced it (v1 or v2)."""
    decoded = decode_state_document(data, prepared_pdf)
    return decoded.prepared, decoded.pyhanko_version


def decode_state_document(data: bytes, prepared_pdf: bytes) -> DecodedState:
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicates)
    except (UnicodeDecodeError, ValueError):
        raise StateIntegrityError("state is not valid JSON") from None
    if not isinstance(doc, dict):
        raise StateIntegrityError("unexpected state schema")
    schema = doc.get("schema")
    expected = {SCHEMA: _KEYS, SCHEMA_V2: _KEYS_V2}.get(schema) if isinstance(schema, str) else None
    if expected is None or frozenset(doc) != expected:
        raise StateIntegrityError("unexpected state schema")
    if not all(isinstance(doc[k], str) for k in _STR):
        raise StateIntegrityError("state string field has wrong type")
    if not all(type(doc[k]) is int and doc[k] >= 0 for k in _INT):
        raise StateIntegrityError("state integer field has wrong type")
    chain = doc["chain_der_b64"]
    if not isinstance(chain, list):
        raise StateIntegrityError("state chain has wrong type")
    prepared = PreparedSignature(
        field_name=doc["field_name"],
        document_sha256=doc["document_sha256"],
        prepared_pdf=prepared_pdf,
        prepared_pdf_sha256=doc["prepared_pdf_sha256"],
        byte_range_digest=_unb64(doc["byte_range_digest_b64"]),
        reserved_region_start=doc["reserved_region_start"],
        reserved_region_end=doc["reserved_region_end"],
        signed_attrs_der=_unb64(doc["signed_attrs_der_b64"]),
        certificate_der=_unb64(doc["certificate_der_b64"]),
        chain_der=tuple(_unb64(c) for c in chain),  # pyright: ignore[reportUnknownVariableType]
        certificate_sha256=doc["certificate_sha256"],
        digest_algorithm=doc["digest_algorithm"],
        signature_algorithm=doc["signature_algorithm"],
    )
    policy: PolicyBinding | None = None
    if schema == SCHEMA_V2:
        for name in _POLICY:
            if not _valid_member(name, doc[name]):
                raise StateIntegrityError(f"invalid policy binding member: {name}")
        policy = PolicyBinding(**{name: doc[name] for name in _POLICY})
    return DecodedState(prepared, doc["pyhanko_version"], str(schema), policy)
