# SPDX-License-Identifier: AGPL-3.0-or-later
"""Immutable, versioned registry of ICP-Brasil signature policies (ADR-0015, D-01/D-04).

Every value below was copied from an official artifact whose SHA-256 matched the hash the ITI
publishes next to it (``docs/references/icp-brasil/sources.json``):

- ``internal_hash``: the PA's own ``signPolicyHash`` (SHA-256 over the DER of
  ``signPolicyHashAlg || signPolicyInfo``, RFC 3125 §3.1; ETSI TS 101 733 §5.8.1). This is the
  value placed in ``sigPolicyHash`` (DOC-ICP-15.03 v9.1, Table A.1, note 2).
- ``file_sha256``: SHA-256 of the PA file. It authenticates a provisioned file and is compared
  with the LPA ``policyDigest``. It is NEVER placed in a signature.

Entries are never edited or removed: a changed rule is a new entry. Revocation and expiry are
not stored here; they come from an authenticated LPA at a given moment (``state.py``).
"""

import datetime as dt
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from asn1crypto import algos, cms, core
from pyhanko.sign.ades.cades_asn1 import (
    SignaturePolicyId,
    SignaturePolicyIdentifier,
    SigPolicyQualifierInfo,
    SigPolicyQualifierInfos,
)

SHA256_OID = "2.16.840.1.101.3.4.2.1"
CONTENT_TYPE_OID = "1.2.840.113549.1.9.3"
MESSAGE_DIGEST_OID = "1.2.840.113549.1.9.4"
SIGNING_TIME_OID = "1.2.840.113549.1.9.5"
SIGNING_CERTIFICATE_OID = "1.2.840.113549.1.9.16.2.12"
SIGNING_CERTIFICATE_V2_OID = "1.2.840.113549.1.9.16.2.47"
SIG_POLICY_ID_OID = "1.2.840.113549.1.9.16.2.15"
SIGNER_LOCATION_OID = "1.2.840.113549.1.9.16.2.17"
ADBE_REVOCATION_OID = "1.2.840.113583.1.1.8"
SHA256_WITH_RSA_OID = "1.2.840.113549.1.1.11"
SHA512_WITH_RSA_OID = "1.2.840.113549.1.1.13"

# ICP-Brasil roots (certificate DER SHA-256), byte-identical to the anchors embedded in the PAs.
ROOT_V2 = "fb47d92a9909fd4fa9bec02737543e1f3514ced747407a8d9cfa397b0915067c"  # expired 2023-06-21
ROOT_V5 = "caa53fc6091c6951887c976e378f6ef89aa6377c55d97b6475422b71ed7e9b17"
ROOT_V12 = "d8478e37ce19c690cf657381e68fe600e4e1a042536830f06847e03e554c4b01"

# Generation profiles whose frozen preparations this build can complete (state v2). A profile is
# added here only after proving byte-identical CMS/PDF output (same rule as pyHanko, REV-14).
ADRB_PADES_PROFILE = "adrb-pades/1"
COMPATIBLE_GENERATION_PROFILES: frozenset[str] = frozenset({ADRB_PADES_PROFILE})

_OID = re.compile(r"^[0-2](\.(0|[1-9][0-9]*))+$")
_ID = re.compile(r"^[a-z0-9][a-z0-9.-]{0,63}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")


class Support(StrEnum):
    """Static support of an entry. Revoked/expired are evaluated at a moment against the LPA."""

    GENERATION = "generation"  # designed for generation (enabled separately: ``generation_enabled``)
    VALIDATION = "validation"  # normative validation implemented (E7c)
    RECOGNIZED = "recognized"  # known, deliberately not implemented


@dataclass(frozen=True, slots=True)
class SignaturePolicy:
    contract_id: str | None  # P0 PolicyId ("icpbr-pades-rb") or None when not exposed
    internal_id: str  # immutable, e.g. "icpbr-pades-rb-1.3"
    name: str
    oid: str
    version: str
    format: str  # "PAdES"
    signing_period: tuple[dt.datetime, dt.datetime]
    hash_algorithm: str  # OID of the policy hash algorithm
    internal_hash: str  # hex, goes into sigPolicyHash
    file_sha256: str  # hex, authenticates the PA file; matches the LPA policyDigest
    url: str
    pdf_filter: str  # mandated /Filter value, exactly as in br-ext-mandatedPdfSigDicEntries
    pdf_subfilter: str  # mandated /SubFilter value
    generation_profile: str | None
    mandatory_signed_attributes: tuple[str, ...]
    forbidden_signed_attributes: tuple[str, ...]
    signature_algorithms: tuple[tuple[str, int], ...]  # (OID, minimum key bits) allowed by the PA
    trust_anchors: tuple[str, ...]  # root certificate SHA-256 allowed by the PA
    support: frozenset[Support]
    generation_enabled: bool = False  # E7b.2: True only for the AD-RB 1.3 generation entry


def _utc(text: str) -> dt.datetime:
    return dt.datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=dt.UTC)


_ADRB_NAME = "POLITICA ICP-BRASIL PARA ASSINATURA DIGITAL COM REFERENCIA BASICA NO FORMATO PDF"
_MANDATORY = (CONTENT_TYPE_OID, MESSAGE_DIGEST_OID, SIGNING_CERTIFICATE_V2_OID, SIG_POLICY_ID_OID)
_FORBIDDEN = (SIGNING_TIME_OID, SIGNING_CERTIFICATE_OID, SIGNER_LOCATION_OID, ADBE_REVOCATION_OID)
_RSA_ONLY = ((SHA256_WITH_RSA_OID, 2048), (SHA512_WITH_RSA_OID, 2048))
_RSA_ECDSA_EDDSA = (
    (SHA256_WITH_RSA_OID, 2048),
    ("1.2.840.10045.4.3.2", 256),  # sha256WithECDSA
    (SHA512_WITH_RSA_OID, 2048),
    ("1.2.840.10045.4.3.4", 256),  # sha512WithECDSA
    ("1.3.101.112", 256),  # Ed25519
    ("1.3.101.114", 256),  # Ed25519ph (OID as listed by DOC-ICP-15.03 v9.1)
    ("1.3.101.113", 456),  # Ed448
    ("1.3.101.115", 456),  # Ed448ph (OID as listed by DOC-ICP-15.03 v9.1)
)


def _adrb(
    version: str,
    oid: str,
    period: tuple[str, str],
    internal: str,
    file_sha: str,
    *,
    filters: tuple[str, str] = ("PBAD_PAdES", "PBAD.PAdES"),
    algorithms: tuple[tuple[str, int], ...],
    anchors: tuple[str, ...],
    support: frozenset[Support],
    profile: str | None = None,
    enabled: bool = False,
) -> SignaturePolicy:
    tag = version.replace(".", "_")
    return SignaturePolicy(
        contract_id="icpbr-pades-rb" if Support.GENERATION in support else None,
        internal_id=f"icpbr-pades-rb-{version}",
        name=f"{_ADRB_NAME}, versão {version}",
        oid=oid,
        version=version,
        format="PAdES",
        signing_period=(_utc(period[0]), _utc(period[1])),
        hash_algorithm=SHA256_OID,
        internal_hash=internal,
        file_sha256=file_sha,
        url=f"http://politicas.icpbrasil.gov.br/PA_PAdES_AD_RB_v{tag}.der",
        pdf_filter=filters[0],
        pdf_subfilter=filters[1],
        generation_profile=profile,
        mandatory_signed_attributes=_MANDATORY,
        forbidden_signed_attributes=_FORBIDDEN,
        signature_algorithms=algorithms,
        trust_anchors=anchors,
        support=support,
        generation_enabled=enabled,
    )


POLICIES: tuple[SignaturePolicy, ...] = (
    _adrb(
        "1.0",
        "2.16.76.1.7.1.11.1",
        ("20150825000000Z", "20290302000000Z"),
        "501d69b4b71fc6e57323c2c74131a9c8c62409be378ba788dc288555611b9e58",
        "739a8249a24b681e4b2280e16055d254b26b684a7ac7bc0e5aca234cc0506bbd",
        algorithms=_RSA_ONLY,
        anchors=(ROOT_V2, ROOT_V5),
        support=frozenset({Support.RECOGNIZED}),
    ),
    _adrb(
        "1.1",
        "2.16.76.1.7.1.11.1.1",
        ("20180514000000Z", "20290302000000Z"),
        "44fc5816eb2d705d8c8f022a7f93b3fb49edfae1a7b9149ef6fab833e9bb63f8",
        "95752d26ca974d46675ae7fb787b606a71ea941f26b59f6b6a321f97d63b9cb1",
        algorithms=_RSA_ONLY,
        anchors=(ROOT_V2, ROOT_V5),
        support=frozenset({Support.RECOGNIZED}),
    ),
    # Revoked on 2025-07-23 (Nota Técnica ITI 16/2025): Filter/SubFilter published WITH a trailing
    # space. The values are recorded exactly as published so the artifact check stays faithful.
    _adrb(
        "1.2",
        "2.16.76.1.7.1.11.1.2",
        ("20250612000000Z", "20371022000000Z"),
        "bf22358c963b52971f18c822d8529c5163fe55fa8eed1068d327adc6bc082ee2",
        "84ed4620c6531e4a4853adecc9e2496926c823418dd3141963ed9c4f9704a03d",
        filters=("PBAD_PAdES ", "PBAD.PAdES "),
        algorithms=_RSA_ECDSA_EDDSA,
        anchors=(ROOT_V5, ROOT_V12),
        support=frozenset({Support.RECOGNIZED}),
    ),
    _adrb(
        "1.3",
        "2.16.76.1.7.1.11.1.3",
        ("20250723000000Z", "20371022000000Z"),
        "23e4be4b9b362172e4ebb0e72b86a133ece5aad843d8651c6e38a0ba3f08fc60",
        "23da544aef71f7a75dc85fa6e17a83875741e4baef41ec178258a5c86ace54dd",
        algorithms=_RSA_ECDSA_EDDSA,
        anchors=(ROOT_V5, ROOT_V12),
        support=frozenset({Support.GENERATION, Support.VALIDATION}),  # E7c: normative validation
        profile=ADRB_PADES_PROFILE,
        enabled=True,  # E7b.2: AD-RB generation (still requires an accepted, authenticated LPA)
    ),
)


class RegistryError(ValueError):
    """The registry definition itself is inconsistent (a build defect, never a runtime input)."""


def check_registry(entries: Iterable[SignaturePolicy]) -> tuple[SignaturePolicy, ...]:
    """Structural invariants: unique ids and OIDs, well-formed values, one generation entry per
    contract id, hashes never interchangeable."""
    items = tuple(entries)
    if not items:
        raise RegistryError("empty registry")
    internal = [p.internal_id for p in items]
    oids = [p.oid for p in items]
    if len(set(internal)) != len(internal):
        raise RegistryError("duplicate internal policy id")
    if len(set(oids)) != len(oids):
        raise RegistryError("duplicate policy OID")
    generation: dict[str, str] = {}
    for p in items:
        if not _ID.fullmatch(p.internal_id) or not _OID.fullmatch(p.oid):
            raise RegistryError(f"malformed policy identity: {p.internal_id}")
        if not _OID.fullmatch(p.hash_algorithm) or p.hash_algorithm != SHA256_OID:
            raise RegistryError(f"unsupported policy hash algorithm: {p.internal_id}")
        if not _HEX.fullmatch(p.internal_hash) or not _HEX.fullmatch(p.file_sha256):
            raise RegistryError(f"malformed policy hash: {p.internal_id}")
        if p.internal_hash == p.file_sha256:
            raise RegistryError(f"internal and file hash must differ: {p.internal_id}")
        start, end = p.signing_period
        if start.tzinfo is None or end.tzinfo is None or not start < end:
            raise RegistryError(f"invalid signing period: {p.internal_id}")
        if not p.trust_anchors or not all(_HEX.fullmatch(a) for a in p.trust_anchors):
            raise RegistryError(f"invalid trust anchors: {p.internal_id}")
        if not p.support:
            raise RegistryError(f"no support state: {p.internal_id}")
        if Support.RECOGNIZED in p.support and len(p.support) != 1:
            raise RegistryError(f"recognized-only cannot also be supported: {p.internal_id}")
        if Support.GENERATION in p.support:
            if p.contract_id is None or p.generation_profile is None:
                raise RegistryError(f"generation entry without contract id or profile: {p.internal_id}")
            if p.contract_id in generation:
                raise RegistryError(f"two generation entries for {p.contract_id}")
            generation[p.contract_id] = p.internal_id
        elif p.generation_enabled or p.generation_profile is not None:
            raise RegistryError(f"generation fields on a non-generation entry: {p.internal_id}")
        if SIG_POLICY_ID_OID not in p.mandatory_signed_attributes:
            raise RegistryError(f"policy attribute not mandatory: {p.internal_id}")
        if set(p.mandatory_signed_attributes) & set(p.forbidden_signed_attributes):
            raise RegistryError(f"attribute both mandatory and forbidden: {p.internal_id}")
    return items


REGISTRY: tuple[SignaturePolicy, ...] = check_registry(POLICIES)


def _canonical(p: SignaturePolicy) -> dict[str, object]:
    return {
        "contract_id": p.contract_id,
        "internal_id": p.internal_id,
        "name": p.name,
        "oid": p.oid,
        "version": p.version,
        "format": p.format,
        "signing_period": [p.signing_period[0].isoformat(), p.signing_period[1].isoformat()],
        "hash_algorithm": p.hash_algorithm,
        "internal_hash": p.internal_hash,
        "file_sha256": p.file_sha256,
        "url": p.url,
        "pdf_filter": p.pdf_filter,
        "pdf_subfilter": p.pdf_subfilter,
        "generation_profile": p.generation_profile,
        "mandatory_signed_attributes": list(p.mandatory_signed_attributes),
        "forbidden_signed_attributes": list(p.forbidden_signed_attributes),
        "signature_algorithms": [list(a) for a in p.signature_algorithms],
        "trust_anchors": list(p.trust_anchors),
        "support": sorted(s.value for s in p.support),
        "generation_enabled": p.generation_enabled,
    }


def registry_sha256(entries: Iterable[SignaturePolicy] = REGISTRY) -> str:
    """Canonical hash of the registry content, recorded with every decision that used it."""
    doc = [_canonical(p) for p in sorted(entries, key=lambda p: p.internal_id)]
    raw = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return hashlib.sha256(raw).hexdigest()


def by_internal_id(internal_id: str, entries: Iterable[SignaturePolicy] = REGISTRY) -> SignaturePolicy | None:
    return next((p for p in entries if p.internal_id == internal_id), None)


def by_oid(oid: str, entries: Iterable[SignaturePolicy] = REGISTRY) -> SignaturePolicy | None:
    return next((p for p in entries if p.oid == oid), None)


def generation_entry(
    contract_id: str, entries: Iterable[SignaturePolicy] = REGISTRY
) -> SignaturePolicy | None:
    """The entry that generates ``contract_id`` (designed, not necessarily enabled)."""
    return next(
        (p for p in entries if p.contract_id == contract_id and Support.GENERATION in p.support), None
    )


def generation_enabled(contract_id: str, entries: Iterable[SignaturePolicy] = REGISTRY) -> bool:
    entry = generation_entry(contract_id, entries)
    return entry is not None and entry.generation_enabled


def policy_identifier(policy: SignaturePolicy) -> SignaturePolicyIdentifier:
    """The ``SignaturePolicyIdentifier`` value for ``policy``, built only from the registry: OID,
    the INTERNAL hash with a SHA-256 AlgorithmIdentifier WITHOUT parameters (RFC 5754 §2;
    DOC-ICP-15.03 A.1 note 3) and a single ``spuri`` qualifier with the PA URL (A.1 note 1)."""
    spid = SignaturePolicyId(
        {
            "sig_policy_id": policy.oid,
            "sig_policy_hash": algos.DigestInfo(
                {
                    "digest_algorithm": algos.DigestAlgorithm({"algorithm": "sha256", "parameters": None}),
                    "digest": bytes.fromhex(policy.internal_hash),
                }
            ),
            "sig_policy_qualifiers": SigPolicyQualifierInfos(
                [
                    SigPolicyQualifierInfo(
                        {"sig_policy_qualifier_id": "sp_uri", "sig_qualifier": core.IA5String(policy.url)}
                    )
                ]
            ),
        }
    )
    return SignaturePolicyIdentifier({"signature_policy_id": spid})


def expected_policy_attribute(policy: SignaturePolicy) -> bytes:
    """DER of the ``id-aa-ets-sigPolicyId`` attribute this registry expects for ``policy``
    (never derived from frozen or received attributes)."""
    value = policy_identifier(policy)
    attribute = cms.CMSAttribute({"type": SIG_POLICY_ID_OID, "values": [core.Any.load(value.dump())]})
    return attribute.dump(force=True)
