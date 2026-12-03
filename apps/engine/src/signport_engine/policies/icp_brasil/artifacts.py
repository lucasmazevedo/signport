# SPDX-License-Identifier: AGPL-3.0-or-later
"""Strict parsing of the official policy artifacts (PA and LPA), never trusted by default.

A PA (RFC 3125 / ETSI TR 102 272 ``SignaturePolicy``) and the LPA (ITI ``LPAv2.asn``:
``LPA ::= SEQUENCE { version Version DEFAULT v2(0), policyInfos SEQUENCE OF PolicyInfo,
nextUpdate GeneralizedTime }``) are untrusted input until verified. Parsing is DER-strict:
definite minimal lengths, no trailing bytes, bounded size, depth and node count. Values are
compared with the registry; nothing here decides whether a policy may be used.
"""

import datetime as dt
import hashlib
import hmac
from dataclasses import dataclass

from asn1crypto import core

from signport_engine.policies.icp_brasil.registry import SHA256_OID, SignaturePolicy

MAX_PA_BYTES = 64 * 1024
MAX_LPA_BYTES = 1024 * 1024
MAX_LPA_ENTRIES = 1000
_MAX_DEPTH = 32
_MAX_NODES = 20_000
MANDATED_PDF_ENTRIES_OID = "2.16.76.1.8.1"  # br-ext-mandatedPdfSigDicEntries

_SEQUENCE, _SET, _OID_TAG, _OCTET, _UTF8, _IA5, _GENTIME, _INTEGER = (
    0x30,
    0x31,
    0x06,
    0x04,
    0x0C,
    0x16,
    0x18,
    0x02,
)


class ArtifactError(ValueError):
    """The artifact is malformed, inconsistent or does not match the registry."""


@dataclass(frozen=True, slots=True)
class _Node:
    tag: int
    start: int  # offset of the tag byte
    content: int  # offset of the first content byte
    end: int  # offset after the content


def _node(data: bytes, offset: int, limit: int) -> _Node:
    if offset + 2 > limit:
        raise ArtifactError("truncated DER")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ArtifactError("high-tag-number form is not supported")
    first = data[offset + 1]
    pos = offset + 2
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise ArtifactError("indefinite length is not DER")
    else:
        count = first & 0x7F
        if count > 4 or pos + count > limit:
            raise ArtifactError("unsupported DER length")
        length = int.from_bytes(data[pos : pos + count], "big")
        if data[pos] == 0 or length < 0x80:
            raise ArtifactError("non-minimal DER length")
        pos += count
    if pos + length > limit:
        raise ArtifactError("DER length exceeds the data")
    return _Node(tag, offset, pos, pos + length)


class _Walker:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.nodes = 0

    def root(self) -> _Node:
        node = _node(self.data, 0, len(self.data))
        if node.end != len(self.data):
            raise ArtifactError("trailing bytes after the DER value")
        return node

    def children(self, parent: _Node) -> list[_Node]:
        out: list[_Node] = []
        pos = parent.content
        while pos < parent.end:
            child = _node(self.data, pos, parent.end)
            self.nodes += 1
            if self.nodes > _MAX_NODES:
                raise ArtifactError("too many DER nodes")
            out.append(child)
            pos = child.end
        return out

    def raw(self, node: _Node) -> bytes:
        return self.data[node.start : node.end]

    def value(self, node: _Node) -> bytes:
        return self.data[node.content : node.end]


def _expect(node: _Node, tag: int, what: str) -> _Node:
    if node.tag != tag:
        raise ArtifactError(f"unexpected DER type for {what}")
    return node


def _oid(w: _Walker, node: _Node) -> str:
    _expect(node, _OID_TAG, "object identifier")
    try:
        return core.ObjectIdentifier.load(w.raw(node), strict=True).dotted
    except ValueError:
        raise ArtifactError("malformed object identifier") from None


def _gentime(w: _Walker, node: _Node) -> dt.datetime:
    _expect(node, _GENTIME, "GeneralizedTime")
    text = w.value(node).decode("ascii", errors="replace")
    if len(text) != 15 or not text.endswith("Z") or not text[:-1].isdigit():
        raise ArtifactError("GeneralizedTime must be YYYYMMDDHHMMSSZ")
    try:
        return dt.datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=dt.UTC)
    except ValueError:
        raise ArtifactError("invalid GeneralizedTime") from None


def _utf8(w: _Walker, node: _Node) -> str:
    _expect(node, _UTF8, "UTF8String")
    try:
        return w.value(node).decode("utf-8")
    except UnicodeDecodeError:
        raise ArtifactError("invalid UTF8String") from None


def _find_extension(w: _Walker, node: _Node, oid: str, depth: int, found: list[bytes]) -> None:
    """Collect every ``SEQUENCE { OID, [BOOLEAN], OCTET STRING }`` extension with ``oid``."""
    if depth > _MAX_DEPTH:
        raise ArtifactError("DER nesting too deep")
    if not node.tag & 0x20:  # primitive
        return
    kids = w.children(node)
    is_extension = node.tag == _SEQUENCE and len(kids) >= 2 and kids[0].tag == _OID_TAG
    if is_extension and kids[-1].tag == _OCTET and _oid(w, kids[0]) == oid:
        found.append(w.value(kids[-1]))
        return
    for kid in kids:
        _find_extension(w, kid, oid, depth + 1, found)


@dataclass(frozen=True, slots=True)
class PolicyArtifact:
    oid: str
    file_sha256: str
    hash_algorithm: str
    internal_hash: str  # embedded signPolicyHash, equal to the recomputed one
    signing_period: tuple[dt.datetime, dt.datetime | None]
    mandated_pdf_entries: tuple[tuple[str, str | None], ...]


def _pdf_entries(raw: bytes) -> tuple[tuple[str, str | None], ...]:
    w = _Walker(raw)
    root = _expect(w.root(), _SEQUENCE, "MandatedPdfSigDicEntries")
    entries: list[tuple[str, str | None]] = []
    for entry in w.children(root):
        parts = w.children(_expect(entry, _SEQUENCE, "PdfEntry"))
        if not 1 <= len(parts) <= 2:
            raise ArtifactError("malformed PdfEntry")
        name = _utf8(w, parts[0])
        value: str | None = None
        if len(parts) == 2:
            inner = _Walker(w.value(_expect(parts[1], _OCTET, "PdfEntry value")))
            value = _utf8(inner, inner.root())
        entries.append((name, value))
    names = [n for n, _ in entries]
    if len(set(names)) != len(names):
        raise ArtifactError("duplicate PdfEntry id")
    return tuple(entries)


def parse_policy_artifact(der: bytes) -> PolicyArtifact:
    if not der or len(der) > MAX_PA_BYTES:
        raise ArtifactError("policy artifact size out of bounds")
    w = _Walker(der)
    top = w.children(_expect(w.root(), _SEQUENCE, "SignaturePolicy"))
    if len(top) != 3:
        raise ArtifactError("SignaturePolicy must carry hash algorithm, info and hash")
    alg = w.children(_expect(top[0], _SEQUENCE, "signPolicyHashAlg"))
    if not 1 <= len(alg) <= 2:
        raise ArtifactError("malformed signPolicyHashAlg")
    hash_algorithm = _oid(w, alg[0])
    if hash_algorithm != SHA256_OID:
        raise ArtifactError("unsupported policy hash algorithm")
    info = w.children(_expect(top[1], _SEQUENCE, "signPolicyInfo"))
    if len(info) < 5:
        raise ArtifactError("malformed signPolicyInfo")
    oid = _oid(w, info[0])
    _gentime(w, info[1])  # dateOfIssue
    validation_policy = w.children(_expect(info[4], _SEQUENCE, "signatureValidationPolicy"))
    if not validation_policy:
        raise ArtifactError("malformed signatureValidationPolicy")
    period = w.children(_expect(validation_policy[0], _SEQUENCE, "signingPeriod"))
    if not 1 <= len(period) <= 2:
        raise ArtifactError("malformed signingPeriod")
    not_before = _gentime(w, period[0])
    not_after = _gentime(w, period[1]) if len(period) == 2 else None
    embedded = w.value(_expect(top[2], _OCTET, "signPolicyHash"))
    computed = hashlib.sha256(der[top[0].start : top[1].end]).digest()  # without outer T and L
    if len(embedded) != 32 or not hmac.compare_digest(embedded, computed):
        raise ArtifactError("embedded policy hash does not match the recomputed one")
    found: list[bytes] = []
    _find_extension(w, top[1], MANDATED_PDF_ENTRIES_OID, 0, found)
    if len(found) > 1 and len(set(found)) > 1:
        raise ArtifactError("ambiguous mandated PDF dictionary entries")
    entries = _pdf_entries(found[0]) if found else ()
    return PolicyArtifact(
        oid=oid,
        file_sha256=hashlib.sha256(der).hexdigest(),
        hash_algorithm=hash_algorithm,
        internal_hash=computed.hex(),
        signing_period=(not_before, not_after),
        mandated_pdf_entries=entries,
    )


def verify_policy_artifact(der: bytes, policy: SignaturePolicy) -> PolicyArtifact:
    """The provisioned PA is exactly the one the registry was built from (both hashes, OID,
    period and mandated dictionary values)."""
    if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), policy.file_sha256):
        raise ArtifactError(f"policy file hash differs from the registry: {policy.internal_id}")
    artifact = parse_policy_artifact(der)
    if artifact.oid != policy.oid:
        raise ArtifactError(f"policy OID differs from the registry: {policy.internal_id}")
    if not hmac.compare_digest(artifact.internal_hash, policy.internal_hash):
        raise ArtifactError(f"internal policy hash differs from the registry: {policy.internal_id}")
    if artifact.signing_period != policy.signing_period:
        raise ArtifactError(f"signing period differs from the registry: {policy.internal_id}")
    mandated = dict(artifact.mandated_pdf_entries)
    if mandated.get("Filter") != policy.pdf_filter or mandated.get("SubFilter") != policy.pdf_subfilter:
        raise ArtifactError(f"mandated /Filter or /SubFilter differs from the registry: {policy.internal_id}")
    return artifact


@dataclass(frozen=True, slots=True)
class LpaEntry:
    oid: str
    not_before: dt.datetime
    not_after: dt.datetime | None
    revoked_at: dt.datetime | None
    uri: str
    digest_algorithm: str
    digest: str  # hex SHA of the PA FILE (never the internal policy hash)


@dataclass(frozen=True, slots=True)
class Lpa:
    sha256: str
    next_update: dt.datetime
    entries: tuple[LpaEntry, ...]

    def entry(self, oid: str) -> LpaEntry | None:
        return next((e for e in self.entries if e.oid == oid), None)


def parse_lpa(der: bytes) -> Lpa:
    if not der or len(der) > MAX_LPA_BYTES:
        raise ArtifactError("LPA size out of bounds")
    w = _Walker(der)
    top = w.children(_expect(w.root(), _SEQUENCE, "LPA"))
    if top and top[0].tag == _INTEGER:
        # version is DEFAULT v2(0): DER never encodes the default, and no other version exists
        raise ArtifactError("unsupported or non-DER LPA version")
    if len(top) != 2:
        raise ArtifactError("LPA must carry policyInfos and nextUpdate")
    infos = w.children(_expect(top[0], _SEQUENCE, "policyInfos"))
    if not 1 <= len(infos) <= MAX_LPA_ENTRIES:
        raise ArtifactError("LPA entry count out of bounds")
    next_update = _gentime(w, top[1])
    entries: list[LpaEntry] = []
    for info in infos:
        parts = w.children(_expect(info, _SEQUENCE, "PolicyInfo"))
        if len(parts) not in (4, 5):
            raise ArtifactError("malformed PolicyInfo")
        period = w.children(_expect(parts[0], _SEQUENCE, "signingPeriod"))
        if not 1 <= len(period) <= 2:
            raise ArtifactError("malformed signingPeriod")
        revoked = _gentime(w, parts[1]) if len(parts) == 5 else None
        rest = parts[2:] if len(parts) == 5 else parts[1:]
        oid = _oid(w, rest[0])
        uri = w.value(_expect(rest[1], _IA5, "policyURI")).decode("ascii", errors="strict")
        digest_parts = w.children(_expect(rest[2], _SEQUENCE, "policyDigest"))
        if len(digest_parts) != 2:
            raise ArtifactError("malformed policyDigest")
        alg = w.children(_expect(digest_parts[0], _SEQUENCE, "digest algorithm"))
        if not 1 <= len(alg) <= 2:
            raise ArtifactError("malformed digest algorithm")
        digest_alg = _oid(w, alg[0])
        digest = w.value(_expect(digest_parts[1], _OCTET, "policy digest"))
        if digest_alg != SHA256_OID or len(digest) != 32:
            raise ArtifactError("unsupported LPA policy digest")
        not_before = _gentime(w, period[0])
        not_after = _gentime(w, period[1]) if len(period) == 2 else None
        if not_after is not None and not_after <= not_before:
            raise ArtifactError("LPA_ENTRY_INCOHERENT: signing period ends before it starts")
        entries.append(
            LpaEntry(
                oid=oid,
                not_before=not_before,
                not_after=not_after,
                revoked_at=revoked,
                uri=uri,
                digest_algorithm=digest_alg,
                digest=digest.hex(),
            )
        )
    oids = [e.oid for e in entries]
    if len(set(oids)) != len(oids):
        raise ArtifactError("LPA_DUPLICATE_POLICY: the LPA lists the same policy OID twice")
    return Lpa(sha256=hashlib.sha256(der).hexdigest(), next_update=next_update, entries=tuple(entries))


def check_lpa_against_registry(lpa: Lpa, registry: tuple[SignaturePolicy, ...]) -> None:
    """Every registry entry the LPA lists must agree on period and file digest (no ambiguity).

    E7B1-R06, kept apart:
    - an entry UNKNOWN to the registry (another format, a future version) is parsed with the same
      strictness but ignored here: it authorizes nothing (the registry has no entry for it) and
      does not invalidate the LPA;
    - a policy the client requests that is unknown to the registry is refused by the service;
    - a KNOWN entry that contradicts the registry (file digest or period) refuses the whole LPA:
      the immutable registry and the authenticated list disagree, so neither is trusted;
    - duplicated entries and malformed structure are refused by ``parse_lpa``.
    Registry entries absent from the LPA are simply not usable (``state.policy_status``)."""
    for policy in registry:
        entry = lpa.entry(policy.oid)
        if entry is None:
            continue
        if not hmac.compare_digest(entry.digest, policy.file_sha256):
            raise ArtifactError(f"LPA_POLICY_DIGEST_MISMATCH: file digest differs: {policy.internal_id}")
        if (entry.not_before, entry.not_after) != policy.signing_period:
            raise ArtifactError(f"LPA_POLICY_PERIOD_MISMATCH: signing period differs: {policy.internal_id}")
