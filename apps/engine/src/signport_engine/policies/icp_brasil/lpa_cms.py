# SPDX-License-Identifier: AGPL-3.0-or-later
"""The two BER representations the LPA signature may take (ADR-0015, amendments of 2026-12).

The ITI republished ``LPA_PAdES.p7s`` on 2026-12-17 as an ATTACHED CMS SignedData: the LPA is embedded
in ``encapContentInfo`` and the wrappers use BER indefinite lengths with a segmented OCTET STRING.
On 2026-12-28 it republished it DETACHED, still with indefinite lengths on the same wrappers.
This module accepts exactly those two shapes, for the LPA signature only, and turns it into the detached
form that ``lpa._verify_detached`` has always verified, so there is a single verification path.

What it does, and what it never does:

- It reads the wrappers and the headers of their direct children with its own strict, bounded
  reader: a fixed grammar, single-byte tags, minimal lengths, indefinite lengths only on the
  wrappers listed below, no trailing data, no nested constructed segments, hard limits on size, depth
  and node count. It does not look inside a definite ``SignerInfo``, certificate or
  ``digestAlgorithms``: those bytes are copied unchanged and parsed afterwards by the same strict
  asn1crypto load that the detached path has always used.
- RFC 5652 allows BER in general (1 and 2) and requires DER for the signed attributes (5.3),
  over which the signature is computed (5.4). Those stay as they came: ``lpa`` checks that they are DER.
- When there is embedded content, it must be byte-for-byte the separately provisioned, hash-pinned LPA bytes.
  A difference is ``LPA_CONTENT_MISMATCH`` before any cryptography is evaluated.
- Everything the signature covers or identifies is copied verbatim and never re-encoded:
  ``version``, ``digestAlgorithms`` and ``signerInfos`` (hence ``signedAttrs`` and the signature value)
  must already be definite-length (the allowed-wrapper set refuses anything else; the explicit check
  below is a second barrier), and so must every certificate. Only the wrappers that no signature
  covers (ContentInfo, ``[0]``, SignedData, ``encapContentInfo`` and the ``certificates`` set, which
  is unsigned path material) are re-emitted with DER lengths, and the
  embedded content is dropped, which is exactly the detached form. The result is then verified by the
  unchanged detached path: messageDigest over the LPA bytes, signature over the original signed
  attributes, signer identity, role, trust path, revocation and freshness.
- ``crls`` or any unknown element, a second signer, an indefinite length anywhere else, a
  non-minimal or oversized length, and any other tag are refused as ``LPA_SIGNATURE_MALFORMED``.

A mathematically valid signature authenticates nothing by itself (see ``lpa``).
"""

from dataclasses import dataclass, replace

__all__ = [
    "AttachedCmsError",
    "detach_attached_cms",
    "has_indefinite_wrapper",
    "normalize_detached_cms",
    "require_canonical_attributes",
    "require_definite_lengths",
]

MAX_CMS_BYTES = 64 * 1024  # bundle.MAX_SIGNATURE_BYTES; checked again here
MAX_CONTENT_BYTES = 1024 * 1024  # artifacts.MAX_LPA_BYTES bound; the caller also compares exactly
MAX_SEGMENTS = 4096
MAX_DEPTH = 8
MAX_NODES = 4096
MAX_COVERED_DEPTH = 24
MAX_CERTIFICATES = 50  # bundle.MAX_ITEMS
_SEQUENCE, _SET, _OID, _INTEGER, _OCTET = 0x30, 0x31, 0x06, 0x02, 0x04
_OCTET_CONSTRUCTED = 0x24
_BOOLEAN, _APPLICATION = 0x01, 0x40
_CONTEXT_0, _CONTEXT_1 = 0xA0, 0xA1
_OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
_OID_DATA = bytes.fromhex("2a864886f70d010701")
_DER_LENGTH_BYTES = 4


class AttachedCmsError(ValueError):
    """``reason`` is a stable LPA reason code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _malformed() -> AttachedCmsError:
    return AttachedCmsError("LPA_SIGNATURE_MALFORMED")


@dataclass(frozen=True, slots=True)
class _Node:
    tag: int
    start: int  # first byte of the header
    body: int  # first content byte
    content_end: int  # one past the last content byte (end-of-contents octets excluded)
    end: int  # one past the node, end-of-contents octets included
    indefinite: bool


_INDEFINITE_WRAPPERS = frozenset({_SEQUENCE, _CONTEXT_0, _OCTET_CONSTRUCTED})
_NONE: frozenset[int] = frozenset()


def _read(data: bytes, pos: int, limit: int) -> _Node:
    """One header in ``data[pos:limit]``. Single-byte tags, minimal lengths. For an indefinite
    length ``end`` and ``content_end`` are provisional until ``_open`` closes the node."""
    if pos + 2 > limit:
        raise _malformed()
    tag = data[pos]
    if tag & 0x1F == 0x1F:
        raise _malformed()  # high tag numbers never occur in this structure
    first = data[pos + 1]
    if first == 0x80:
        if not tag & 0x20:
            raise _malformed()  # indefinite is for constructed encodings only
        return _Node(tag, pos, pos + 2, limit, limit, True)
    if first < 0x80:
        length, body = first, pos + 2
    else:
        count = first & 0x7F
        if not 1 <= count <= _DER_LENGTH_BYTES or pos + 2 + count > limit:
            raise _malformed()
        raw = data[pos + 2 : pos + 2 + count]
        length, body = int.from_bytes(raw, "big"), pos + 2 + count
        if raw[0] == 0 or length < 0x80:
            raise _malformed()  # non-minimal length
    end = body + length
    if end > limit:
        raise _malformed()
    return _Node(tag, pos, body, end, end, False)


def _open(
    data: bytes, node: _Node, limit: int, allowed: frozenset[int], depth: int = 0
) -> tuple[_Node, list[_Node]]:
    """The children of ``node`` and ``node`` itself with its final end. An indefinite child is
    accepted only when its tag is in ``allowed`` and is closed here (bounded depth)."""
    if depth > MAX_DEPTH:
        raise _malformed()
    kids: list[_Node] = []
    pos = node.body
    stop = limit if node.indefinite else node.end
    while True:
        if node.indefinite:
            if pos + 2 > stop:
                raise _malformed()
            if data[pos] == 0 and data[pos + 1] == 0:
                return replace(node, content_end=pos, end=pos + 2), kids
        elif pos == stop:
            return node, kids
        child = _read(data, pos, stop)
        if child.indefinite:
            if child.tag not in allowed:
                raise _malformed()
            child, _ = _open(data, child, stop, allowed, depth + 1)
        kids.append(child)
        pos = child.end
        if len(kids) > MAX_SEGMENTS:
            raise _malformed()


def _value(data: bytes, node: _Node) -> bytes:
    return data[node.body : node.content_end]


def _der_length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _der_length(len(content)) + content


def _embedded_content(data: bytes, encap: _Node, limit: int) -> bytes:
    """``encapContentInfo`` = { id-data, [0] { OCTET STRING, primitive or segmented } } and nothing else."""
    _, parts = _open(data, encap, limit, _INDEFINITE_WRAPPERS)
    if len(parts) != 2 or parts[0].tag != _OID or parts[1].tag != _CONTEXT_0:
        raise _malformed()
    if _value(data, parts[0]) != _OID_DATA:
        raise _malformed()
    holder, inside = _open(data, parts[1], limit, _INDEFINITE_WRAPPERS)
    if len(inside) != 1 or inside[0].tag not in (_OCTET, _OCTET_CONSTRUCTED):
        raise _malformed()
    octets = inside[0]
    if octets.tag == _OCTET:
        return _value(data, octets)
    # segments must be primitive OCTET STRINGs of definite length: no nesting, no indefinite segment
    _, segments = _open(data, octets, holder.content_end, _NONE)
    if not segments or any(s.tag != _OCTET or s.indefinite for s in segments):
        raise _malformed()
    return b"".join(_value(data, s) for s in segments)


@dataclass(frozen=True, slots=True)
class _SignedData:
    """The members of one accepted SignedData; what the signature covers is held as its original bytes."""

    signed: _Node
    version: bytes
    digests: bytes
    encap: _Node
    certificates: bytes  # re-emitted wrapper, certificates verbatim; empty when absent
    infos: bytes


def _signed_data(cms_ber: bytes) -> _SignedData:
    """The fixed grammar shared by both representations of the ITI."""
    size = len(cms_ber)
    if not 0 < size <= MAX_CMS_BYTES:
        raise _malformed()
    root = _read(cms_ber, 0, size)
    if root.tag != _SEQUENCE:
        raise _malformed()
    root, top = _open(cms_ber, root, size, _INDEFINITE_WRAPPERS)
    if root.end != size:
        raise _malformed()  # trailing data, or a truncated structure, is never ignored
    if len(top) != 2 or top[0].tag != _OID or top[1].tag != _CONTEXT_0:
        raise _malformed()
    if _value(cms_ber, top[0]) != _OID_SIGNED_DATA:
        raise _malformed()
    explicit, wrapped = _open(cms_ber, top[1], size, _INDEFINITE_WRAPPERS)
    if len(wrapped) != 1 or wrapped[0].tag != _SEQUENCE:
        raise _malformed()
    signed, members = _open(cms_ber, wrapped[0], explicit.content_end, _INDEFINITE_WRAPPERS)
    if len(members) not in (4, 5):
        raise _malformed()
    version, digests, encap, infos = members[0], members[1], members[2], members[-1]
    certificates = members[3] if len(members) == 5 else None
    if version.tag != _INTEGER or digests.tag != _SET or encap.tag != _SEQUENCE or infos.tag != _SET:
        raise _malformed()
    if certificates is not None and certificates.tag != _CONTEXT_0:
        raise _malformed()  # [1] crls and anything else are not part of this representation
    if any(n.indefinite for n in (version, digests, infos)):
        raise _malformed()  # what the signature covers keeps its original definite encoding
    certificate_block = b""
    if certificates is not None:
        # Not signed: candidate path material only (trust comes from the pinned anchors). The wrapper
        # may be indefinite and is re-emitted; every certificate inside is copied verbatim and must
        # be a definite-length X.509 Certificate (SEQUENCE).
        _, certs = _open(cms_ber, certificates, size, _INDEFINITE_WRAPPERS)
        if len(certs) > MAX_CERTIFICATES or any(c.tag != _SEQUENCE or c.indefinite for c in certs):
            raise _malformed()
        certificate_block = _tlv(_CONTEXT_0, b"".join(cms_ber[c.start : c.end] for c in certs))
    _, signer_infos = _open(cms_ber, infos, size, _NONE)
    if len(signer_infos) != 1 or signer_infos[0].tag != _SEQUENCE:
        raise _malformed()  # exactly one signer
    return _SignedData(
        signed,
        cms_ber[version.start : version.end],
        cms_ber[digests.start : digests.end],
        encap,
        certificate_block,
        cms_ber[infos.start : infos.end],
    )


def _detached(parts: _SignedData) -> bytes:
    """Wrappers re-emitted with DER lengths, no content, covered parts copied verbatim."""
    encap = _tlv(_SEQUENCE, _tlv(_OID, _OID_DATA))
    signed_data = _tlv(_SEQUENCE, parts.version + parts.digests + encap + parts.certificates + parts.infos)
    return _tlv(_SEQUENCE, _tlv(_OID, _OID_SIGNED_DATA) + _tlv(_CONTEXT_0, signed_data))


def detach_attached_cms(lpa_der: bytes, cms_ber: bytes) -> bytes:
    """Validates the attached representation and returns the equivalent detached DER CMS.

    Raises ``AttachedCmsError`` (``LPA_SIGNATURE_MALFORMED`` or ``LPA_CONTENT_MISMATCH``). Any other
    exception is a defect of this module; the caller treats it as malformed too (fail closed).
    """
    parts = _signed_data(cms_ber)
    embedded = _embedded_content(cms_ber, parts.encap, parts.signed.content_end)
    if len(embedded) > MAX_CONTENT_BYTES:
        raise _malformed()
    if embedded != lpa_der:
        raise AttachedCmsError("LPA_CONTENT_MISMATCH")
    return _detached(parts)


def has_indefinite_wrapper(cms_ber: bytes) -> bool:
    """The outermost length is indefinite. Only decides the route."""
    return cms_ber[:2] == b"\x30\x80"


def normalize_detached_cms(cms_ber: bytes) -> bytes:
    """Validates the detached representation with BER wrappers and returns the same signature with DER
    wrappers. Raises ``AttachedCmsError`` (``LPA_SIGNATURE_MALFORMED``)."""
    parts = _signed_data(cms_ber)
    _, encap = _open(cms_ber, parts.encap, parts.signed.content_end, _NONE)
    if len(encap) != 1 or encap[0].tag != _OID or _value(cms_ber, encap[0]) != _OID_DATA:
        raise _malformed()  # id-data and no content
    return _detached(parts)


def require_definite_lengths(cms_der: bytes) -> None:
    """Refuses an indefinite or non-minimal length on the wrappers and anywhere inside
    ``digestAlgorithms``, ``encapContentInfo`` and ``signerInfos``. Certificates are left to the X.509
    parser. This is the last barrier before the signature is read, whatever the route was."""
    size = len(cms_der)
    root = _read(cms_der, 0, size)
    _, top = _open(cms_der, root, size, _NONE)
    if len(top) != 2:
        raise _malformed()
    _, wrapped = _open(cms_der, top[1], size, _NONE)
    if len(wrapped) != 1:
        raise _malformed()
    _, members = _open(cms_der, wrapped[0], size, _NONE)
    pending = [(n, 0) for n in members if n.tag not in (_CONTEXT_0, _CONTEXT_1)]
    seen = 0
    while pending:
        node, depth = pending.pop()
        seen += 1
        if seen > MAX_NODES or depth > MAX_COVERED_DEPTH:
            raise _malformed()
        if node.tag & 0x20:
            _, kids = _open(cms_der, node, size, _NONE)
            pending.extend((k, depth + 1) for k in kids)


def require_canonical_attributes(attributes: bytes) -> None:
    """Refuses, at any depth of the signed attributes and whatever their type, what DER forbids and a
    length check does not see: a constructed string, a BOOLEAN that is not 00 or FF, and a SET whose
    elements are out of order. Lengths are checked by ``require_definite_lengths``."""
    pending = [(_read(attributes, 0, len(attributes)), 0)]
    seen = 0
    while pending:
        node, depth = pending.pop()
        seen += 1
        if seen > MAX_NODES or depth > MAX_COVERED_DEPTH:
            raise _malformed()
        universal, constructed = node.tag < _APPLICATION, bool(node.tag & 0x20)
        if universal and constructed != (node.tag in (_SEQUENCE, _SET)):
            raise _malformed()
        if node.tag == _BOOLEAN and _value(attributes, node) not in (b"\x00", b"\xff"):
            raise _malformed()
        if constructed:
            _, kids = _open(attributes, node, len(attributes), _NONE)
            encoded = [attributes[k.start : k.end] for k in kids]
            if node.tag == _SET and encoded != sorted(encoded):
                raise _malformed()
            pending.extend((k, depth + 1) for k in kids)
