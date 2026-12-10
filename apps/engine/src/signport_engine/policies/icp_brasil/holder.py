# SPDX-License-Identifier: AGPL-3.0-or-later
"""Holder identification from ICP-Brasil otherNames (E7c.1, D-12; DOC-ICP-04 v8.3 7.1.2.2 and Annex I).

[N] Layout (E7C-REV-02; DOC-ICP-04 v8.3 7.1.2.2 a)-h) and Annex I item 8.5, unchanged in v8.4):
- every ICP-Brasil otherName value is an OCTET STRING or a PrintableString with only A-Z and 0-9
  (a, g); unavailable numbers are entirely zero-filled (b), variable-length numbers left-padded
  with zeros to their maximum (e);
- 2.16.76.1.3.1 (natural person, PF): birth date ``ddmmaaaa`` (8), CPF (11), NIS (11), RG (15),
  RG issuer + UF (at most 10, only the positions used, f); without an RG the issuer is not filled
  (c). The value is therefore 45 to 55 characters: a value that ends after the CPF (or anywhere
  before 45) is not the normative layout and yields no CPF;
- 2.16.76.1.3.4 (legal person, PJ): the RESPONSIBLE PERSON's data, same layout as 3.1;
- 2.16.76.1.3.3: CNPJ of a PJ (14); 2.16.76.1.3.2: responsible's name; 2.16.76.1.3.7: CEI of a PJ.

[D] D-12 rules applied here:
- the holder CPF comes ONLY from the single 2.16.76.1.3.1 of a PF certificate;
- never from 2.16.76.1.3.4 (the PJ's responsible person), never from the Subject (CN, OU, serial)
  and never inferred from a name;
- a certificate carrying any PJ identifier (3.2, 3.3, 3.4, 3.7) is not a PF certificate;
- duplicated, contradictory, malformed or ambiguous identification yields no CPF;
- an all-zero CPF means "not informed" [N] (zero fill) and yields no CPF;
- [I] check digits (Receita Federal modulo 11) and repeated-digit numbers only decide whether the
  field is well formed; they never prove who the holder is.

Structural extraction is not trust: a CPF read here says nothing about the chain, the validity
period or revocation of the certificate. The CPF is personal data: this module never logs it,
never puts it in an exception or a diagnostic, and returns only a status without the value when
it is not usable.
"""

import enum
from dataclasses import dataclass
from typing import NamedTuple, cast

from asn1crypto import core as asn1_core
from asn1crypto import parser as asn1_parser
from asn1crypto import x509 as asn1_x509

PF_OID = "2.16.76.1.3.1"
PJ_RESPONSIBLE_NAME_OID = "2.16.76.1.3.2"
PJ_CNPJ_OID = "2.16.76.1.3.3"
PJ_RESPONSIBLE_OID = "2.16.76.1.3.4"
PJ_CEI_OID = "2.16.76.1.3.7"
_PJ_OIDS = frozenset({PJ_RESPONSIBLE_NAME_OID, PJ_CNPJ_OID, PJ_RESPONSIBLE_OID, PJ_CEI_OID})
_SAN_OID = "2.5.29.17"
_ALLOWED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
_DIGITS = frozenset("0123456789")  # ASCII only: str.isdigit() also accepts other scripts
_BIRTH, _CPF = 8, 11
_NIS, _RG, _ISSUER = 11, 15, 10
_MIN_PF_LENGTH = _BIRTH + _CPF + _NIS + _RG  # 45: RG absent (zeros), no issuer
_MAX_PF_LENGTH = _MIN_PF_LENGTH + _ISSUER  # 55
_UNIVERSAL, _PRIMITIVE = 0, 0
_TEXT_TAGS = frozenset({4, 19})  # OCTET STRING, PrintableString
_CONTEXT_0 = (2, 1, 0)  # context-specific, constructed, [0]: GeneralName otherName and its value
_SEQUENCE = (0, 1, 16)  # UNIVERSAL constructed SEQUENCE: GeneralNames


class HolderStatus(enum.StrEnum):
    PF_CPF = "pf_cpf"  # natural person with a well-formed CPF
    NOT_PF = "not_pf"  # legal person, or no ICP-Brasil PF identification
    CPF_NOT_INFORMED = "cpf_not_informed"  # PF with an all-zero CPF
    AMBIGUOUS = "ambiguous"  # duplicated or contradictory identification
    MALFORMED = "malformed"  # value type, characters, length or check digits


@dataclass(frozen=True, slots=True)
class HolderIdentity:
    status: HolderStatus
    cpf: str | None = None  # only with PF_CPF; never logged

    def __repr__(self) -> str:  # never expose the CPF in reprs (logs, tracebacks)
        return f"HolderIdentity(status={self.status.value!r})"


class _Tlv(NamedTuple):
    class_: int
    method: int
    tag: int
    contents: bytes


def _value_text(value: _Tlv) -> str | None:
    """The PF otherName value as text, or None when its type or characters are not allowed.

    Only a UNIVERSAL primitive OCTET STRING or PrintableString (DOC-ICP-04 7.1.2.2 a); X.690 10.2:
    DER never uses the constructed form for these types). The tag number alone is not the type
    (asn1crypto would load a context, application or private [4] as an OctetString), so class,
    method and tag all come from the wire header, and the contents are used as they are: no
    constructed fragment is ever decoded."""
    if value.class_ != _UNIVERSAL or value.method != _PRIMITIVE or value.tag not in _TEXT_TAGS:
        return None
    data = value.contents
    if not data or any(b not in _ALLOWED for b in data):
        return None
    return data.decode("ascii")


def check_digits_valid(cpf: str) -> bool:
    """[I] Receita Federal modulo-11 check digits; repeated-digit numbers are not well formed."""
    if len(cpf) != _CPF or not set(cpf) <= _DIGITS or len(set(cpf)) == 1:
        return False
    digits = [int(c) for c in cpf]
    for position in (9, 10):
        total = sum(d * w for d, w in zip(digits[:position], range(position + 1, 1, -1), strict=True))
        expected = (total * 10) % 11 % 10
        if digits[position] != expected:
            return False
    return True


def _der_tlv(encoded: bytes) -> _Tlv:
    """The single TLV that fills ``encoded``, only when its identifier and length octets are exactly
    the ones DER produces for it: one TLV, no trailing data, definite length in the minimum number
    of octets (X.690 10.1), so no indefinite form and no reserved 0xFF length octet. Raises
    ValueError otherwise. This checks this one TLV's framing; it says nothing about how the contents
    of a constructed value are encoded."""
    class_, method, tag, _, contents, _ = cast(
        tuple[int, int, int, bytes, bytes, bytes], asn1_parser.parse(encoded, strict=True)
    )
    if asn1_parser.emit(class_, method, tag, contents) != encoded:
        raise ValueError("not a DER identifier and length")
    return _Tlv(class_, method, tag, contents)


def _canonical_type_id(encoded: bytes) -> str:
    """The dotted type-id of an otherName, only when ``encoded`` is the one DER encoding of that
    OBJECT IDENTIFIER. X.690 8.19.2 (a BER rule) forbids a subidentifier with a leading 0x80 octet
    or without a final octet; such an encoding can name a different OID to another parser, so the
    otherName cannot be classified (PF, PJ or unrelated). Raises ValueError otherwise."""
    dotted = cast(str, asn1_core.ObjectIdentifier.load(encoded, strict=True).dotted)
    if asn1_core.ObjectIdentifier(dotted).dump() != encoded:
        raise ValueError("otherName type-id is not a canonical OBJECT IDENTIFIER")
    return dotted


def _other_name(encoded: bytes) -> tuple[str, _Tlv]:
    """(type-id, value) of one GeneralName ``otherName [0] IMPLICIT SEQUENCE { type-id OID, value
    [0] EXPLICIT ANY }``, read from its raw encoding: a DER-framed [0], holding exactly one
    canonical OID and then exactly one DER-framed context [0] constructed wrapper, holding exactly
    one DER-framed value. Raises ValueError on anything else (no trailing data).

    The value's type is not checked here: unrelated otherNames may hold any type, including
    constructed ones such as a SEQUENCE, whose contents are not re-checked for DER; only the PF
    value is restricted (_value_text). Every other value is still loaded strictly as before, so an
    unrelated value asn1crypto cannot decode keeps making the certificate ambiguous."""
    other = _der_tlv(encoded)
    if other[:3] != _CONTEXT_0:
        raise ValueError("otherName is not [0] IMPLICIT")
    oid_length = cast(int, asn1_parser.peek(other.contents))
    type_id = _canonical_type_id(other.contents[:oid_length])
    wrapper = _der_tlv(other.contents[oid_length:])
    if wrapper[:3] != _CONTEXT_0:
        raise ValueError("otherName value is not [0] EXPLICIT")
    value = _der_tlv(wrapper.contents)
    if type_id != PF_OID:
        asn1_core.Asn1Value.load(wrapper.contents, strict=True)
    return type_id, value


def _wire_children(contents: bytes) -> list[bytes]:
    """The child TLVs of a SEQUENCE exactly as they are on the wire. Never taken from asn1crypto's
    ``dump()``: it re-encodes a value whose header ends in 0x80 (for example ``A0 81 80``), which
    would hide a non-DER encoding inside it. Raises ValueError on a truncated child."""
    out: list[bytes] = []
    position = 0
    while position < len(contents):
        size = cast(int, asn1_parser.peek(contents[position:]))
        out.append(contents[position : position + size])
        position += size
    return out


def _other_names(certificate_der: bytes) -> list[tuple[str, _Tlv]] | None:
    """Every otherName of the subjectAltName, parsed strictly. None: the extension or an otherName
    is malformed, not DER-framed (_other_name) or duplicated (ambiguous); an empty list: no
    otherName at all. Only the GeneralNames header and the otherNames are checked for DER framing
    here, not the rest of the certificate (cryptography decodes it with DER in the API paths)."""
    try:
        cert = asn1_x509.Certificate.load(certificate_der, strict=True)
        extensions = cert["tbs_certificate"]["extensions"]
        found = [e for e in extensions if e["extn_id"].dotted == _SAN_OID] if extensions else []
        if not found:
            return []
        if len(found) != 1:
            return None
        names_der = cast(bytes, found[0]["extn_value"].contents)
        sequence = _der_tlv(names_der)
        if sequence[:3] != _SEQUENCE:
            raise ValueError("subjectAltName is not a SEQUENCE")
        wire = _wire_children(sequence.contents)
        names = asn1_x509.GeneralNames.load(names_der, strict=True)
        if len(names) != len(wire):
            raise ValueError("GeneralNames do not split as parsed")
        out: list[tuple[str, _Tlv]] = []
        for name, encoded in zip(names, wire, strict=True):
            if name.name != "other_name":
                continue
            out.append(_other_name(encoded))
        return out
    except (ValueError, TypeError, KeyError, AttributeError):
        return None


def holder_identity(certificate_der: bytes) -> HolderIdentity:
    """The holder identification of an ICP-Brasil certificate (structural only, D-12)."""
    others = _other_names(certificate_der)
    if others is None:
        return HolderIdentity(HolderStatus.AMBIGUOUS)
    pf = [v for oid, v in others if oid == PF_OID]
    if any(oid in _PJ_OIDS for oid, _ in others):
        # A PJ identifier makes the certificate a PJ one; a 3.1 next to it is contradictory.
        return HolderIdentity(HolderStatus.AMBIGUOUS if pf else HolderStatus.NOT_PF)
    if not pf:
        return HolderIdentity(HolderStatus.NOT_PF)
    if len(pf) != 1:
        return HolderIdentity(HolderStatus.AMBIGUOUS)
    text = _value_text(pf[0])
    if text is None or not _MIN_PF_LENGTH <= len(text) <= _MAX_PF_LENGTH:
        return HolderIdentity(HolderStatus.MALFORMED)
    birth, cpf = text[:_BIRTH], text[_BIRTH : _BIRTH + _CPF]
    nis = text[_BIRTH + _CPF : _BIRTH + _CPF + _NIS]
    rg, issuer = text[_BIRTH + _CPF + _NIS : _MIN_PF_LENGTH], text[_MIN_PF_LENGTH:]
    if not set(birth) <= _DIGITS or not set(cpf) <= _DIGITS or not set(nis) <= _DIGITS:
        return HolderIdentity(HolderStatus.MALFORMED)
    if rg == "0" * _RG and issuer:  # c) no issuer without an RG
        return HolderIdentity(HolderStatus.MALFORMED)
    if cpf == "0" * _CPF:
        return HolderIdentity(HolderStatus.CPF_NOT_INFORMED)
    if not check_digits_valid(cpf):
        return HolderIdentity(HolderStatus.MALFORMED)
    return HolderIdentity(HolderStatus.PF_CPF, cpf)
