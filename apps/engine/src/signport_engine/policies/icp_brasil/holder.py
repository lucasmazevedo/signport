# SPDX-License-Identifier: AGPL-3.0-or-later
"""Holder identification from ICP-Brasil otherNames (E7c.1, D-12; DOC-ICP-04 v8.3 7.1.2.2-7.1.2.3).

[N] Layout (E7C-REV-02; DOC-ICP-04 v8.3 7.1.2.2 a)-h) and Annex I §1 item 8.5):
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
from typing import cast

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


def _value_text(value: asn1_core.Asn1Value) -> str | None:
    """The otherName value as text, or None when its type or characters are not allowed."""
    if isinstance(value, asn1_core.OctetString):
        data = cast(bytes | None, value.native) or b""
    elif value.class_ == 0 and value.tag == 19 and not value.method:  # primitive PrintableString
        data = value.contents or b""
    else:
        return None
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


def _explicit_value(sequence_contents: bytes) -> asn1_core.Asn1Value:
    """The value of ``OtherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY }``, read from
    the raw SEQUENCE contents: exactly one OID, then exactly one context [0] constructed wrapper
    holding exactly one DER value. Raises ValueError on anything else (no trailing data)."""
    oid_length = asn1_parser.peek(sequence_contents)
    parsed = cast(
        tuple[int, int, int, bytes, bytes, bytes],
        asn1_parser.parse(sequence_contents[oid_length:], strict=True),
    )
    class_, method, tag, _, wrapped, _ = parsed
    if (class_, method, tag) != (2, 1, 0):
        raise ValueError("otherName value is not [0] EXPLICIT")
    return asn1_core.Asn1Value.load(wrapped, strict=True)


def _other_names(certificate_der: bytes) -> list[tuple[str, asn1_core.Asn1Value]] | None:
    """Every otherName of the subjectAltName, parsed strictly. None: the extension or a value is
    malformed or duplicated (ambiguous); an empty list: no otherName at all."""
    try:
        cert = asn1_x509.Certificate.load(certificate_der, strict=True)
        extensions = cert["tbs_certificate"]["extensions"]
        found = [e for e in extensions if e["extn_id"].dotted == _SAN_OID] if extensions else []
        if not found:
            return []
        if len(found) != 1:
            return None
        names = asn1_x509.GeneralNames.load(cast(bytes, found[0]["extn_value"].contents), strict=True)
        out: list[tuple[str, asn1_core.Asn1Value]] = []
        for name in names:
            if name.name != "other_name":
                continue
            other = name.chosen
            type_id = cast(str, other["type_id"].dotted)
            out.append((type_id, _explicit_value(cast(bytes, other.contents))))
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
