# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7c.1 holder CPF extraction (D-12). Every CPF here is synthetic: a fixed 9-digit pattern plus
computed check digits. Nothing is a real person's number."""

import dataclasses
import datetime as dt
from collections.abc import Sequence
from typing import Literal, NamedTuple, cast

import pytest
from asn1crypto import core as asn1_core
from asn1crypto import parser as asn1_parser
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from support.icp_policy import octet, reissue_with_extensions, tlv
from support.pki import NOW, Issued, new_key

from signport_engine.policies.icp_brasil.holder import (
    PF_OID,
    PJ_CNPJ_OID,
    PJ_RESPONSIBLE_NAME_OID,
    PJ_RESPONSIBLE_OID,
    HolderIdentity,
    HolderStatus,
    check_digits_valid,
    holder_identity,
)

PRINTABLE = 0x13
UTF8 = 0x0C
INTEGER = 0x02
BIRTH = "01011990"
SYNTHETIC_CNPJ = "11222333000181"


def _with_check_digits(base9: str) -> str:
    digits = [int(c) for c in base9]
    for size in (9, 10):
        total = sum(d * w for d, w in zip(digits[:size], range(size + 1, 1, -1), strict=True))
        digits.append((total * 10) % 11 % 10)
    return "".join(str(d) for d in digits)


CPF = _with_check_digits("000000001")
CPF_B = _with_check_digits("000000002")
NIS = "0" * 11  # unavailable
RG = "000001234567890"  # synthetic RG, 15 positions, left-padded
TAIL = NIS + RG  # NIS + RG: positions 20..45
BASE = BIRTH + CPF + TAIL  # 45 positions: the shortest normative layout (RG present, no issuer)
ZEROS = "0" * 26  # NIS + RG unavailable
BASE_B = BIRTH + CPF_B + TAIL
SUFFIX = TAIL + "SSPSP"  # NIS, RG, issuer + UF (synthetic fillers)


def _other(oid: str, der_value: bytes) -> x509.OtherName:
    return x509.OtherName(x509.ObjectIdentifier(oid), der_value)


def _octet(text: str) -> bytes:
    return octet(text.encode())


def _printable(text: str) -> bytes:
    return tlv(PRINTABLE, text.encode())


def _cert(others: Sequence[x509.OtherName], *, cn: str = "TITULAR SINTETICO") -> Issued:
    key = new_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=1))
    )
    if others:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(others)), critical=False)
    return Issued(builder.sign(key, hashes.SHA256()), key)


def _identity(*others: x509.OtherName, cn: str = "TITULAR SINTETICO") -> HolderIdentity:
    return holder_identity(_cert(others, cn=cn).der)


def _pf(value: bytes) -> x509.OtherName:
    return _other(PF_OID, value)


def _status(text: str, *, printable: bool = False) -> HolderStatus:
    value = _printable(text) if printable else _octet(text)
    return _identity(_pf(value)).status


# ------------------------------------------------------------------ T-H01..T-H02: valid CPF
@pytest.mark.parametrize("printable", [False, True], ids=["octet-string", "printable-string"])
@pytest.mark.parametrize(
    "suffix",
    ["0" * 26, TAIL, SUFFIX, TAIL + "A" * 10, NIS + "ABC123XYZ000999"],
    ids=["all-zero-nis-rg", "rg-no-issuer", "full", "issuer-10", "letters-in-rg"],
)
def test_th01_valid_cpf_in_both_encodings(printable: bool, suffix: str) -> None:
    text = BIRTH + CPF + suffix
    value = _printable(text) if printable else _octet(text)
    result = _identity(_pf(value))
    assert result == HolderIdentity(HolderStatus.PF_CPF, CPF)
    assert result.cpf == CPF


def test_th02_maximum_length_value_is_accepted() -> None:
    assert _status(BIRTH + CPF + NIS + RG + "A" * 10) is HolderStatus.PF_CPF  # 55 positions


# ------------------------------------------------------------------ T-H03: not informed
@pytest.mark.parametrize("printable", [False, True])
def test_th03_all_zero_cpf_is_not_informed(printable: bool) -> None:
    result = _identity(
        _pf(_printable(BIRTH + "0" * 11 + ZEROS) if printable else _octet(BIRTH + "0" * 11 + ZEROS))
    )
    assert result == HolderIdentity(HolderStatus.CPF_NOT_INFORMED)
    assert result.cpf is None


# ------------------------------------------------------------------ T-H04..T-H07: malformed
def _bad_check_digit() -> str:
    return CPF[:-1] + str((int(CPF[-1]) + 1) % 10)


@pytest.mark.parametrize(
    "text",
    [
        BIRTH + _bad_check_digit() + ZEROS,
        BIRTH + CPF[:9] + CPF[10] + CPF[9] + ZEROS,  # swapped check digits
    ],
    ids=["last-digit", "swapped"],
)
def test_th04_bad_check_digits_are_malformed(text: str) -> None:
    assert text[8:19] != CPF
    assert _status(text) is HolderStatus.MALFORMED


@pytest.mark.parametrize("digit", "123456789")
def test_th05_repeated_digit_cpf_is_malformed(digit: str) -> None:
    assert _status(BIRTH + digit * 11 + ZEROS) is HolderStatus.MALFORMED


@pytest.mark.parametrize("length", [0, 1, 8, 18, 19, 30, 44])
def test_th06_too_short_value_is_malformed(length: int) -> None:
    assert _status((BIRTH + CPF + ZEROS)[:length]) is HolderStatus.MALFORMED


# ------------------------------------------------------------------ E7C-REV-02: normative layout
def test_rev02_length_45_with_rg_zeros_and_no_issuer_is_accepted() -> None:
    text = BIRTH + CPF + ZEROS
    assert len(text) == 45
    assert _identity(_pf(_octet(text))) == HolderIdentity(HolderStatus.PF_CPF, CPF)


@pytest.mark.parametrize("issuer_length", range(1, 11))
@pytest.mark.parametrize("printable", [False, True])
def test_rev02_lengths_46_to_55_with_issuer_and_non_zero_rg_are_accepted(
    issuer_length: int, printable: bool
) -> None:
    text = BASE + "ABCDEFGHIJ"[:issuer_length]
    assert 46 <= len(text) <= 55
    assert _status(text, printable=printable) is HolderStatus.PF_CPF


def test_rev02_length_55_is_the_maximum() -> None:
    text = BASE + "SSPSPSPSPS"
    assert len(text) == 55
    assert _status(text) is HolderStatus.PF_CPF
    assert _status(text + "S") is HolderStatus.MALFORMED  # 56


@pytest.mark.parametrize("length", [19, 30, 44])
@pytest.mark.parametrize("printable", [False, True])
def test_rev02_values_shorter_than_45_never_yield_a_cpf(length: int, printable: bool) -> None:
    text = (BIRTH + CPF + ZEROS)[:length]
    result = _identity(_pf(_printable(text) if printable else _octet(text)))
    assert result == HolderIdentity(HolderStatus.MALFORMED)
    assert result.cpf is None


@pytest.mark.parametrize("position", [0, 5, 10])
def test_rev02_a_letter_in_the_nis_is_malformed(position: int) -> None:
    nis = NIS[:position] + "A" + NIS[position + 1 :]
    result = _identity(_pf(_octet(BIRTH + CPF + nis + RG)))
    assert result == HolderIdentity(HolderStatus.MALFORMED)
    assert result.cpf is None


@pytest.mark.parametrize("issuer", ["S", "SSPSP", "SSPSPSPSPS"])
def test_rev02_rg_zeros_with_an_issuer_is_malformed(issuer: str) -> None:
    assert _status(BIRTH + CPF + ZEROS + issuer) is HolderStatus.MALFORMED


@pytest.mark.parametrize("rg", ["ABCDEFGHIJKLMNO", "00MG1234567ABCD", "Z" * 15])
def test_rev02_letters_in_the_rg_are_accepted(rg: str) -> None:
    assert _status(BIRTH + CPF + NIS + rg) is HolderStatus.PF_CPF
    assert _status(BIRTH + CPF + NIS + rg + "SSPMG") is HolderStatus.PF_CPF


def test_rev02_all_zero_cpf_in_a_45_character_value_is_not_informed() -> None:
    result = _identity(_pf(_octet(BIRTH + "0" * 11 + ZEROS)))
    assert result == HolderIdentity(HolderStatus.CPF_NOT_INFORMED)
    assert result.cpf is None
    with_rg = _identity(_pf(_octet(BIRTH + "0" * 11 + TAIL + "SSPSP")))
    assert with_rg == HolderIdentity(HolderStatus.CPF_NOT_INFORMED)


def test_th06_too_long_value_is_malformed() -> None:
    assert _status(BIRTH + CPF + NIS + RG + "A" * 11) is HolderStatus.MALFORMED  # 56 positions


@pytest.mark.parametrize("printable", [False, True])
@pytest.mark.parametrize(
    "text",
    [
        BASE + "sspsp",  # lowercase
        BASE + "SS PSP",  # space
        BASE + "SS-SP",  # punctuation
        BASE + "SÃO",  # non-ASCII
        BIRTH[:2] + "/" + BIRTH[2:] + CPF + TAIL,  # separator in the birth date
        BIRTH + CPF[:3] + "." + CPF[3:] + TAIL,  # formatted CPF
    ],
    ids=["lowercase", "space", "punctuation", "non-ascii", "birth-separator", "formatted-cpf"],
)
def test_th07_characters_outside_a_to_z_0_to_9_are_malformed(text: str, printable: bool) -> None:
    value = tlv(PRINTABLE, text.encode()) if printable else octet(text.encode())
    assert _identity(_pf(value)).status is HolderStatus.MALFORMED


@pytest.mark.parametrize(
    "text",
    [
        "0101199A" + CPF + TAIL,  # letter in the birth date
        BIRTH + CPF[:5] + "X" + CPF[6:] + TAIL,  # letter in the CPF
        "A" * 8 + CPF + TAIL,
        BIRTH + "A" * 11 + ZEROS,
    ],
    ids=["birth-letter", "cpf-letter", "birth-all-letters", "cpf-all-letters"],
)
def test_th08_non_digit_in_birth_or_cpf_is_malformed(text: str) -> None:
    assert _status(text) is HolderStatus.MALFORMED


def test_th08_empty_octet_string_is_malformed() -> None:
    assert _identity(_pf(octet(b""))).status is HolderStatus.MALFORMED


# ------------------------------------------------------------------ T-H09: wrong ASN.1 type
@pytest.mark.parametrize(
    "value",
    [
        tlv(UTF8, BASE.encode()),
        tlv(INTEGER, b"\x01\x02"),
        tlv(0x16, BASE.encode()),  # IA5String
        tlv(0x93, BASE.encode()),  # context-specific tag 19, not PrintableString
        tlv(0x30, _octet(BASE)),  # SEQUENCE wrapping a good OCTET STRING
    ],
    ids=["utf8", "integer", "ia5", "context-tag-19", "sequence"],
)
def test_th09_wrong_asn1_type_is_malformed(value: bytes) -> None:
    assert _identity(_pf(value)).status is HolderStatus.MALFORMED


# ------------------------------------------------------------------ T-H10: duplicated / contradictory
def test_th10_two_pf_identifiers_are_ambiguous_even_if_identical() -> None:
    same = _pf(_octet(BASE))
    different = _pf(_octet(BASE_B))
    for pair in ((same, same), (same, different)):
        result = _identity(*pair)
        assert result == HolderIdentity(HolderStatus.AMBIGUOUS)
        assert result.cpf is None


def test_th10_pf_with_one_good_and_one_malformed_is_ambiguous() -> None:
    result = _identity(_pf(_octet(BASE)), _pf(tlv(UTF8, b"x")))
    assert result.status is HolderStatus.AMBIGUOUS


# ------------------------------------------------------------------ T-H11: legal person (M-C14)
def test_th11_legal_person_responsible_cpf_is_never_the_holder() -> None:
    result = _identity(
        _other(PJ_CNPJ_OID, _octet(SYNTHETIC_CNPJ)),
        _other(PJ_RESPONSIBLE_OID, _octet(BASE + "SSPSP")),
    )
    assert result == HolderIdentity(HolderStatus.NOT_PF)
    assert result.cpf is None


def test_th11_responsible_data_alone_is_not_a_natural_person() -> None:
    result = _identity(_other(PJ_RESPONSIBLE_OID, _octet(BASE)))
    assert result == HolderIdentity(HolderStatus.NOT_PF)


@pytest.mark.parametrize(
    "pj_oid", [PJ_CNPJ_OID, PJ_RESPONSIBLE_NAME_OID, PJ_RESPONSIBLE_OID, "2.16.76.1.3.7"]
)
def test_th11_pf_next_to_any_pj_identifier_is_ambiguous(pj_oid: str) -> None:
    result = _identity(_pf(_octet(BASE)), _other(pj_oid, _octet("X" * 14)))
    assert result == HolderIdentity(HolderStatus.AMBIGUOUS)
    assert result.cpf is None


# ------------------------------------------------------------------ T-H12: subject is never a source (M-C13)
def test_th12_cn_with_eleven_digit_cpf_and_no_other_name_is_not_pf() -> None:
    result = _identity(cn=f"FULANO SINTETICO:{CPF}")
    assert result == HolderIdentity(HolderStatus.NOT_PF)
    assert result.cpf is None


def test_th12_cn_cpf_is_ignored_when_other_name_is_not_informed() -> None:
    result = _identity(_pf(_octet(BIRTH + "0" * 11 + ZEROS)), cn=f"FULANO SINTETICO:{CPF}")
    assert result == HolderIdentity(HolderStatus.CPF_NOT_INFORMED)
    assert result.cpf is None


def test_certificate_without_san_and_with_unrelated_other_name_is_not_pf() -> None:
    assert _identity().status is HolderStatus.NOT_PF
    assert _identity(_other("1.2.3.4.5", _octet(BASE))).status is HolderStatus.NOT_PF


def test_non_other_name_general_names_are_ignored() -> None:
    cert = _cert([])
    key = new_key()
    name = cert.cert.subject
    built = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.RFC822Name("sintetico@example.invalid"), _pf(_octet(BASE))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    result = holder_identity(built.public_bytes(Encoding.DER))
    assert result == HolderIdentity(HolderStatus.PF_CPF, CPF)


# ------------------------------------------------------------------ ambiguity of structure
def test_duplicated_san_extension_is_ambiguous() -> None:
    issuer = _cert([])
    leaf = _cert([_pf(_octet(BASE))])

    def duplicate(extensions: list[asn1_x509.Extension]) -> list[asn1_x509.Extension]:
        san = [e for e in extensions if str(e["extn_id"].native) == "subject_alt_name"]
        assert len(san) == 1
        return [*extensions, san[0]]

    forged = reissue_with_extensions(leaf, issuer, duplicate)
    result = holder_identity(forged.der)
    assert result == HolderIdentity(HolderStatus.AMBIGUOUS)
    assert result.cpf is None


# cryptography refuses to build invalid DER inside an otherName, so each value below is spliced over a
# same-length valid placeholder, at the exact offset where the PF otherName value lives (never by a
# byte search: a placeholder such as ``04 00`` also occurs by chance in keys, serials and signatures).
MALFORMED_OTHER_NAME_VALUES = [
    pytest.param(octet(BIRTH.encode() + CPF.encode()) + b"\x00", id="trailing"),  # byte after the value
    pytest.param(b"\x04\x20" + b"A" * 5, id="truncated"),  # length beyond the content
    pytest.param(b"\xff\xff", id="garbage"),  # not a TLV
    pytest.param(octet(BASE.encode()) + b"\x00", id="trailing-full-pf"),  # a lenient parser reads a CPF
]
SAN_OID = "2.5.29.17"
SKI_OID = "2.5.29.14"
_SEQUENCE = (0, 1, 16)
_OTHER_NAME = (2, 1, 0)
_EXPLICIT_0 = (2, 1, 0)
_EXTENSIONS_WRAPPER = (2, 1, 3)
_OID_SHAPE = (0, 0, 6)
_OCTET_SHAPE = (0, 0, 4)


class _Node(NamedTuple):
    start: int
    end: int
    class_: int
    method: int
    tag: int
    content_start: int
    content_end: int

    @property
    def shape(self) -> tuple[int, int, int]:
        return (self.class_, self.method, self.tag)


def _tlv(der: bytes, start: int, end: int) -> tuple[int, int, int, int, int]:
    """(class, method, tag, content_start, content_end) of the single TLV filling ``der[start:end]``."""
    try:
        parsed = cast(
            tuple[int, int, int, bytes, bytes, bytes], asn1_parser.parse(der[start:end], strict=True)
        )
    except ValueError as exc:
        raise LookupError(f"no single TLV in [{start}, {end})") from exc
    class_, method, tag, header, contents, trailer = parsed
    content_start = start + len(header)
    content_end = content_start + len(contents)
    if content_end + len(trailer) != end:
        raise LookupError(f"TLV does not fill [{start}, {end})")
    return class_, method, tag, content_start, content_end


def _node(der: bytes, start: int, end: int) -> _Node:
    class_, method, tag, content_start, content_end = _tlv(der, start, end)
    return _Node(start, end, class_, method, tag, content_start, content_end)


def _children(der: bytes, start: int, end: int) -> list[_Node]:
    """The child TLVs of a constructed value whose contents are ``der[start:end]``; they must tile it."""
    out: list[_Node] = []
    position = start
    while position < end:
        try:
            size = cast(int, asn1_parser.peek(der[position:end]))
        except ValueError as exc:
            raise LookupError(f"incomplete TLV at {position}") from exc
        if position + size > end:
            raise LookupError(f"child at {position} overruns [{start}, {end})")
        out.append(_node(der, position, position + size))
        position += size
    if position != end:
        raise LookupError("children do not tile their parent")
    return out


def _require(node: _Node, shape: tuple[int, int, int], what: str) -> None:
    if node.shape != shape:
        raise LookupError(f"{what}: unexpected shape {node.shape}")


def _oid_of(der: bytes, node: _Node) -> str:
    _require(node, _OID_SHAPE, "OBJECT IDENTIFIER")
    return cast(str, asn1_core.ObjectIdentifier.load(der[node.start : node.end], strict=True).dotted)


def _pf_value_span(der: bytes) -> tuple[int, int]:
    """(start, end) of the contents of the [0] EXPLICIT wrapper of the single PF otherName inside the
    single subjectAltName, found by walking the TLV structure (the wrapper content is not parsed)."""
    certificate = _node(der, 0, len(der))
    _require(certificate, _SEQUENCE, "Certificate")
    top = _children(der, certificate.content_start, certificate.content_end)
    if not top:
        raise LookupError("empty Certificate")
    tbs = top[0]
    _require(tbs, _SEQUENCE, "TBSCertificate")
    tbs_children = _children(der, tbs.content_start, tbs.content_end)
    wrappers = [c for c in tbs_children if c.shape == _EXTENSIONS_WRAPPER]
    if len(wrappers) != 1:
        raise LookupError(f"{len(wrappers)} [3] extensions wrappers")
    inner = _children(der, wrappers[0].content_start, wrappers[0].content_end)
    if len(inner) != 1:
        raise LookupError("[3] must hold exactly one Extensions")
    _require(inner[0], _SEQUENCE, "Extensions")
    san_values: list[_Node] = []
    for extension in _children(der, inner[0].content_start, inner[0].content_end):
        _require(extension, _SEQUENCE, "Extension")
        parts = _children(der, extension.content_start, extension.content_end)
        if parts and _oid_of(der, parts[0]) == SAN_OID:
            if len(parts) not in (2, 3):
                raise LookupError("malformed SAN Extension")
            _require(parts[-1], _OCTET_SHAPE, "extnValue")
            san_values.append(parts[-1])
    if len(san_values) != 1:
        raise LookupError(f"{len(san_values)} subjectAltName extensions")
    names = _node(der, san_values[0].content_start, san_values[0].content_end)
    _require(names, _SEQUENCE, "GeneralNames")
    spans: list[tuple[int, int]] = []
    for general_name in _children(der, names.content_start, names.content_end):
        if general_name.shape != _OTHER_NAME:
            continue
        parts = _children(der, general_name.content_start, general_name.content_end)
        if not parts or parts[0].shape != _OID_SHAPE or _oid_of(der, parts[0]) != PF_OID:
            continue
        if len(parts) != 2:
            raise LookupError("PF otherName must hold exactly type-id and value")
        _require(parts[1], _EXPLICIT_0, "[0] EXPLICIT")
        spans.append((parts[1].content_start, parts[1].content_end))
    if len(spans) != 1:
        raise LookupError(f"{len(spans)} PF otherNames")
    return spans[0]


def _splice_pf_value(der: bytes, placeholder: bytes, value: bytes) -> bytes:
    """``der`` with ``value`` written over ``placeholder`` at the PF otherName value, touching nothing
    else, and with the outer structure still locating the same span."""
    start, end = _pf_value_span(der)
    assert len(value) == len(placeholder) == end - start
    assert der[start:end] == placeholder
    out = der[:start] + value + der[end:]
    assert out[:start] == der[:start]
    assert out[end:] == der[end:]
    assert out[start:end] == value
    assert _pf_value_span(out) == (start, end)
    return out


def _reparsed_pf_wrapper_contents(der: bytes) -> bytes:
    """The contents of the PF [0] EXPLICIT wrapper through asn1crypto (independent of the TLV walker):
    proves the outer structure still parses, so a verdict can only come from the inner value."""
    certificate = asn1_x509.Certificate.load(der, strict=True)
    extensions = certificate["tbs_certificate"]["extensions"]
    san = [e for e in extensions if e["extn_id"].dotted == SAN_OID]
    assert len(san) == 1
    names = asn1_x509.GeneralNames.load(cast(bytes, san[0]["extn_value"].contents), strict=True)
    others = [n.chosen for n in names if n.name == "other_name" and n.chosen["type_id"].dotted == PF_OID]
    assert len(others) == 1
    contents = cast(bytes, others[0].contents)
    parsed = cast(
        tuple[int, int, int, bytes, bytes, bytes],
        asn1_parser.parse(contents[cast(int, asn1_parser.peek(contents)) :], strict=True),
    )
    assert parsed[:3] == _EXPLICIT_0
    return parsed[4]


def _placeholder_for(value: bytes) -> bytes:
    """A valid OCTET STRING with the same total length as ``value``."""
    assert 2 <= len(value) < 0x82
    return tlv(0x04, b"Q" * (len(value) - 2))


def _cert_with_duplicate_placeholder(placeholder: bytes) -> bytes:
    """A certificate where the placeholder bytes also occur in an unrelated subjectKeyIdentifier (before
    the SAN) and in two non-PF otherNames (one before and one after the PF one). Fixed serial; the key is
    random but only contributes bytes outside every offset the tests rely on."""
    key = new_key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "TITULAR SINTETICO")])
    built = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(0x5A17)
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=1))
        .add_extension(x509.SubjectKeyIdentifier(placeholder), critical=False)
        .add_extension(
            x509.SubjectAlternativeName(
                [_other("1.2.3.4.5", placeholder), _pf(placeholder), _other("1.2.3.4.6", placeholder)]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return built.public_bytes(Encoding.DER)


def _ski_extn_values(der: bytes) -> list[bytes]:
    certificate = asn1_x509.Certificate.load(der)
    extensions = certificate["tbs_certificate"]["extensions"]
    return [cast(bytes, e["extn_value"].contents) for e in extensions if e["extn_id"].dotted == SKI_OID]


@pytest.mark.parametrize("value", MALFORMED_OTHER_NAME_VALUES)
def test_malformed_other_name_der_is_ambiguous(value: bytes) -> None:
    with pytest.raises(ValueError, match=r"^(Extra|Insufficient) data"):  # precondition: invalid DER
        asn1_core.Asn1Value.load(value, strict=True)
    placeholder = _placeholder_for(value)
    der = _cert([_pf(placeholder)]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.MALFORMED)  # control: valid but not a CPF
    mutated = _splice_pf_value(der, placeholder, value)
    assert _reparsed_pf_wrapper_contents(mutated) == value
    result = holder_identity(mutated)
    assert result == HolderIdentity(HolderStatus.AMBIGUOUS)
    assert result.cpf is None


@pytest.mark.parametrize("value", MALFORMED_OTHER_NAME_VALUES)
def test_malformed_other_name_splice_ignores_duplicate_placeholder_bytes(value: bytes) -> None:
    placeholder = _placeholder_for(value)
    der = _cert_with_duplicate_placeholder(placeholder)
    start, end = _pf_value_span(der)
    # fixture self-check: a count()==1 guard, or a first-, last-occurrence or global replacement, would
    # be wrong here
    assert der.count(placeholder) >= 4
    assert der.index(placeholder) < start
    assert der.rindex(placeholder) >= end
    assert holder_identity(der) == HolderIdentity(HolderStatus.MALFORMED)
    ski_before = _ski_extn_values(der)
    assert len(ski_before) == 1
    mutated = _splice_pf_value(der, placeholder, value)
    assert mutated.count(placeholder) == der.count(placeholder) - 1
    assert _ski_extn_values(mutated) == ski_before
    assert _reparsed_pf_wrapper_contents(mutated) == value
    result = holder_identity(mutated)
    assert result == HolderIdentity(HolderStatus.AMBIGUOUS)
    assert result.cpf is None


def test_pf_value_splice_lands_where_holder_identity_reads() -> None:
    value = _octet(BASE)
    placeholder = _placeholder_for(value)
    assert len(placeholder) == len(value)
    for der in (_cert([_pf(placeholder)]).der, _cert_with_duplicate_placeholder(placeholder)):
        assert holder_identity(der) == HolderIdentity(HolderStatus.MALFORMED)
        assert holder_identity(_splice_pf_value(der, placeholder, value)) == HolderIdentity(
            HolderStatus.PF_CPF, CPF
        )


def test_pf_value_span_requires_a_subject_alt_name() -> None:
    with pytest.raises(LookupError):
        _pf_value_span(_cert([]).der)


def test_pf_value_span_requires_a_pf_other_name() -> None:
    with pytest.raises(LookupError):
        _pf_value_span(_cert([_other("1.2.3.4.5", _octet(BASE))]).der)


def test_pf_value_span_rejects_two_pf_other_names() -> None:
    with pytest.raises(LookupError):
        _pf_value_span(_cert([_pf(_octet(BASE)), _pf(_octet(BASE_B))]).der)


def test_pf_value_span_rejects_a_duplicated_san_extension() -> None:
    issuer = _cert([])
    leaf = _cert([_pf(_octet(BASE))])

    def duplicate(extensions: list[asn1_x509.Extension]) -> list[asn1_x509.Extension]:
        san = [e for e in extensions if str(e["extn_id"].native) == "subject_alt_name"]
        assert len(san) == 1
        return [*extensions, san[0]]

    with pytest.raises(LookupError):
        _pf_value_span(reissue_with_extensions(leaf, issuer, duplicate).der)


@pytest.mark.parametrize("der", [b"", b"\x30\x00", b"not a certificate", b"\x30\x03\x02\x01"])
def test_unparseable_certificate_yields_no_cpf(der: bytes) -> None:
    result = holder_identity(der)
    assert result.status is HolderStatus.AMBIGUOUS
    assert result.cpf is None


# ------------------------------------------------------------------ never expose the CPF
def test_repr_and_str_never_contain_the_cpf() -> None:
    result = _identity(_pf(_octet(BASE)))
    assert result.cpf == CPF
    for text in (repr(result), str(result), f"{result}", repr([result]), repr({"h": result})):
        assert CPF not in text
        assert CPF[:6] not in text
    assert repr(result) == "HolderIdentity(status='pf_cpf')"


def test_non_pf_results_carry_no_cpf_and_the_dataclass_is_frozen() -> None:
    result = HolderIdentity(HolderStatus.MALFORMED)
    assert result.cpf is None
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.cpf = CPF  # type: ignore[misc]


# ------------------------------------------------------------------ check digits vectors
@pytest.mark.parametrize(
    ("cpf", "expected"),
    [
        (CPF, True),
        (CPF_B, True),
        ("00000000191", True),  # synthetic: 000000001 -> 91
        ("11144477735", True),  # widely used documentation vector, not a real person
        ("52998224725", True),  # idem
        ("11144477734", False),
        ("11144477745", False),
        ("52998224726", False),
        ("00000000000", False),
        ("11111111111", False),
        ("99999999999", False),
        ("1114447773", False),  # 10 digits
        ("111444777355", False),  # 12 digits
        ("1114447773A", False),
        ("111.444.777-35", False),
        ("", False),
    ],
)
def test_check_digits_known_vectors(cpf: str, expected: bool) -> None:
    assert check_digits_valid(cpf) is expected


def test_computed_synthetic_cpfs_match_the_known_vector() -> None:
    assert _with_check_digits("000000001") == "00000000191"
    assert _with_check_digits("111444777") == "11144477735"


def test_check_digits_rejects_non_ascii_digits() -> None:
    assert check_digits_valid("\uff11\uff11\uff11\uff14\uff14\uff14\uff17\uff17\uff17\uff13\uff15") is False
    assert check_digits_valid("١١١٤٤٤٧٧٧٣٥") is False


# ================================================================== H-01: DER conformance of the otherName
# Approved status mapping, tested exactly:
#   canonical DER + valid PF payload ............................ PF_CPF
#   non-canonical identifier/length framing, indefinite length,
#   truncated or malformed TLV, trailing data, several inner TLVs,
#   non-canonical type-id OID (value, nested or [0] wrapper) ..... AMBIGUOUS
#   wrong class / constructed method / unsupported universal type
#   after valid framing .......................................... MALFORMED
# Values cryptography refuses to build are spliced over a same-length valid placeholder at structural
# offsets found by the TLV walker above (never by a byte search); every spliced case first checks the
# placeholder certificate (control), then that only the target span changed and that the outer structure
# still locates the same otherNames.
_P = BASE.encode()
_GOOD = octet(_P)  # canonical PF value: 47 bytes
IA5 = 0x16
BIT_STRING = 0x03
_Level = Literal["value", "wrapper", "oid", "contents"]


class _Span(NamedTuple):
    start: int
    end: int


def _oid_der(dotted: str) -> bytes:
    return cast(bytes, asn1_core.ObjectIdentifier(dotted).dump())


def _expected(status: HolderStatus) -> HolderIdentity:
    return HolderIdentity(status, CPF if status is HolderStatus.PF_CPF else None)


def _assert_rejected(der: bytes, status: HolderStatus) -> None:
    result = holder_identity(der)  # called directly: no exception may escape
    assert result == HolderIdentity(status)
    assert result.cpf is None


def _general_names(der: bytes) -> _Node:
    """The GeneralNames SEQUENCE of the single subjectAltName (same structural walk as _pf_value_span)."""
    certificate = _node(der, 0, len(der))
    _require(certificate, _SEQUENCE, "Certificate")
    top = _children(der, certificate.content_start, certificate.content_end)
    if not top:
        raise LookupError("empty Certificate")
    _require(top[0], _SEQUENCE, "TBSCertificate")
    tbs_children = _children(der, top[0].content_start, top[0].content_end)
    wrappers = [c for c in tbs_children if c.shape == _EXTENSIONS_WRAPPER]
    if len(wrappers) != 1:
        raise LookupError(f"{len(wrappers)} [3] extensions wrappers")
    inner = _children(der, wrappers[0].content_start, wrappers[0].content_end)
    if len(inner) != 1:
        raise LookupError("[3] must hold exactly one Extensions")
    _require(inner[0], _SEQUENCE, "Extensions")
    san_values: list[_Node] = []
    for extension in _children(der, inner[0].content_start, inner[0].content_end):
        _require(extension, _SEQUENCE, "Extension")
        parts = _children(der, extension.content_start, extension.content_end)
        if parts and _oid_of(der, parts[0]) == SAN_OID:
            _require(parts[-1], _OCTET_SHAPE, "extnValue")
            san_values.append(parts[-1])
    if len(san_values) != 1:
        raise LookupError(f"{len(san_values)} subjectAltName extensions")
    names = _node(der, san_values[0].content_start, san_values[0].content_end)
    _require(names, _SEQUENCE, "GeneralNames")
    return names


def _other_name_parts(der: bytes) -> list[tuple[_Span, _Span, _Span]]:
    """(contents, type-id TLV, [0] wrapper TLV) of every otherName, in SAN order, from framing alone: the
    type-id's own header gives its size and the wrapper is whatever follows it. Neither the type-id nor
    the wrapper is parsed, so a mutated one is still located."""
    names = _general_names(der)
    out: list[tuple[_Span, _Span, _Span]] = []
    for general_name in _children(der, names.content_start, names.content_end):
        if general_name.shape != _OTHER_NAME:
            continue
        contents = _Span(general_name.content_start, general_name.content_end)
        size = cast(int, asn1_parser.peek(der[contents.start : contents.end]))
        oid = _Span(contents.start, contents.start + size)
        assert oid.end < contents.end
        out.append((contents, oid, _Span(oid.end, contents.end)))
    return out


def _splice_at(der: bytes, index: int, level: _Level, replacement: bytes) -> bytes:
    """``der`` with ``replacement`` written over the same-length span of the ``index``-th otherName:
    ``value`` (contents of the [0] wrapper), ``wrapper`` (the whole [0] TLV), ``oid`` (the type-id TLV) or
    ``contents`` (type-id and wrapper). Nothing else changes and the outer structure still locates the
    same otherNames."""
    parts = _other_name_parts(der)
    contents, oid, wrapper = parts[index]
    if level == "oid":
        span = oid
    elif level == "wrapper":
        span = wrapper
    elif level == "contents":
        span = contents
    else:  # the placeholder wrapper is canonical, so it parses
        node = _node(der, wrapper.start, wrapper.end)
        span = _Span(node.content_start, node.content_end)
    placeholder = der[span.start : span.end]
    assert len(replacement) == len(placeholder)
    assert replacement != placeholder
    out = der[: span.start] + replacement + der[span.end :]
    assert len(out) == len(der)
    assert out[: span.start] == der[: span.start]
    assert out[span.end :] == der[span.end :]
    assert out[span.start : span.end] == replacement
    relocated = _other_name_parts(out)
    assert [p[0] for p in relocated] == [p[0] for p in parts]
    if level != "contents":
        assert relocated == parts
    return out


def _text_placeholder(total: int) -> tuple[bytes, HolderStatus]:
    """A valid OCTET STRING of ``total`` bytes and the status a PF otherName holding it must give: a
    well-formed PF text (PF_CPF) when its length is a PF length, otherwise a filler (MALFORMED)."""
    assert 2 <= total < 0x82
    size = total - 2
    if len(BASE) <= size <= len(BASE) + 10:
        return _octet(BASE + "S" * (size - len(BASE))), HolderStatus.PF_CPF
    return tlv(0x04, b"Q" * size), HolderStatus.MALFORMED


def _spliced_pf(
    level: Literal["value", "wrapper"],
    replacement: bytes,
    *,
    before: Sequence[x509.OtherName] = (),
    after: Sequence[x509.OtherName] = (),
    control: HolderStatus | None = None,
) -> bytes:
    """A certificate whose PF otherName value (``value``) or whole [0] wrapper (``wrapper``) is
    ``replacement``. The placeholder certificate is checked first: ``control`` or, by default, the status
    of the placeholder text."""
    total = len(replacement) - 2 if level == "wrapper" else len(replacement)
    placeholder, placeholder_status = _text_placeholder(total)
    der = _cert([*before, _pf(placeholder), *after]).der
    assert holder_identity(der) == _expected(placeholder_status if control is None else control)
    return _splice_at(der, len(before), level, replacement)


# ------------------------------------------------------------------ H-01: positive controls
@pytest.mark.parametrize("printable", [False, True], ids=["octet-string", "printable-string"])
@pytest.mark.parametrize("length", [45, 50, 55])
def test_h01_canonical_pf_values_are_accepted(length: int, printable: bool) -> None:
    text = BASE + "S" * (length - len(BASE))
    assert len(text) == length
    value = _printable(text) if printable else _octet(text)
    assert _identity(_pf(value)) == HolderIdentity(HolderStatus.PF_CPF, CPF)


UNRELATED_OTHER_NAMES = [
    pytest.param(
        "1.3.6.1.5.5.7.8.3",
        tlv(0x30, tlv(UTF8, b"SYNTHETIC-PERMANENT-ID") + _oid_der("1.3.6.1.5.5.7.8.3")),
        id="permanent-identifier-like-sequence",
    ),
    pytest.param(
        "1.3.6.1.5.5.7.8.4",
        tlv(0x30, _oid_der("1.3.6.1.4.1.311.99") + octet(b"\x01\x02\x03")),
        id="hardware-module-name-like-sequence",
    ),
    pytest.param("1.3.6.1.4.1.311.20.2.3", tlv(UTF8, b"titular@example.invalid"), id="upn-utf8-string"),
    pytest.param("1.2.3.4.5", tlv(0x30, octet(b"Z" * 200)), id="sequence-canonical-long-form-length"),
    pytest.param("2.999.1234567", octet(b"unrelated"), id="canonical-large-arc-oid"),
    pytest.param("1.3.6.1.4.1.311.20.2.3", octet(b"unrelated"), id="upn-oid-with-octet-string"),
]


@pytest.mark.parametrize("pf_first", [True, False], ids=["pf-first", "pf-last"])
@pytest.mark.parametrize(("oid", "value"), UNRELATED_OTHER_NAMES)
def test_h01_canonical_pf_next_to_unrelated_other_names_is_accepted(
    oid: str, value: bytes, pf_first: bool
) -> None:
    """An unrelated otherName with canonical DER, of any type and length form, never suppresses the PF."""
    unrelated, pf = _other(oid, value), _pf(_octet(BASE))
    result = _identity(*((pf, unrelated) if pf_first else (unrelated, pf)))
    assert result == HolderIdentity(HolderStatus.PF_CPF, CPF)


def test_h01_the_long_form_unrelated_value_really_uses_the_long_form() -> None:
    value = tlv(0x30, octet(b"Z" * 200))
    assert value[:3] == b"\x30\x81\xcb"
    assert len(value) - 3 >= 0x80


# ------------------------------------------------------------------ H-01: encoding failures -> AMBIGUOUS
NON_DER_PF_VALUES = [
    pytest.param(b"\x04\x81\x2d" + _P, id="long-form-for-short-length"),
    pytest.param(b"\x04\x82\x00\x2d" + _P, id="redundant-leading-zero-length"),
    pytest.param(b"\x04\x84\x00\x00\x00\x2d" + _P, id="four-length-octets"),
    pytest.param(b"\x04\xff" + _P, id="reserved-0xff-length-octet"),
    pytest.param(b"\x13\x81\x2d" + _P, id="printable-long-form-length"),
    pytest.param(b"\x24\x80" + _GOOD + b"\x00\x00", id="indefinite-constructed-1-fragment"),
    pytest.param(
        b"\x24\x80" + octet(_P[:20]) + octet(_P[20:]) + b"\x00\x00", id="indefinite-constructed-2-fragments"
    ),
    pytest.param(b"\x24\x80\x24\x80" + _GOOD + b"\x00\x00\x00\x00", id="nested-indefinite"),
    pytest.param(b"\x24\x80" + tlv(0x24, _GOOD) + b"\x00\x00", id="definite-constructed-inside-indefinite"),
    pytest.param(b"\x24\x80" + _GOOD, id="indefinite-missing-end-of-contents"),
    pytest.param(b"\x04\x80" + _P + b"\x00\x00", id="primitive-with-indefinite-length"),
    pytest.param(_GOOD + b"\x00", id="trailing-byte"),
    pytest.param(_GOOD + octet(b"A"), id="two-inner-tlvs"),
    pytest.param(b"\x04\x2d" + _P[:20], id="truncated"),
    pytest.param(b"\x1f\x04\x2d" + _P, id="non-minimal-high-tag-number-identifier"),
    pytest.param(b"\x24\x80" + tlv(PRINTABLE, _P) + b"\x00\x00", id="indefinite-printable-fragment"),
    pytest.param(b"\x24\x80" + tlv(0x80, _P) + b"\x00\x00", id="indefinite-context-fragment"),
    pytest.param(b"\x24\x80\x05\x00\x00\x00", id="indefinite-null-fragment"),
]


@pytest.mark.parametrize("value", NON_DER_PF_VALUES)
def test_h01_non_der_pf_value_is_ambiguous(value: bytes) -> None:
    mutated = _spliced_pf("value", value)
    assert _reparsed_pf_wrapper_contents(mutated) == value
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


NON_DER_PF_WRAPPERS = [
    pytest.param(b"\xa0\x81" + bytes([len(_GOOD)]) + _GOOD, id="non-minimal-wrapper-length"),
    pytest.param(b"\xa0\x82\x00" + bytes([len(_GOOD)]) + _GOOD, id="wrapper-redundant-leading-zero-length"),
    pytest.param(
        b"\xa0\x81" + bytes([len(_P) + 3]) + b"\x04\x81\x2d" + _P, id="both-wrapper-and-value-non-minimal"
    ),
    pytest.param(b"\xa0\x80" + _GOOD + b"\x00\x00", id="indefinite-wrapper"),
    pytest.param(b"\xa0\x80\x24\x80" + _GOOD + b"\x00\x00\x00\x00", id="indefinite-wrapper-and-value"),
    pytest.param(b"\xa0\x80" + _GOOD, id="indefinite-wrapper-missing-end-of-contents"),
]


@pytest.mark.parametrize("wrapper", NON_DER_PF_WRAPPERS)
def test_h01_non_der_pf_wrapper_is_ambiguous(wrapper: bytes) -> None:
    _assert_rejected(_spliced_pf("wrapper", wrapper), HolderStatus.AMBIGUOUS)


def test_h01_canonical_pf_wrapper_splice_lands_where_holder_identity_reads() -> None:
    """Control for the wrapper-level splice: a canonical wrapper over the placeholder changes the CPF."""
    mutated = _spliced_pf("wrapper", tlv(0xA0, _octet(BASE_B)))
    assert holder_identity(mutated) == HolderIdentity(HolderStatus.PF_CPF, CPF_B)


def test_h01_unrelated_other_name_with_non_minimal_length_next_to_a_valid_pf_is_ambiguous() -> None:
    """The approved generic framing check, not a new policy for unknown otherNames: every otherName must
    be DER-framed (type-id, [0] wrapper and value), so a non-minimal length in an UNRELATED otherName makes
    the whole identification ambiguous even though the PF otherName next to it is canonical."""
    replacement = b"\x04\x81\x05hello"
    der = _cert([_other("1.2.3.4.5", _placeholder_for(replacement)), _pf(_octet(BASE))]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    _assert_rejected(_splice_at(der, 0, "value", replacement), HolderStatus.AMBIGUOUS)


# ------------------------------------------------------------------ H-01: type failures -> MALFORMED
WRONG_TYPE_PF_VALUES = [
    pytest.param(tlv(0x84, _P), id="context-4-primitive"),
    pytest.param(tlv(0x44, _P), id="application-4-primitive"),
    pytest.param(tlv(0xC4, _P), id="private-4-primitive"),
    pytest.param(tlv(0xA4, _P), id="context-4-constructed-raw-payload"),
    pytest.param(tlv(0x24, _P), id="constructed-octet-string-raw-payload"),
    pytest.param(tlv(0x24, _GOOD), id="constructed-octet-string-one-fragment"),
    pytest.param(tlv(0x33, tlv(PRINTABLE, _P)), id="constructed-printable-string-one-fragment"),
    pytest.param(tlv(0x93, _P), id="context-19-primitive"),
    pytest.param(tlv(UTF8, _P), id="utf8-string"),
    pytest.param(tlv(IA5, _P), id="ia5-string"),
    pytest.param(tlv(BIT_STRING, _P), id="bit-string"),
    pytest.param(tlv(INTEGER, _P), id="integer"),
]


@pytest.mark.parametrize("value", WRONG_TYPE_PF_VALUES)
def test_h01_wrong_type_after_valid_framing_is_malformed(value: bytes) -> None:
    """The framing is canonical DER, so the value is read; its class, method or type is not an OCTET
    STRING or PrintableString, hence MALFORMED (a primitive context/application/private [4] used to be read
    as a CPF because asn1crypto loads any [4] as an OctetString)."""
    assert value[1] == len(value) - 2 < 0x80  # precondition: minimal definite short-form length
    mutated = _spliced_pf("value", value)
    assert _reparsed_pf_wrapper_contents(mutated) == value
    _assert_rejected(mutated, HolderStatus.MALFORMED)


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(BIRTH + CPF[:-1] + str((int(CPF[-1]) + 1) % 10) + TAIL, id="bad-check-digit"),
        pytest.param(BASE[:44], id="44-characters"),
        pytest.param(BASE + "S" * 11, id="56-characters"),
    ],
)
def test_h01_valid_encoding_with_invalid_pf_semantics_stays_malformed(text: str) -> None:
    _assert_rejected(_cert([_pf(_octet(text))]).der, HolderStatus.MALFORMED)


# ------------------------------------------------------------------ H-01: F4, type-id OBJECT IDENTIFIER
def test_h01_canonical_pf_type_id_lands_where_holder_identity_reads() -> None:
    assert _oid_der(PF_OID) == b"\x06\x05\x60\x4c\x01\x03\x01"
    der = _cert([_other("2.16.76.1.3.5", _octet(BASE))]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.NOT_PF)  # control: not the PF OID
    mutated = _splice_at(der, 0, "oid", _oid_der(PF_OID))
    assert holder_identity(mutated) == HolderIdentity(HolderStatus.PF_CPF, CPF)


NON_CANONICAL_PF_OIDS = [
    pytest.param(b"\x06\x06\x60\x80\x4c\x01\x03\x01", id="leading-0x80-subidentifier-octet"),
    pytest.param(b"\x06\x06\x60\x4c\x01\x03\x01\x80", id="last-octet-with-bit-8-set"),
]


@pytest.mark.parametrize("oid_tlv", NON_CANONICAL_PF_OIDS)
def test_h01_non_canonical_pf_type_id_is_ambiguous(oid_tlv: bytes) -> None:
    placeholder_oid = "2.16.76.1.3.200"  # canonical, 06 06 60 4C 01 03 81 48: same length as the forgeries
    assert len(_oid_der(placeholder_oid)) == len(oid_tlv)
    der = _cert([_other(placeholder_oid, _octet(BASE))]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.NOT_PF)  # control
    _assert_rejected(_splice_at(der, 0, "oid", oid_tlv), HolderStatus.AMBIGUOUS)


def test_h01_leading_0x80_type_id_is_the_pf_oid_for_a_lenient_parser() -> None:
    """Why the forgery matters: a lenient reader sees the PF OID in the leading-0x80 encoding."""
    forged = b"\x06\x06\x60\x80\x4c\x01\x03\x01"
    assert asn1_core.ObjectIdentifier.load(forged).dotted == PF_OID
    assert forged != _oid_der(PF_OID)


NON_CANONICAL_UNRELATED_OIDS = [
    pytest.param("1.2.3.4.5", b"\x06\x04\x2a\x80\x03\x04", id="leading-0x80-subidentifier-octet"),
    pytest.param("1.2.3.4.5", b"\x06\x04\x2a\x03\x04\x85", id="last-octet-with-bit-8-set"),
    pytest.param("1.2", b"\x06\x01\x80", id="only-an-unterminated-subidentifier"),
]


@pytest.mark.parametrize(("placeholder_oid", "oid_tlv"), NON_CANONICAL_UNRELATED_OIDS)
def test_h01_non_canonical_unrelated_type_id_next_to_a_valid_pf_is_ambiguous(
    placeholder_oid: str, oid_tlv: bytes
) -> None:
    der = _cert([_other(placeholder_oid, _octet("unrelated")), _pf(_octet(BASE))]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    _assert_rejected(_splice_at(der, 0, "oid", oid_tlv), HolderStatus.AMBIGUOUS)


def test_h01_type_id_with_empty_contents_is_ambiguous() -> None:
    """``06 00`` is shorter than any canonical OID, so it is spliced over the whole otherName contents
    (type-id and wrapper, 56 bytes), followed by a canonical wrapper holding a valid 50-character PF value."""
    replacement = b"\x06\x00" + tlv(0xA0, _octet(BASE + "SSPSP"))
    der = _cert([_other("2.16.76.1.3.5", _octet(BASE))]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.NOT_PF)  # control
    _assert_rejected(_splice_at(der, 0, "contents", replacement), HolderStatus.AMBIGUOUS)


# ------------------------------------------------------------------ H-01: status precedence
@pytest.mark.parametrize("pj_first", [True, False], ids=["pj-first", "pj-last"])
@pytest.mark.parametrize("pj_oid", [PJ_CNPJ_OID, PJ_RESPONSIBLE_OID])
def test_h01_non_der_pf_value_next_to_a_pj_identifier_never_yields_a_cpf(pj_oid: str, pj_first: bool) -> None:
    pj = [_other(pj_oid, _octet("X" * 14))]
    mutated = _spliced_pf(
        "value",
        b"\x04\x81\x2d" + _P,
        before=pj if pj_first else (),
        after=() if pj_first else pj,
        control=HolderStatus.AMBIGUOUS,  # a PF next to a PJ identifier is contradictory
    )
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


@pytest.mark.parametrize("non_der_first", [True, False], ids=["non-der-first", "non-der-last"])
def test_h01_two_pf_other_names_with_one_non_der_value_are_ambiguous(non_der_first: bool) -> None:
    other_pf = [_pf(_octet(BASE_B))]
    mutated = _spliced_pf(
        "value",
        b"\x04\x81\x2d" + _P,
        before=() if non_der_first else other_pf,
        after=other_pf if non_der_first else (),
        control=HolderStatus.AMBIGUOUS,  # two PF otherNames, even if both are well formed
    )
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


# -------------------------------------------------------------- H-01b: GeneralName and GeneralNames framing
def _general_name_spans(der: bytes) -> list[_Span]:
    """The whole GeneralName TLV of every otherName, in SAN order (structural walk, no byte search)."""
    names = _general_names(der)
    return [
        _Span(g.start, g.end)
        for g in _children(der, names.content_start, names.content_end)
        if g.shape == _OTHER_NAME
    ]


def _splice_span(der: bytes, span: _Span, replacement: bytes) -> bytes:
    """``replacement`` over the same-length ``span`` of ``der``; nothing outside the span changes."""
    assert len(replacement) == span.end - span.start
    assert replacement != der[span.start : span.end]
    out = der[: span.start] + replacement + der[span.end :]
    assert len(out) == len(der)
    assert out[: span.start] == der[: span.start]
    assert out[span.end :] == der[span.end :]
    assert out[span.start : span.end] == replacement
    return out


def _general_name(oid: str, value: bytes, *, long_form: bool = False) -> bytes:
    """The DER of ``otherName [0] IMPLICIT { type-id, [0] EXPLICIT value }`` as a GeneralName; with
    ``long_form`` the [0] length is the non-minimal ``81 LL``."""
    contents = _oid_der(oid) + tlv(0xA0, value)
    assert len(contents) < 0x80
    header = b"\xa0\x81" + bytes([len(contents)]) if long_form else bytes([0xA0, len(contents)])
    return header + contents


@pytest.mark.parametrize("target", ["unrelated", "pf"])
def test_h01_non_minimal_other_name_length_is_ambiguous(target: str) -> None:
    """The otherName [0] IMPLICIT header itself must be DER: ``A0 81 LL`` is spliced over the whole
    GeneralName TLV, whose contents are one byte shorter (canonical inside) so the total is unchanged."""
    if target == "unrelated":
        unrelated = "1.2.3.4.5"
        others = [_other(unrelated, _octet("Q" * 10)), _pf(_octet(BASE))]
        placeholder = _general_name(unrelated, octet(b"Q" * 10))
        replacement = _general_name(unrelated, octet(b"R" * 9), long_form=True)
        index = 0
    else:
        others = [_pf(_octet(BASE + "SSPSP"))]
        placeholder = _general_name(PF_OID, _octet(BASE + "SSPSP"))
        replacement = _general_name(PF_OID, _octet(BASE + "SSPS"), long_form=True)
        index = 0
    der = _cert(others).der
    span = _general_name_spans(der)[index]
    assert der[span.start : span.end] == placeholder  # the locator and the builder agree
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    mutated = _splice_span(der, span, replacement)
    assert _general_name_spans(mutated) == _general_name_spans(der)
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


def test_h01_non_minimal_general_names_length_is_ambiguous() -> None:
    """The GeneralNames SEQUENCE header (the subjectAltName extnValue contents) must be DER: ``30 81 LL``
    is spliced over the whole SEQUENCE, with one byte less content (an unrelated otherName shrunk by one
    byte, its own lengths canonical) so the total is unchanged."""
    unrelated, pf = "1.2.3.4.5", _octet(BASE)
    der = _cert([_other(unrelated, _octet("Q" * 10)), _pf(pf)]).der
    names = _general_names(der)
    span = _Span(names.start, names.end)
    content = _general_name(unrelated, octet(b"Q" * 10)) + _general_name(PF_OID, pf)
    assert der[span.start : span.end] == tlv(0x30, content)  # the locator and the builder agree
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    shrunk = _general_name(unrelated, octet(b"R" * 9)) + _general_name(PF_OID, pf)
    assert len(shrunk) == len(content) - 1 < 0x80
    mutated = _splice_span(der, span, b"\x30\x81" + bytes([len(shrunk)]) + shrunk)
    relocated = _general_names(mutated)
    assert (relocated.start, relocated.end) == (span.start, span.end)
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


NO_SPEC_TAG_PF_VALUES = [
    pytest.param(tlv(0x80, _P), id="context-0-primitive"),
    pytest.param(tlv(0x40, _P), id="application-0-primitive"),
    pytest.param(tlv(0x0E, _P), id="universal-14-primitive"),
]


@pytest.mark.parametrize("value", NO_SPEC_TAG_PF_VALUES)
def test_h01_pf_value_with_a_tag_asn1crypto_has_no_spec_for_is_malformed(value: bytes) -> None:
    """Valid framing, a tag without an asn1crypto spec: MALFORMED (a wrong type), not AMBIGUOUS."""
    assert value[1] == len(value) - 2 < 0x80
    mutated = _spliced_pf("value", value)
    assert _reparsed_pf_wrapper_contents(mutated) == value
    _assert_rejected(mutated, HolderStatus.MALFORMED)


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(b"\xa0\x03\x02\x01\x00", id="constructed-context-0"),
        pytest.param(b"\x8e\x01X", id="primitive-context-14"),
    ],
)
def test_h01e_unrelated_other_name_value_asn1crypto_cannot_decode_stays_ambiguous(value: bytes) -> None:
    """Preserved pre-existing behavior (H-01e is out of scope here, not a new policy): every non-PF value
    is still loaded strictly, so an unrelated value asn1crypto cannot decode makes the identification
    ambiguous even next to a canonical PF. The control shows the same certificate shape is accepted."""
    unrelated = "1.2.3.4.5"
    assert _identity(_pf(_octet(BASE)), _other(unrelated, _octet("ok"))) == HolderIdentity(
        HolderStatus.PF_CPF, CPF
    )
    _assert_rejected(_cert([_pf(_octet(BASE)), _other(unrelated, value)]).der, HolderStatus.AMBIGUOUS)


def test_h01_reserved_0xff_length_octet_with_all_length_octets_present_is_ambiguous() -> None:
    """``04 FF`` announces 127 length octets; here they are present (126 zeros and ``05``), so asn1crypto
    reads a length of 5 followed by 5 bytes, although X.690 8.1.3.5 c) forbids the 0xFF initial length
    octet even in BER."""
    value = b"\x04\xff" + b"\x00" * 126 + b"\x05" + b"ABCDE"
    placeholder = tlv(0x04, b"Q" * (len(value) - 3))  # canonical long form (04 81 LL), same total length
    assert len(placeholder) == len(value)
    assert placeholder[:2] == b"\x04\x81"
    der = _cert([_pf(placeholder)]).der
    assert holder_identity(der) == HolderIdentity(HolderStatus.MALFORMED)  # control: wrong length
    mutated = _splice_at(der, 0, "value", value)
    assert _reparsed_pf_wrapper_contents(mutated) == value
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


# ------------------------------------------------------------------ H-01c: SEC-I01, headers ending in 0x80
# A canonical GeneralName with exactly 128 content bytes has the header ``A0 81 80``. asn1crypto's dump()
# re-encodes any value whose header ends in 0x80, so a check on a dump()ed copy would see a normalised
# encoding: the defects below must be rejected on the wire bytes. Every GeneralName below is 131 bytes
# (header ``A0 81 80`` + 128 content bytes), spliced whole over a canonical placeholder of the same size.
_FILLER = (BASE + "S" * 71).encode()  # 116 characters: filler only, it is never reached as a PF text
_PF_OID_TLV = _oid_der(PF_OID)  # 7 bytes
_LEADING_0X80_PF_OID = b"\x06\x06\x60\x80\x4c\x01\x03\x01"  # 8 bytes


def _name_128(contents: bytes) -> bytes:
    assert len(contents) == 128
    return b"\xa0\x81\x80" + contents


def _placeholder_128() -> tuple[bytes, _Span, bytes]:
    """(der, span of the 131-byte GeneralName, the GeneralName) of a certificate holding only a canonical
    unrelated otherName with 128 content bytes: 6 (type-id) + 2 (wrapper) + 120 (04 76 + 118 bytes)."""
    der = _cert([_other("1.2.3.4.5", tlv(0x04, b"Q" * 118))]).der
    (span,) = _general_name_spans(der)
    name = der[span.start : span.end]
    assert len(name) == 131
    assert name[:3] == b"\xa0\x81\x80"
    assert holder_identity(der) == HolderIdentity(HolderStatus.NOT_PF)  # control
    return der, span, name


H01C_DEFECTS = [
    # PF type-id (7) + wrapper A0 77 (2) + 119: 24 80 (2), 04 2D <BASE> (47), 34 x 04 00 (68), 00 00 (2)
    pytest.param(
        _PF_OID_TLV + tlv(0xA0, b"\x24\x80" + _GOOD + b"\x04\x00" * 34 + b"\x00\x00"),
        id="indefinite-pf-value",
    ),
    # PF type-id (7) + wrapper A0 81 76 (3) + 118: a canonical OCTET STRING of 116 bytes
    pytest.param(_PF_OID_TLV + b"\xa0\x81\x76" + tlv(0x04, _FILLER), id="non-minimal-wrapper-length"),
    # PF type-id (7) + wrapper A0 77 (2) + 119: 04 81 74 (3) + 116 bytes
    pytest.param(_PF_OID_TLV + tlv(0xA0, b"\x04\x81\x74" + _FILLER), id="non-minimal-value-length"),
    # PF type-id (7) + wrapper A0 77 (2) + 119: the canonical PF value (47) + one extra OCTET STRING (72)
    pytest.param(_PF_OID_TLV + tlv(0xA0, _GOOD + octet(b"Z" * 70)), id="two-tlvs-in-the-wrapper"),
]


@pytest.mark.parametrize("contents", H01C_DEFECTS)
def test_h01c_defect_inside_a_128_byte_pf_other_name_is_ambiguous(contents: bytes) -> None:
    der, span, _ = _placeholder_128()
    mutated = _splice_span(der, span, _name_128(contents))
    assert _general_name_spans(mutated) == [span]
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


def test_h01c_non_canonical_pf_type_id_in_a_128_byte_other_name_is_ambiguous() -> None:
    """Type-id 8 bytes (leading 0x80) + wrapper A0 76 (2) + 118: an OCTET STRING of 116 bytes. The canonical
    twin (same layout, OID 2.16.76.1.3.200) is not a PF otherName, which isolates the type-id as the
    defect."""
    der, span, _ = _placeholder_128()
    wrapper = tlv(0xA0, tlv(0x04, _FILLER))
    twin = _splice_span(der, span, _name_128(_oid_der("2.16.76.1.3.200") + wrapper))
    assert holder_identity(twin) == HolderIdentity(HolderStatus.NOT_PF)  # control
    mutated = _splice_span(der, span, _name_128(_LEADING_0X80_PF_OID + wrapper))
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


@pytest.mark.parametrize("pf_first", [True, False], ids=["pf-first", "pf-last"])
def test_h01c_canonical_pf_next_to_a_128_byte_unrelated_other_name_is_accepted(pf_first: bool) -> None:
    pf, unrelated = _pf(_octet(BASE)), _other("1.2.3.4.5", tlv(0x04, b"Q" * 118))
    der = _cert([pf, unrelated] if pf_first else [unrelated, pf]).der
    assert any(
        der[s.start : s.start + 3] == b"\xa0\x81\x80" and s.end - s.start == 131
        for s in _general_name_spans(der)
    )
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)


def test_h01c_indefinite_other_name_header_is_ambiguous() -> None:
    """``A0 80 ... 00 00`` over an unrelated otherName (22 bytes: contents 18 = type-id 6 + wrapper 12)."""
    unrelated = "1.2.3.4.5"
    der = _cert([_other(unrelated, octet(b"Q" * 10)), _pf(_octet(BASE))]).der
    span = _general_name_spans(der)[0]
    assert der[span.start : span.end] == _general_name(unrelated, octet(b"Q" * 10))
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    contents = _oid_der(unrelated) + tlv(0xA0, octet(b"R" * 8))
    assert len(contents) == 18
    mutated = _splice_span(der, span, b"\xa0\x80" + contents + b"\x00\x00")
    assert _general_name_spans(mutated)[1:] == _general_name_spans(der)[1:]
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


def test_h01c_indefinite_general_names_header_is_ambiguous() -> None:
    """``30 80 ... 00 00`` over the whole GeneralNames (82 bytes); the unrelated value shrinks by 2 bytes."""
    unrelated, pf = "1.2.3.4.5", _octet(BASE)
    der = _cert([_other(unrelated, octet(b"Q" * 10)), _pf(pf)]).der
    names = _general_names(der)
    span = _Span(names.start, names.end)
    content = _general_name(unrelated, octet(b"Q" * 10)) + _general_name(PF_OID, pf)
    assert der[span.start : span.end] == tlv(0x30, content)
    assert len(content) == 80
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    shrunk = _general_name(unrelated, octet(b"R" * 8)) + _general_name(PF_OID, pf)
    assert len(shrunk) == 78
    mutated = _splice_span(der, span, b"\x30\x80" + shrunk + b"\x00\x00")
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)


def test_h01c_128_byte_general_names_with_an_indefinite_pf_value_is_ambiguous() -> None:
    """GeneralNames content of exactly 128 bytes (header ``30 81 80``): the PF otherName is 58 bytes and
    the unrelated one 70 (type-id 6 + wrapper 62 = A0 3C + 04 3A + 58 bytes)."""
    der = _cert([_pf(_octet(BASE)), _other("1.2.3.4.5", tlv(0x04, b"Q" * 58))]).der
    names = _general_names(der)
    assert der[names.start : names.start + 3] == b"\x30\x81\x80"
    assert names.end - names.content_start == 128
    assert holder_identity(der) == HolderIdentity(HolderStatus.PF_CPF, CPF)  # control
    replacement = b"\x24\x80" + octet(b"A" * 41) + b"\x00\x00"  # same 47 bytes as the canonical PF value
    assert len(replacement) == len(_GOOD)
    mutated = _splice_at(der, 0, "value", replacement)
    _assert_rejected(mutated, HolderStatus.AMBIGUOUS)
