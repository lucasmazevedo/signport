# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7c.1 holder CPF extraction (D-12). Every CPF here is synthetic: a fixed 9-digit pattern plus
computed check digits. Nothing is a real person's number."""

import dataclasses
import datetime as dt
from collections.abc import Sequence
from typing import NamedTuple, cast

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
