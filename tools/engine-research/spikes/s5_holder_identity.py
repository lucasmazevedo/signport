# Spike S5 (E7a, disposable): extraction of ICP-Brasil holder identifiers from synthetic
# certificates built per DOC-ICP-04 v8.3 items 7.1.2.2 and 7.1.2.3. All values are fictitious;
# the CPF numbers are derived from a fixed pattern and are not associated with anyone.
import datetime as dt
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[3] / "apps" / "engine"
sys.path.insert(0, str(ENGINE))

from asn1crypto import core  # noqa: E402
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from tests.support.pki import make_root, new_key  # noqa: E402

PF = "2.16.76.1.3.1"  # PF holder: birth date(8) CPF(11) NIS(11) RG(15) issuer+UF(<=10)
PJ_RESP = "2.16.76.1.3.4"  # PJ: same layout, for the RESPONSIBLE person
PJ_RESP_NAME = "2.16.76.1.3.2"
PJ_CNPJ = "2.16.76.1.3.3"
ALLOWED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")


def cpf_check_digits(base9: str) -> str:
    def dv(digits: str) -> str:
        weight = len(digits) + 1
        s = sum(int(d) * (weight - i) for i, d in enumerate(digits))
        r = (s * 10) % 11
        return "0" if r == 10 else str(r)

    d1 = dv(base9)
    return base9 + d1 + dv(base9 + d1)


def cpf_valid(cpf: str) -> bool:
    return len(cpf) == 11 and cpf.isdigit() and len(set(cpf)) > 1 and cpf_check_digits(cpf[:9]) == cpf


SYNTH_CPF = cpf_check_digits("000000001")  # fixed fictitious pattern
BAD_DV_CPF = SYNTH_CPF[:9] + ("0" if SYNTH_CPF[9] != "0" else "1") + SYNTH_CPF[10]


def other(oid: str, value: str | bytes, kind: str = "octet") -> x509.OtherName:
    raw = value.encode("ascii") if isinstance(value, str) else value
    enc = {"octet": core.OctetString(raw), "printable": core.PrintableString(raw.decode("latin-1")), "utf8": core.UTF8String(raw.decode("latin-1"))}[kind]
    return x509.OtherName(x509.ObjectIdentifier(oid), enc.dump())


def cert(names: list[x509.GeneralName] | None, cn: str = "TITULAR SINTETICO") -> x509.Certificate:
    root = make_root()
    key = new_key()
    b = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(root.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
        .not_valid_after(dt.datetime.now(dt.UTC) + dt.timedelta(days=30))
    )
    if names is not None:
        b = b.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return b.sign(root.key, hashes.SHA256())


def pf_value(cpf: str, *, rg: str = "0" * 15, org: str = "") -> str:
    return "01011990" + cpf + "0" * 11 + rg + org


def extract(c: x509.Certificate) -> str:
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return "NO_SAN: holder CPF absent"
    others = san.get_values_for_type(x509.OtherName)
    by_oid: dict[str, list[bytes]] = {}
    for o in others:
        by_oid.setdefault(o.type_id.dotted_string, []).append(o.value)
    pf, pj = by_oid.get(PF, []), by_oid.get(PJ_RESP, [])
    if pf and pj:
        return "AMBIGUOUS: both PF (3.1) and PJ responsible (3.4) present"
    if len(pf) > 1:
        return "AMBIGUOUS: 2.16.76.1.3.1 repeated"
    if pj:
        return f"PJ certificate: holder CPF NOT applicable (CNPJ present={bool(by_oid.get(PJ_CNPJ))}; responsible data is a separate concept)"
    if not pf:
        return "PF otherName absent: holder CPF absent"
    raw = pf[0]
    try:
        v = core.Asn1Value.load(raw, strict=True)
    except Exception:  # noqa: BLE001
        return "MALFORMED: otherName value is not DER"
    if isinstance(v, core.OctetString):
        text_b = v.native
    elif v.tag == 19 and v.class_ == 0:  # PrintableString
        text_b = v.contents
    else:
        return f"MALFORMED: type tag {v.tag} not OCTET STRING/PrintableString (DOC-ICP-04 7.1.2.2 a)"
    try:
        text = text_b.decode("ascii")
    except UnicodeDecodeError:
        return "MALFORMED: non-ASCII content"
    if not set(text) <= ALLOWED:
        return "MALFORMED: characters outside A-Z/0-9 (7.1.2.2 g)"
    if not 45 <= len(text) <= 55:
        return f"MALFORMED: length {len(text)} outside 45..55"
    cpf = text[8:19]
    if not cpf.isdigit():
        return "MALFORMED: CPF positions are not digits"
    if cpf == "0" * 11:
        return "CPF NOT AVAILABLE (zero-filled per 7.1.2.2 b)"
    if not cpf_valid(cpf):
        return f"CPF PRESENT BUT CHECK DIGITS INVALID ({cpf})"
    return f"CPF={cpf} (check digits valid; presence != normative validation of the certificate)"


CASES = {
    "PF OCTET STRING, valid synthetic CPF": [other(PF, pf_value(SYNTH_CPF))],
    "PF PrintableString, valid synthetic CPF": [other(PF, pf_value(SYNTH_CPF), "printable")],
    "PF with RG and issuer+UF": [other(PF, pf_value(SYNTH_CPF, rg="000000012345678", org="SSPSP"))],
    "PF UTF8String (not allowed)": [other(PF, pf_value(SYNTH_CPF), "utf8")],
    "PF CPF zero-filled": [other(PF, pf_value("0" * 11))],
    "PF invalid check digits": [other(PF, pf_value(BAD_DV_CPF))],
    "PF repeated digits 11111111111": [other(PF, pf_value("1" * 11))],
    "PF too short (CPF only)": [other(PF, "01011990" + SYNTH_CPF)],
    "PF lowercase in issuer": [other(PF, pf_value(SYNTH_CPF, org="ssp"))],
    "PF non-digit in CPF": [other(PF, pf_value("0000000A191"))],
    "PF value is an INTEGER": [x509.OtherName(x509.ObjectIdentifier(PF), core.Integer(5).dump())],
    "PF repeated": [other(PF, pf_value(SYNTH_CPF)), other(PF, pf_value(SYNTH_CPF))],
    "PJ (3.4 responsible + 3.2 + 3.3)": [other(PJ_RESP, pf_value(SYNTH_CPF)), other(PJ_RESP_NAME, "RESPONSAVEL SINTETICO"), other(PJ_CNPJ, "0" * 14)],
    "PF and PJ mixed": [other(PF, pf_value(SYNTH_CPF)), other(PJ_RESP, pf_value(SYNTH_CPF))],
    "SAN without ICP otherName": [x509.RFC822Name("sintetico@example.invalid")],
}


def main() -> None:
    print(f"synthetic CPF pattern: {SYNTH_CPF} valid={cpf_valid(SYNTH_CPF)}; bad-DV variant {BAD_DV_CPF} valid={cpf_valid(BAD_DV_CPF)}")
    for name, names in CASES.items():
        print(f"{name:42s} -> {extract(cert(names))}")
    print(f"{'no SAN; CN carries NAME:CPF':42s} -> {extract(cert(None, cn='TITULAR SINTETICO:' + SYNTH_CPF))}  (CN never parsed)")


if __name__ == "__main__":
    main()
