# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic ICP-Brasil policy artifacts for E7b.1 tests. Everything is generated in memory.

No official PA, LPA or root certificate is used or stored (SPEC §23, L08). Synthetic policies use
the private-use OID arc 2.999 and a synthetic CNPJ; the signer certificates are issued by the
synthetic lab PKI. The layouts follow RFC 3125 (``SignaturePolicy``) and the ITI ``LPAv2.asn``.
"""

import asyncio
import dataclasses
import datetime as dt
import hashlib
import json
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from asn1crypto import cms, core
from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.sign import signers
from pyhanko_certvalidator.registry import SimpleCertificateStore
from support.pki import NOW, Issued, new_key, subject_key_id

from signport_engine.policies.icp_brasil.registry import (
    ADRB_PADES_PROFILE,
    REGISTRY,
    SignaturePolicy,
    Support,
)

SYNTHETIC_CNPJ = "11222333000181"  # synthetic test value (valid check digits), not the ITI
SHA256_ALG = bytes.fromhex("300b0609608648016503040201")  # AlgorithmIdentifier sha256, no params


def tlv(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(body)]) + body + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def oid(dotted: str) -> bytes:
    return core.ObjectIdentifier(dotted).dump()


def gentime(value: dt.datetime) -> bytes:
    return tlv(0x18, value.astimezone(dt.UTC).strftime("%Y%m%d%H%M%SZ").encode())


def utf8(text: str) -> bytes:
    return tlv(0x0C, text.encode())


def octet(data: bytes) -> bytes:
    return tlv(0x04, data)


def pdf_entries(filter_value: str = "PBAD_PAdES", subfilter_value: str = "PBAD.PAdES") -> bytes:
    return seq(
        seq(utf8("Type"), octet(utf8("Sig"))),
        seq(utf8("Filter"), octet(utf8(filter_value))),
        seq(utf8("SubFilter"), octet(utf8(subfilter_value))),
        seq(utf8("Contents")),
        seq(utf8("ByteRange")),
    )


def synthetic_pa(
    policy_oid: str,
    period: tuple[dt.datetime, dt.datetime],
    *,
    entries: bytes | None = None,
    corrupt_hash: bool = False,
) -> bytes:
    extension = seq(oid("2.16.76.1.8.1"), octet(entries if entries is not None else pdf_entries()))
    info = seq(
        oid(policy_oid),
        gentime(period[0]),
        tlv(0xA4, seq()),  # policyIssuerName placeholder
        utf8("SYNTHETIC POLICY - NOT ICP-BRASIL"),
        seq(seq(gentime(period[0]), gentime(period[1])), seq(tlv(0xA2, seq(extension)))),
    )
    digest = hashlib.sha256(seq(oid("2.16.840.1.101.3.4.2.1")) + info).digest()
    if corrupt_hash:
        digest = bytes(32)
    return seq(seq(oid("2.16.840.1.101.3.4.2.1")), info, octet(digest))


def internal_hash(pa: bytes) -> str:
    # mirrors the RFC 3125 rule independently of the production parser: alg || info, no outer T/L
    body = pa[2:] if pa[1] < 0x80 else pa[2 + (pa[1] & 0x7F) :]
    return hashlib.sha256(body[: len(body) - 34]).hexdigest()


@dataclass(frozen=True)
class LpaItem:
    policy_oid: str
    period: tuple[dt.datetime, dt.datetime]
    file_sha256: str
    revoked_at: dt.datetime | None = None
    uri: str = "http://policies.invalid/pa.der"


def synthetic_lpa(items: Sequence[LpaItem], next_update: dt.datetime, *, version: int | None = None) -> bytes:
    infos = []
    for it in items:
        parts = [seq(gentime(it.period[0]), gentime(it.period[1]))]
        if it.revoked_at is not None:
            parts.append(gentime(it.revoked_at))
        parts += [
            oid(it.policy_oid),
            tlv(0x16, it.uri.encode()),
            seq(SHA256_ALG, octet(bytes.fromhex(it.file_sha256))),
        ]
        infos.append(seq(*parts))
    head = [core.Integer(version).dump()] if version is not None else []
    return seq(*head, seq(*infos), gentime(next_update))


def synthetic_registry_entry(
    pa: bytes,
    policy_oid: str,
    period: tuple[dt.datetime, dt.datetime],
    anchors: tuple[str, ...],
    *,
    version: str = "9.1",
    generation: bool = True,
) -> SignaturePolicy:
    base = next(p for p in REGISTRY if Support.GENERATION in p.support)
    return dataclasses.replace(
        base,
        contract_id="icpbr-pades-rb" if generation else None,
        internal_id=f"synthetic-adrb-{version}",
        oid=policy_oid,
        version=version,
        signing_period=period,
        internal_hash=internal_hash(pa),
        file_sha256=hashlib.sha256(pa).hexdigest(),
        trust_anchors=anchors,
        support=frozenset({Support.GENERATION, Support.VALIDATION})
        if generation
        else frozenset({Support.RECOGNIZED}),
        generation_profile=ADRB_PADES_PROFILE if generation else None,
        generation_enabled=False,
    )


def _other(oid_text: str, value: str) -> x509.OtherName:
    return x509.OtherName(x509.ObjectIdentifier(oid_text), core.OctetString(value.encode()).dump())


def lpa_signer(
    issuer: Issued,
    *,
    cnpj: str = SYNTHETIC_CNPJ,
    responsible: bool = True,
    policy: str = "2.16.76.1.2.3.999",
    digital_signature: bool = True,
    eku: Sequence[x509.ObjectIdentifier] | None = (
        ExtendedKeyUsageOID.CLIENT_AUTH,
        ExtendedKeyUsageOID.EMAIL_PROTECTION,
    ),
    not_after: dt.datetime | None = None,
    subject_ou_cnpj: str = SYNTHETIC_CNPJ,
    ca: bool = False,
    cert_sign: bool = False,
) -> Issued:
    """A synthetic legal-person signature certificate shaped like the ITI LPA signer."""
    key = new_key()
    others = [_other("2.16.76.1.3.3", cnpj), _other("2.16.76.1.3.2", "RESPONSAVEL SINTETICO")]
    if responsible:
        others.insert(0, _other("2.16.76.1.3.4", "01011990" + "0" * 47))
    builder = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
                    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, subject_ou_cnpj),
                    x509.NameAttribute(NameOID.COMMON_NAME, "SYNTHETIC LPA SIGNER - NOT ITI"),
                ]
            )
        )
        .issuer_name(issuer.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=10))
        .not_valid_after(not_after or NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(digital_signature, True, True, False, False, cert_sign, cert_sign, False, False),
            critical=True,
        )
        .add_extension(x509.SubjectAlternativeName(others), critical=False)
        .add_extension(
            x509.CertificatePolicies([x509.PolicyInformation(x509.ObjectIdentifier(policy), None)]),
            critical=False,
        )
        .add_extension(subject_key_id(key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False
        )
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    return Issued(builder.sign(issuer.key, hashes.SHA256()), key)


def reissue_with_extensions(
    issued: Issued, issuer: Issued, edit: Callable[[list[asn1_x509.Extension]], list[asn1_x509.Extension]]
) -> Issued:
    """Re-sign ``issued`` with an edited extension list (shapes ``cryptography`` refuses to build:
    duplicated or empty extensions). Synthetic keys only."""
    cert = asn1_x509.Certificate.load(issued.der)
    tbs = cert["tbs_certificate"]
    tbs["extensions"] = asn1_x509.Extensions(edit(list(tbs["extensions"])))
    tbs_der = tbs.dump(force=True)
    signature = issuer.key.sign(tbs_der, padding.PKCS1v15(), hashes.SHA256())
    forged = asn1_x509.Certificate(
        {
            "tbs_certificate": asn1_x509.TbsCertificate.load(tbs_der),
            "signature_algorithm": cert["signature_algorithm"],
            "signature_value": signature,
        }
    )
    return Issued(x509.load_der_x509_certificate(forged.dump()), issued.key)


def sign_lpa(
    data: bytes, signer: Issued, chain: Sequence[Issued] = (), *, signing_time: dt.datetime | None = None
) -> bytes:
    """Detached CMS over the LPA bytes (pyHanko general-data signer, synthetic key). With
    ``signing_time`` the CMS is assembled explicitly with contentType, messageDigest and
    signingTime (RFC 5652 §11.3), the shape an LPA signature may have."""
    if signing_time is not None:
        attrs = cms.CMSAttributes(
            [
                cms.CMSAttribute({"type": "content_type", "values": ["data"]}),
                cms.CMSAttribute({"type": "message_digest", "values": [hashlib.sha256(data).digest()]}),
                cms.CMSAttribute({"type": "signing_time", "values": [cms.Time({"utc_time": signing_time})]}),
            ]
        )
        signature = signer.key.sign(attrs.dump(), padding.PKCS1v15(), hashes.SHA256())
        cert = asn1_x509.Certificate.load(signer.der)
        info = cms.SignerInfo(
            {
                "version": "v1",
                "sid": cms.SignerIdentifier(
                    {"issuer_and_serial_number": {"issuer": cert.issuer, "serial_number": cert.serial_number}}
                ),
                "digest_algorithm": {"algorithm": "sha256"},
                "signed_attrs": attrs,
                "signature_algorithm": {"algorithm": "sha256_rsa"},
                "signature": signature,
            }
        )
        signed = cms.SignedData(
            {
                "version": "v1",
                "digest_algorithms": [{"algorithm": "sha256"}],
                "encap_content_info": {"content_type": "data"},
                "certificates": [cert, *(asn1_x509.Certificate.load(c.der) for c in chain)],
                "signer_infos": [info],
            }
        )
        return cms.ContentInfo({"content_type": "signed_data", "content": signed}).dump()
    key = asn1_keys.PrivateKeyInfo.load(
        signer.key.private_bytes(
            serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    certs = [asn1_x509.Certificate.load(c.der) for c in chain]
    simple = signers.SimpleSigner(
        signing_cert=asn1_x509.Certificate.load(signer.der),
        signing_key=key,
        cert_registry=SimpleCertificateStore.from_certs([asn1_x509.Certificate.load(signer.der), *certs]),
    )
    cms_obj = asyncio.run(simple.async_sign_general_data(data, "sha256", detached=True))
    return cms_obj.dump()


def attach_lpa(
    detached: bytes,
    data: bytes,
    *,
    segment: int | None = 1000,
    indefinite_certificates: bool = True,
    content_element: bytes | None = None,
) -> bytes:
    """The ITI's attached representation (2026-12), assembled from a detached CMS: BER indefinite
    wrappers, the LPA embedded as a segmented constructed OCTET STRING (``segment`` bytes per piece;
    ``None`` for one primitive OCTET STRING; ``content_element`` replaces that element wholesale, for
    malformed cases). The signed material is the detached one's, unchanged."""
    signed = cms.ContentInfo.load(detached)["content"]
    certs = [c.dump() for c in signed["certificates"]]

    def definite(tag: int, content: bytes) -> bytes:
        size = len(content)
        if size < 0x80:
            head = bytes([size])
        else:
            raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
            head = bytes([0x80 | len(raw)]) + raw
        return bytes([tag]) + head + content

    def indefinite(tag: int, content: bytes) -> bytes:
        return bytes([tag, 0x80]) + content + b"\x00\x00"

    if content_element is not None:
        econtent = content_element
    elif segment is None:
        econtent = definite(0x04, data)
    else:
        econtent = indefinite(
            0x24, b"".join(definite(0x04, data[i : i + segment]) for i in range(0, len(data), segment))
        )
    encap = indefinite(0x30, definite(0x06, bytes.fromhex("2a864886f70d010701")) + indefinite(0xA0, econtent))
    certificates = (indefinite if indefinite_certificates else definite)(0xA0, b"".join(certs))
    body = (
        signed["version"].dump()
        + signed["digest_algorithms"].dump()
        + encap
        + certificates
        + signed["signer_infos"].dump()
    )
    return indefinite(
        0x30, definite(0x06, bytes.fromhex("2a864886f70d010702")) + indefinite(0xA0, indefinite(0x30, body))
    )


def ber_detached(detached: bytes, *, content: bytes = b"", certificates: bool = True) -> bytes:
    """The ITI's detached representation of 2026-12-28: the same signature with BER indefinite lengths
    on every wrapper the signature does not cover. ``content`` goes after the eContentType, for
    malformed cases."""

    def indefinite(tag: int, body: bytes) -> bytes:
        return bytes([tag, 0x80]) + body + b"\x00\x00"

    signed = cms.ContentInfo.load(detached)["content"]
    certs = indefinite(0xA0, b"".join(c.dump() for c in signed["certificates"])) if certificates else b""
    body = (
        signed["version"].dump()
        + signed["digest_algorithms"].dump()
        + indefinite(0x30, oid("1.2.840.113549.1.7.1") + content)
        + certs
        + signed["signer_infos"].dump()
    )
    return indefinite(0x30, oid("1.2.840.113549.1.7.2") + indefinite(0xA0, indefinite(0x30, body)))


def write_bundle(
    directory: Path,
    *,
    lpa: bytes,
    signature: bytes,
    policies: Sequence[bytes],
    certificates: Sequence[bytes] = (),
    crls: Sequence[bytes] = (),
    ocsps: Sequence[bytes] = (),
    manifest: dict[str, object] | None = None,
) -> str:
    """Write a provisioning directory and return the manifest SHA-256 to pin."""
    directory.mkdir(parents=True, exist_ok=True)

    def put(name: str, data: bytes) -> dict[str, str]:
        (directory / name).write_bytes(data)
        return {"file": name, "sha256": hashlib.sha256(data).hexdigest()}

    doc = manifest or {
        "format": 1,
        "bundle_id": "synthetic-policies",
        "version": "2026.12.02-1",
        "lpa": put("LPA.der", lpa),
        "lpa_signature": put("LPA.p7s", signature),
        "policies": [put(f"PA_{i}.der", p) for i, p in enumerate(policies)],
        "certificates": [put(f"ca_{i}.der", c) for i, c in enumerate(certificates)],
        "crls": [put(f"crl_{i}.crl", c) for i, c in enumerate(crls)],
        "ocsps": [put(f"ocsp_{i}.ocsp", o) for i, o in enumerate(ocsps)],
    }
    raw = json.dumps(doc).encode()
    (directory / "manifest.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()
