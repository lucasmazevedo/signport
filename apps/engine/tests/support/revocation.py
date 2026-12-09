# SPDX-License-Identifier: AGPL-3.0-or-later
"""Synthetic revocation evidence, trust bundles and a network guard for E5a tests.

Everything is generated in memory (or under tmp_path); nothing is written to the repository.
"""

import datetime as dt
import hashlib
import json
import os
import socket
import uuid
from collections.abc import Iterator
from pathlib import Path

import certifi
import pyhanko_certvalidator.context as cv_context
import pyhanko_certvalidator.registry as cv_registry
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID
from support.pki import NOW, Issued, new_key, subject_key_id, synthetic_name

from signport_engine.validation.trust import TrustStore, load_trust_bundle

DER = serialization.Encoding.DER


def crl(
    issuer: Issued,
    revoked: tuple[x509.Certificate, ...] = (),
    *,
    this_update: dt.datetime | None = None,
    next_update: dt.datetime | None = None,
    signer: Issued | None = None,
    reason: x509.ReasonFlags | None = None,
    revoked_at: dt.datetime | None = None,
    invalidity: dt.datetime | None = None,
    extra: tuple[x509.ExtensionType, ...] = (),
    critical_extra: bool = False,
) -> bytes:
    key = (signer or issuer).key
    b = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.cert.subject)
        .last_update(this_update or NOW - dt.timedelta(hours=1))
        .next_update(next_update or NOW + dt.timedelta(days=7))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
    )
    for ext in extra:
        b = b.add_extension(ext, critical=critical_extra)
    for cert in revoked:
        rb = (
            x509.RevokedCertificateBuilder()
            .serial_number(cert.serial_number)
            .revocation_date(revoked_at or NOW - dt.timedelta(hours=2))  # before the default thisUpdate
        )
        if reason is not None:
            rb = rb.add_extension(x509.CRLReason(reason), critical=False)
        if invalidity is not None:
            rb = rb.add_extension(x509.InvalidityDate(invalidity.replace(tzinfo=None)), critical=False)
        b = b.add_revoked_certificate(rb.build())
    return b.sign(key, hashes.SHA256()).public_bytes(DER)


def ocsp_response(
    cert: Issued,
    issuer: Issued,
    responder: Issued,
    *,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    this_update: dt.datetime | None = None,
    next_update: dt.datetime | None = None,
    include: tuple[Issued, ...] = (),
    reason: x509.ReasonFlags | None = None,
    revoked_at: dt.datetime | None = None,
    no_next_update: bool = False,
    by_name: bool = False,
    critical_extension: bool = False,
    cert_id_issuer: Issued | None = None,
) -> bytes:
    revoked = status is ocsp.OCSPCertStatus.REVOKED
    b = ocsp.OCSPResponseBuilder().add_response(
        cert=cert.cert,
        issuer=(cert_id_issuer or issuer).cert,
        algorithm=hashes.SHA1(),  # noqa: S303 - RFC 6960 CertID default, not a signature
        cert_status=status,
        this_update=this_update or NOW - dt.timedelta(minutes=5),
        next_update=None if no_next_update else next_update or NOW + dt.timedelta(hours=12),
        revocation_time=(revoked_at or NOW - dt.timedelta(minutes=30)) if revoked else None,
        revocation_reason=reason if revoked else None,
    )
    encoding = ocsp.OCSPResponderEncoding.NAME if by_name else ocsp.OCSPResponderEncoding.HASH
    b = b.responder_id(encoding, responder.cert)
    if include:
        b = b.certificates([i.cert for i in include])
    if critical_extension:
        b = b.add_extension(
            x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.99999.2"), b"\x05\x00"),
            critical=True,
        )
    return b.sign(responder.key, hashes.SHA256()).public_bytes(DER)


def leaf(
    issuer: Issued,
    cn: str,
    *,
    ocsp_url: bool = True,
    eku: tuple[x509.ObjectIdentifier, ...] = (),
    ocsp_nocheck: bool = False,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
) -> Issued:
    """End entity with an OCSP AIA (certvalidator only consults OCSP for certificates that
    declare a responder) and optionally an EKU, e.g. a delegated OCSP responder."""
    key = new_key()
    b = (
        x509.CertificateBuilder()
        .subject_name(synthetic_name(cn))
        .issuer_name(issuer.cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or NOW - dt.timedelta(days=10))
        .not_valid_after(not_after or NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(True, True, False, False, False, False, False, False, False), critical=True
        )
        .add_extension(subject_key_id(key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False
        )
    )
    if ocsp_url:
        b = b.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier("http://ocsp.signport.invalid/"),
                    )
                ]
            ),
            critical=False,
        )
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    if ocsp_nocheck:
        b = b.add_extension(x509.OCSPNoCheck(), critical=False)
    return Issued(b.sign(issuer.key, hashes.SHA256()), key)


def delegated_responder(
    issuer: Issued,
    *,
    with_eku: bool = True,
    nocheck: bool = True,
    not_before: dt.datetime | None = None,
    not_after: dt.datetime | None = None,
) -> Issued:
    return leaf(
        issuer,
        "SYNTHETIC OCSP RESPONDER",
        ocsp_url=False,
        eku=(ExtendedKeyUsageOID.OCSP_SIGNING,) if with_eku else (),
        ocsp_nocheck=nocheck,
        not_before=not_before,
        not_after=not_after,
    )


def write_bundle(
    directory: Path,
    roots: list[Issued],
    *,
    bundle_id: str = "synthetic-test",
    version: str = "2026.11.30-1",
    manifest: dict[str, object] | None = None,
) -> str:
    """Write a bundle and return the manifest SHA-256 to pin in configuration."""
    directory.mkdir(parents=True, exist_ok=True)
    entries = []
    for n, root in enumerate(roots, start=1):
        name = f"root-{n}.der"
        _atomic_write(directory / name, root.der)
        entries.append({"file": name, "sha256": hashlib.sha256(root.der).hexdigest()})
    doc = manifest or {"format": 1, "bundle_id": bundle_id, "version": version, "certificates": entries}
    raw = json.dumps(doc).encode()
    _atomic_write(directory / "manifest.json", raw)
    return hashlib.sha256(raw).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    """Issue #41 (E10): a reader never sees a truncated file while another thread rewrites the
    same bundle (``write_bytes`` truncates first; a concurrent loader then read a partial
    manifest: "trust bundle manifest does not match the configured hash")."""
    temp = (
        path.parent.parent / f".{path.parent.name}.{path.name}.{uuid.uuid4().hex}.tmp"
    )  # outside the bundle
    temp.write_bytes(data)
    os.replace(temp, path)


def trust_store(tmp_path: Path, roots: list[Issued]) -> TrustStore:
    directory = tmp_path / "trust"
    digest = write_bundle(directory, roots)
    return load_trust_bundle(directory, expected_manifest_sha256=digest)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Fail the test on any socket connection, DNS lookup, default fetcher or system-trust
    fallback, and record the attempt (in case a library swallows the exception)."""
    attempts: list[str] = []

    def deny(name: str):
        def _deny(*_a: object, **_k: object) -> None:
            attempts.append(name)
            raise AssertionError(f"forbidden in E5a: {name}")

        return _deny

    monkeypatch.setattr(socket.socket, "connect", deny("socket.connect"))
    monkeypatch.setattr(socket.socket, "connect_ex", deny("socket.connect_ex"))
    monkeypatch.setattr(socket, "create_connection", deny("socket.create_connection"))
    monkeypatch.setattr(socket, "getaddrinfo", deny("socket.getaddrinfo"))
    monkeypatch.setattr(cv_context, "_default_fetcher_backend", deny("certvalidator default fetcher"))
    monkeypatch.setattr(cv_registry, "_system_trust_roots", deny("system trust roots"))
    monkeypatch.setattr(certifi, "where", deny("certifi.where"))
    monkeypatch.setattr(certifi, "contents", deny("certifi.contents"))
    yield attempts
    assert attempts == []


def resign_crl_with_dates(
    der: bytes, signer: Issued, *, this_update: dt.datetime, next_update: dt.datetime
) -> bytes:
    """Re-sign a CRL after editing its dates, to build incoherent CRLs cryptography refuses."""
    from asn1crypto import crl as asn1_crl
    from cryptography.hazmat.primitives.asymmetric import padding

    obj = asn1_crl.CertificateList.load(der)
    tbs = obj["tbs_cert_list"]
    tbs["this_update"] = asn1_crl.Time(name="utc_time", value=this_update)
    tbs["next_update"] = asn1_crl.Time(name="utc_time", value=next_update)
    obj["signature"] = signer.key.sign(tbs.dump(force=True), padding.PKCS1v15(), hashes.SHA256())
    return obj.dump(force=True)
