# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5c network lab: controlled local servers, a synthetic resolver and synthetic PKI with
revocation URLs pointing at them. No external host is ever contacted.
"""

import datetime as dt
import gzip
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pyhanko_certvalidator.context as cv_context
import pyhanko_certvalidator.registry as cv_registry
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID
from support.pki import NOW, Issued, new_key, subject_key_id, synthetic_name

from signport_engine.network.client import Lookup
from signport_engine.network.policy import EgressPolicy


@dataclass
class Route:
    status: int = 200
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    delay: float = 0.0
    chunked: bool = False
    respond: Callable[[bytes], bytes] | None = None  # computes the body from the request body
    content_length: int | None = None  # a (possibly false) declared length


@dataclass
class Seen:
    method: str
    path: str
    host: str
    body: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)


class LabServer:
    """ThreadingHTTPServer on 127.0.0.1, optionally TLS. Records every request."""

    def __init__(self, tls: ssl.SSLContext | None = None) -> None:
        self.routes: dict[str, Route] = {}
        self.seen: list[Seen] = []
        self.active = 0
        self.max_active = 0
        self.lock = threading.Lock()
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
                return  # keep test output clean

            def _serve(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                with lab.lock:
                    lab.seen.append(
                        Seen(self.command, self.path, self.headers.get("Host", ""), body, dict(self.headers))
                    )
                    lab.active += 1
                    lab.max_active = max(lab.max_active, lab.active)
                try:
                    route = lab.routes.get(self.path) or Route(status=404)
                    if route.delay:
                        time.sleep(route.delay)
                    payload = route.respond(body) if route.respond else route.body
                    self.send_response(route.status)
                    for k, v in route.headers.items():
                        self.send_header(k, v)
                    if route.chunked:
                        self.send_header("Transfer-Encoding", "chunked")
                        self.end_headers()
                        for i in range(0, len(payload), 65536):
                            part = payload[i : i + 65536]
                            self.wfile.write(f"{len(part):x}\r\n".encode() + part + b"\r\n")
                        self.wfile.write(b"0\r\n\r\n")
                    else:
                        declared = len(payload) if route.content_length is None else route.content_length
                        self.send_header("Content-Length", str(declared))
                        self.end_headers()
                        self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError):
                    pass
                finally:
                    with lab.lock:
                        lab.active -= 1

            do_GET = _serve
            do_POST = _serve

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        if tls is not None:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.port = int(self.server.server_address[1])
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self) -> "LabServer":
        self.thread.start()
        return self

    def __exit__(self, *_a: object) -> None:
        self.server.shutdown()
        self.server.server_close()


def fake_lookup(table: dict[str, list[str]], calls: list[str] | None = None) -> Lookup:
    async def lookup(host: str) -> list[str]:
        if calls is not None:
            calls.append(host)
        answer = table.get(host)
        if answer is None:
            raise OSError("NXDOMAIN (synthetic)")
        return list(answer)

    return lookup


def lab_policy(port: int, *, loopback: bool = True) -> EgressPolicy:
    """The production policy, widened ONLY to the lab server's loopback address and port."""
    extra = (ipaddress.ip_network("127.0.0.1/32"),) if loopback else ()
    return EgressPolicy(allowed_ports=frozenset({port}), extra_allowed_networks=extra)


# ------------------------------------------------------------------ synthetic PKI with lab URLs


def _cert(
    subject: str,
    issuer: Issued | None,
    *,
    ca: bool,
    crl_url: str | None = None,
    ocsp_url: str | None = None,
    ca_issuers_url: str | None = None,
    eku: tuple[x509.ObjectIdentifier, ...] = (),
    nocheck: bool = False,
) -> Issued:
    key = new_key(2048)
    name = synthetic_name(subject)
    b = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer.cert.subject if issuer else name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=10))
        .not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None if not ca else 1), critical=True)
        .add_extension(
            x509.KeyUsage(not ca, not ca, False, False, False, ca, ca, False, False), critical=True
        )
        .add_extension(subject_key_id(key), critical=False)
    )
    if issuer is not None:
        b = b.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.key.public_key()), critical=False
        )
    if crl_url:
        b = b.add_extension(
            x509.CRLDistributionPoints(
                [x509.DistributionPoint([x509.UniformResourceIdentifier(crl_url)], None, None, None)]
            ),
            critical=False,
        )
    access = []
    if ocsp_url:
        access.append(
            x509.AccessDescription(
                AuthorityInformationAccessOID.OCSP, x509.UniformResourceIdentifier(ocsp_url)
            )
        )
    if ca_issuers_url:
        access.append(
            x509.AccessDescription(
                AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(ca_issuers_url)
            )
        )
    if access:
        b = b.add_extension(x509.AuthorityInformationAccess(access), critical=False)
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    if nocheck:
        b = b.add_extension(x509.OCSPNoCheck(), critical=False)
    signing_key = issuer.key if issuer is not None else key  # roots are self-signed
    return Issued(b.sign(signing_key, hashes.SHA256()), key)


@dataclass
class NetPki:
    root: Issued
    ca: Issued
    leaf: Issued
    base: str  # http://crl.lab.invalid:<port>

    @property
    def chain(self) -> tuple[bytes, ...]:
        return (self.ca.der,)


def net_pki(base: str, *, leaf_ocsp: bool = False, ca_issuers: bool = False) -> NetPki:
    root = _cert("LAB ROOT", None, ca=True)
    ca = _cert("LAB CA", root, ca=True, crl_url=f"{base}/root.crl")
    leaf = _cert(
        "LAB SIGNER",
        ca,
        ca=False,
        crl_url=None if leaf_ocsp else f"{base}/ca.crl",
        ocsp_url=f"{base}/ocsp" if leaf_ocsp else None,
        ca_issuers_url=f"{base}/ca.der" if ca_issuers else None,
    )
    return NetPki(root, ca, leaf, base)


def lab_leaf(ca: Issued, name: str, *, crl_url: str | None = None, ocsp_url: str | None = None) -> Issued:
    """Another synthetic end entity under the lab CA (optionally without any CRL DP)."""
    return _cert(name, ca, ca=False, crl_url=crl_url, ocsp_url=ocsp_url)


def gzip_bomb(size: int) -> bytes:
    return gzip.compress(b"\0" * size, compresslevel=9)


# ------------------------------------------------------------------ TLS lab


@dataclass
class TlsLab:
    server: ssl.SSLContext
    client: ssl.SSLContext


def tls_lab(tmp: Path, hostname: str) -> TlsLab:
    ca_key = new_key(2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "LAB TLS CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
        .add_extension(subject_key_id(ca_key), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = new_key(2048)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False
        )
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    tmp.mkdir(parents=True, exist_ok=True)
    (tmp / "server.pem").write_bytes(
        cert.public_bytes(serialization.Encoding.PEM)
        + key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    (tmp / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp / "server.pem")
    client = ssl.create_default_context(cafile=str(tmp / "ca.pem"))
    return TlsLab(server, client)


# ------------------------------------------------------------------ network guard for online tests


LAB_HOSTS: frozenset[str] = frozenset({"127.0.0.1"})  # a test may widen it (monkeypatch)


@pytest.fixture
def lab_network_only(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[str]]:
    """Only connections to ``LAB_HOSTS`` (loopback lab servers) are allowed; any real DNS lookup, default
    certvalidator fetcher or system-trust fallback fails the test and is recorded."""
    attempts: list[str] = []
    real_connect = socket.socket.connect
    real_connect_ex = socket.socket.connect_ex

    def guarded(real: Callable[..., object]) -> Callable[..., object]:
        def connect(sock: socket.socket, address: object) -> object:
            host = address[0] if isinstance(address, tuple) else address  # type: ignore[index]
            if host not in LAB_HOSTS:
                attempts.append(f"connect {host}")
                raise AssertionError(f"forbidden connection to {host}")
            return real(sock, address)

        return connect

    def deny(name: str) -> Callable[..., None]:
        def _deny(*_a: object, **_k: object) -> None:
            attempts.append(name)
            raise AssertionError(f"forbidden: {name}")

        return _deny

    monkeypatch.setattr(socket.socket, "connect", guarded(real_connect))
    monkeypatch.setattr(socket.socket, "connect_ex", guarded(real_connect_ex))
    monkeypatch.setattr(socket, "getaddrinfo", deny("socket.getaddrinfo"))
    monkeypatch.setattr(cv_context, "_default_fetcher_backend", deny("certvalidator default fetcher"))
    monkeypatch.setattr(cv_registry, "_system_trust_roots", deny("system trust roots"))
    yield attempts
    assert attempts == []
