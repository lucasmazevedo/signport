# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""P2 D6: the Desktop signing pipeline against the real Hub and the real Engine (test infrastructure only).

    p2_signing.py pki <work>   creates a synthetic TLS authority, server certificate and CRL
    p2_signing.py run <work>   runs the scenarios; the job must trust <work>/ca.pem in the OS store first
    p2_signing.py campaign <work> <exchange> [<official basis>]
                               plan P2 D7: serves the same Hub and Engine to a hardware workstation and runs
                               one signature at a time, driven by a person (see tests/integration/p2_hardware.sh)
    p2_signing.py diagnose <work> <exchange> [<official basis>]
                               takes <exchange>/certificate.json as far as an authorization, revokes it and says
                               which stage refused; signs nothing and writes nothing into the exchange directory

Run with the Engine's environment (apps/engine, uv). The Hub runs in its reviewed image with the host network
(SIGNPORT_PHP_IMAGE) against a PostgreSQL on 127.0.0.1; the Desktop is the built test host
(SIGNPORT_DOTNET, SIGNPORT_TEST_HOST) with SoftHSM (SIGNPORT_SOFTHSM_MODULE, SOFTHSM2_CONF). Everything is
synthetic. TLS in front of the Hub is a small proxy here, which also counts what reaches it on the wire.
"""

import base64
import contextlib
import datetime as dt
import hashlib
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import uuid
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "apps" / "engine" / "tests"))

from support.openssl import extract_last_signature, openssl_cms_verify  # noqa: E402

TLS_PORT, HUB_PORT, ENGINE_PORT, CRL_PORT = 8443, 8080, 8081, 8082
ISSUER = f"https://localhost:{TLS_PORT}"
CONSUME = "/api/v1/local/authorizations/consume"


def pki(work: Path) -> None:
    work.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.UTC)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SignPort synthetic integration CA")])
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_id = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(True, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(ca_id, critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_id), critical=False)
        # The Desktop requires revocation to be checkable.
        .add_extension(
            x509.CRLDistributionPoints(
                [x509.DistributionPoint([x509.UniformResourceIdentifier(f"http://127.0.0.1:{CRL_PORT}/ca.crl")], None, None, None)]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(name)
        .last_update(now - dt.timedelta(hours=1))
        .next_update(now + dt.timedelta(days=1))
        .add_extension(x509.CRLNumber(1), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_id), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (work / "ca.pem").write_bytes(ca.public_bytes(pem))
    (work / "server.pem").write_bytes(leaf.public_bytes(pem))
    (work / "server.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    (work / "ca.crl").write_bytes(crl.public_bytes(serialization.Encoding.DER))


class Wire:
    """What reached the TLS endpoint, and the fault to inject into the next consume."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self.drop_consume_answer = False
        self.crl_fetches = 0

    def consumes(self) -> int:
        return sum(1 for line in self.requests if line.startswith(f"POST {CONSUME} "))


def read_request(stream: ssl.SSLSocket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = stream.recv(65536)
        if not chunk:
            return b""
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    length = 0
    for header in head.split(b"\r\n")[1:]:
        key, _, value = header.partition(b":")
        if key.lower() == b"content-length":
            length = int(value)
    while len(body) < length:
        chunk = stream.recv(65536)
        if not chunk:
            break
        body += chunk
    return head + b"\r\n\r\n" + body


def serve_tls(work: Path, wire: Wire) -> socketserver.ThreadingTCPServer:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(work / "server.pem", work / "server.key")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self) -> None:
            try:
                secured = context.wrap_socket(self.request, server_side=True)
            except (OSError, ssl.SSLError) as error:
                # A port probe does this, and so does a client that refuses the server certificate. Nothing reached
                # the Hub. The reason is OpenSSL's fixed identifier (TLSV1_ALERT_UNKNOWN_CA, for one), never text.
                reason = getattr(error, "reason", None) or type(error).__name__
                print(f"tls proxy: the TLS handshake did not complete ({reason})", file=sys.stderr)
                return
            try:
                with secured as client:
                    request = read_request(client)
                    if not request:
                        return
                    line = request.split(b"\r\n", 1)[0].decode("ascii", "replace")
                    wire.requests.append(line)
                    # One request per connection: the upstream closes after its answer.
                    with socket.create_connection(("127.0.0.1", HUB_PORT), timeout=30) as hub:
                        hub.sendall(request)
                        answer = b""
                        while chunk := hub.recv(65536):
                            answer += chunk
                    if wire.drop_consume_answer and line.startswith(f"POST {CONSUME} "):
                        # The Hub has decided; the caller never learns what.
                        wire.drop_consume_answer = False
                        return
                    client.sendall(answer)
            except (OSError, ssl.SSLError) as error:
                print(f"tls proxy: {type(error).__name__}", file=sys.stderr)

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    server = socketserver.ThreadingTCPServer(("127.0.0.1", TLS_PORT), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def serve_crl(work: Path, wire: Wire) -> http.server.ThreadingHTTPServer:
    body = (work / "ca.crl").read_bytes()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            wire.crl_fetches += 1
            self.send_response(200)
            self.send_header("Content-Type", "application/pkix-crl")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", CRL_PORT), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# What a failure may say: names and codes from this repository's own code, never free text.
FAILURE_WORDS = ("stage", "code", "exception", "engine_code", "sqlstate")
FAILURE_WORD = re.compile(r"[A-Za-z0-9_]{1,64}")
FAILURE_NUMBERS = ("http_status", "child_exit")


class HubFailure(RuntimeError):
    """The Hub process could not answer a command. It holds controlled fields only and the process is stopped."""

    def __init__(self, reported: object, child_exit: int) -> None:
        reported = reported if isinstance(reported, dict) else {}
        self.fields: dict = {
            name: value for name in FAILURE_WORDS
            if isinstance(value := reported.get(name), str) and FAILURE_WORD.fullmatch(value)
        }
        self.fields.update(
            {name: value for name in FAILURE_NUMBERS if type(value := reported.get(name)) is int and value}
        )
        self.fields["child_exit"] = child_exit
        super().__init__(json.dumps(self.fields))


class Lines:
    """A child process that answers one JSON line per command. Anything else stops it; its output is never shown."""

    def __init__(self, command: list[str]) -> None:
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def read(self) -> dict:
        try:
            line = self.process.stdout.readline()
            answer = json.loads(line) if line else None
        except (ValueError, RecursionError):
            raise self.failure({"stage": "channel", "code": "invalid_response"}) from None
        if answer is None and not line:
            raise self.failure({"stage": "channel", "code": "child_ended"})
        if not isinstance(answer, dict):
            raise self.failure({"stage": "channel", "code": "invalid_response"})
        if "failure" in answer:
            raise self.failure(answer["failure"])
        return answer

    def failure(self, reported: object) -> HubFailure:
        return HubFailure(reported, self.stop())

    def ask(self, **command: object) -> dict:
        try:
            self.process.stdin.write(json.dumps(command) + "\n")
            self.process.stdin.flush()
        except (OSError, ValueError):
            raise self.failure({"stage": "channel", "code": "child_ended"}) from None
        return self.read()

    def stop(self) -> int:
        with contextlib.suppress(OSError):
            self.process.stdin.close()
        try:
            return self.process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.process.kill()
            return self.process.wait()


class Desktop:
    def __init__(self, work: Path) -> None:
        self.command = [os.environ["SIGNPORT_DOTNET"], os.environ["SIGNPORT_TEST_HOST"]]
        self.trust = work / "trust"
        self.record = work / "consent.log"

    def run(self, *arguments: str) -> str:
        done = subprocess.run(
            [*self.command, *arguments], check=False, capture_output=True, text=True, timeout=120
        )
        # Synthetic values only, and the host's diagnostics carry none of them.
        assert done.returncode == 0, f"{arguments[0]} exit {done.returncode}: {done.stdout}{done.stderr}"
        return done.stdout

    def start(self, provider: str, consent: str = "approve") -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [*self.command, "integration", str(self.trust), provider, consent, str(self.record)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
        )

    @staticmethod
    def send(host: subprocess.Popen[bytes], payload: dict) -> None:
        message = json.dumps(
            {"protocol": 1, "requestId": str(uuid.uuid4()), "action": "signHash", "payload": payload}
        ).encode()
        host.stdin.write(struct.pack("<I", len(message)) + message)
        host.stdin.flush()

    @staticmethod
    def receive(host: subprocess.Popen[bytes]) -> dict:
        """The one response; nothing else may ever be on the pipe."""
        header = host.stdout.read(4)
        assert len(header) == 4, f"no response, exit {host.poll()}"
        response = json.loads(host.stdout.read(struct.unpack("<I", header)[0]))
        host.stdin.close()
        assert host.stdout.read() == b"", "bytes after the response"
        assert host.wait(timeout=60) == 0, f"host exit {host.returncode}"
        return response

    def sign(self, provider: str, payload: dict, consent: str = "approve") -> dict:
        host = self.start(provider, consent)
        self.send(host, payload)
        return self.receive(host)


def command_of(issued: dict) -> dict:
    return {
        "origin": ISSUER,
        "attemptId": issued["attempt_id"],
        "signedAttributesDigestB64": issued["signed_attributes_digest_b64"],
        "digestAlgorithm": "SHA-256",
        "signatureAlgorithm": "RSA_PKCS1_V1_5",
        "certificateSha256": issued["certificate_sha256"],
        "authorization": issued["jws"],
    }


class Engine:
    def __init__(self, work: Path, official_basis: Path | None = None, log: IO[bytes] | None = None) -> None:
        self.url = f"http://127.0.0.1:{ENGINE_PORT}"
        self.storage = work / "engine-storage"
        self.storage.mkdir(mode=0o750, exist_ok=True)
        self.state = work / "engine-state"
        self.pdf = work / "sample.pdf"
        environment = {**os.environ, "SIGNPORT_ENGINE_ROOT": str(ROOT / "apps" / "engine")}
        self.process = subprocess.Popen(
            [sys.executable, str(ROOT / "apps/hub/tests/Support/engine_server.py"), "--state", str(self.state),
             "--storage", str(self.storage), "--port", str(ENGINE_PORT), "--operation-deadline", "90",
             "--lease", "100", "--sample-pdf", str(self.pdf),
             *(["--official-basis", str(official_basis)] if official_basis else [])],
            stdout=subprocess.PIPE,
            stderr=log,
            env=environment,
            text=True,
        )
        line = self.process.stdout.readline()
        assert line, "the Engine did not start"
        self.info = json.loads(line)

    def call(self, path: str, body: dict | None = None) -> dict:
        headers = {"Authorization": f"Bearer {self.info['token']}", "Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Idempotency-Key"] = f"integration-{uuid.uuid4().hex}"
            data = json.dumps(body).encode()
        with urllib.request.urlopen(urllib.request.Request(self.url + path, data, headers), timeout=120) as answer:
            return json.load(answer)


def complete(engine: Engine, issued: dict, signature: str, leaf_der: bytes) -> dict:
    """The result submission of P5, done by test code, after checking the raw signature independently."""
    leaf = x509.load_der_x509_certificate(leaf_der)
    # The raw signature over the authorized digest, before any component embeds it.
    leaf.public_key().verify(
        base64.b64decode(signature),
        base64.b64decode(issued["signed_attributes_digest_b64"]),
        padding.PKCS1v15(),
        utils.Prehashed(hashes.SHA256()),
    )
    done = engine.call(
        f"/v1/pdf/preparations/{issued['preparation_id']}/complete",
        {
            "attempt_id": issued["attempt_id"],
            "signature_b64": signature,
            "signature_algorithm": "RSA_PKCS1_V1_5",
            "certificate_sha256": issued["certificate_sha256"],
        },
    )
    assert done["status"] == "completed", done
    return done["artifact"]


def validate(engine: Engine, issued: dict, artifact: dict) -> dict:
    accepted = engine.call(
        "/v1/pdf/validations",
        {
            "artifact_ref": artifact["artifact_ref"],
            "expected_sha256": artifact["sha256"],
            "expected_certificate_sha256": issued["certificate_sha256"],
        },
    )
    deadline = time.monotonic() + 120
    while (report := engine.call(f"/v1/pdf/validations/{accepted['validation_id']}"))["status"] == "pending":
        assert time.monotonic() < deadline, "the validation did not finish"
        time.sleep(1)
    assert report["status"] == "completed", report["status"]
    assert report["artifact_sha256"] == artifact["sha256"]
    return report


def openssl_verifies(pdf: bytes, chain: list[bytes], work: Path) -> subprocess.CompletedProcess[str]:
    work.mkdir(parents=True)
    anchors = b"".join(x509.load_der_x509_certificate(c).public_bytes(serialization.Encoding.PEM) for c in chain)
    return openssl_cms_verify(pdf, anchors, work)


# What openssl_signature_only reports when it succeeds. It says what was not done, so that the line cannot be read
# as path or policy validation.
SIGNATURE_ONLY = "verified; certificate path not checked"


def openssl_signature_only(pdf: bytes, certificate_der: bytes, work: Path) -> str:
    """OpenSSL checks the CMS signature and message digest over the PDF's signed bytes, and that the signer is the
    expected certificate. No issuer, trust, validity, revocation or policy is examined (-noverify). Its messages can
    name the holder and are never shown. A check that cannot run says so: the round it belongs to already happened."""
    try:
        return _openssl_signature_only(pdf, certificate_der, work)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return f"not run: {type(error).__name__}"


def _openssl_signature_only(pdf: bytes, certificate_der: bytes, work: Path) -> str:
    work.mkdir(parents=True)
    signature = extract_last_signature(pdf)
    (work / "sig.der").write_bytes(signature.cms_der)
    (work / "content.bin").write_bytes(signature.signed_content)
    signer = work / "signer.pem"
    done = subprocess.run(
        ["openssl", "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", str(work / "sig.der"),
         "-content", str(work / "content.bin"), "-signer", str(signer), "-out", str(work / "verified.out")],
        capture_output=True, check=False, timeout=60,
    )
    if done.returncode != 0:
        return "not verified"
    # Every signer's certificate is written there: exactly one signer, and the expected one.
    found = [c.public_bytes(serialization.Encoding.DER) for c in x509.load_pem_x509_certificates(signer.read_bytes())]
    return SIGNATURE_ONLY if found == [certificate_der] else "verified for another certificate"


def complete_and_verify(engine: Engine, issued: dict, signature: str, work: Path) -> str:
    """The Engine finalizes and both it and OpenSSL verify."""
    artifact = complete(engine, issued, signature, base64.b64decode(engine.info["signer_der_b64"]))
    pdf = (engine.storage / artifact["artifact_ref"]).read_bytes()
    checked = openssl_verifies(
        pdf, [base64.b64decode(c) for c in engine.info["chain_der_b64"]], work / "verify" / issued["attempt_id"])
    assert checked.returncode == 0, checked.stderr
    report = validate(engine, issued, artifact)
    print(f"engine validation report: {json.dumps(report)}")
    # The laboratory PKI publishes no revocation source, so 'indeterminate' is the honest decision there; the
    # cryptographic checks must pass.
    assert report["decision"] in ("valid", "indeterminate"), report["decision"]
    [only] = report["signatures"]
    assert only["signer_certificate_sha256"] == issued["certificate_sha256"]
    for check in ("integrity", "coverage"):
        assert only["checks"][check]["status"] == "passed", only["checks"][check]
    return report["decision"]


def campaign_round(
    engine: Engine, hub: Lines, certificate: dict, obtain: Callable[[dict], dict], work: Path, *, revoke: bool = False
) -> dict:
    """One authorization for a certificate the caller supplies (readCertificate's result), signed elsewhere.

    The summary holds no certificate, name or fingerprint, so it can be copied into an evidence record.
    """
    issued = hub.ask(
        op="authorize", pdf=str(engine.pdf), certificate_b64=certificate["certificateDerB64"],
        chain_b64=certificate["chainDerB64"], ttl=120,
    )
    if revoke:
        hub.ask(op="revoke", authorization_id=issued["authorization_id"])
    response = obtain(command_of(issued))
    summary = {
        "at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "outcome": "signed" if response.get("success") else response.get("error", {}).get("code", "NO_RESPONSE"),
        "hub_status": hub.ask(op="status", authorization_id=issued["authorization_id"])["status"],
    }
    if not response.get("success"):
        return summary
    if revoke or summary["hub_status"] != "consumed":
        # A signature nobody may have produced: kept as a finding, never completed into a document.
        return summary | {"outcome": "DEFECT_SIGNED_WITHOUT_CONSUMPTION"}
    leaf_der = base64.b64decode(certificate["certificateDerB64"])
    artifact = complete(engine, issued, response["result"]["signatureB64"], leaf_der)
    pdf = (engine.storage / artifact["artifact_ref"]).read_bytes()
    signed = work / "signed"
    signed.mkdir(exist_ok=True)
    (signed / f"{issued['attempt_id']}.pdf").write_bytes(pdf)
    chain = [base64.b64decode(c) for c in certificate["chainDerB64"]]
    checked = openssl_verifies(pdf, chain, work / "verify" / issued["attempt_id"]) if chain else None
    report = validate(engine, issued, artifact)
    [only] = report["signatures"]
    return summary | {
        "raw_signature": "verified",
        "openssl_cms_signature": openssl_signature_only(pdf, leaf_der, work / "verify-signature" / issued["attempt_id"]),
        "openssl_cms": "no chain supplied" if checked is None else
        "verified" if checked.returncode == 0 else "not verified against the supplied chain",
        "engine_decision": report["decision"],
        "engine_checks": {name: check["status"] for name, check in only["checks"].items()},
        "pdf": f"signed/{issued['attempt_id']}.pdf",
    }


def foreign_signer(work: Path) -> dict:
    """A signer outside the Engine's laboratory PKI, as a workstation's own certificate is."""
    now = dt.datetime.now(dt.UTC)

    def certificate(name: str, key: rsa.RSAPrivateKey, issuer: str, issuer_key: rsa.RSAPrivateKey, ca: bool) -> bytes:
        def named(value: str) -> x509.Name:
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

        return (
            x509.CertificateBuilder()
            .subject_name(named(name))
            .issuer_name(named(issuer))
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(not ca, not ca, False, False, False, ca, ca, False, False), critical=True)
            .sign(issuer_key, hashes.SHA256())
            .public_bytes(serialization.Encoding.DER)
        )

    authority_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    root = "SignPort synthetic foreign CA"
    authority = certificate(root, authority_key, root, authority_key, ca=True)
    leaf = certificate("SignPort synthetic foreign signer", key, root, authority_key, ca=False)
    (work / "foreign.key.pem").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    (work / "foreign.der").write_bytes(leaf)
    return {
        "certificateDerB64": base64.b64encode(leaf).decode(),
        "chainDerB64": [base64.b64encode(authority).decode()],
        "certificateSha256": hashlib.sha256(leaf).hexdigest(),
    }


def scenarios(work: Path, engine: Engine, hub: Lines, wire: Wire) -> None:
    desktop = Desktop(work)
    signer_der = base64.b64decode(engine.info["signer_der_b64"])
    (work / "leaf.der").write_bytes(signer_der)
    chain = []
    for index, der in enumerate(engine.info["chain_der_b64"]):
        (work / f"issuer{index}.der").write_bytes(base64.b64decode(der))
        chain.append(str(work / f"issuer{index}.der"))
    key = work / "signer.key.pem"
    key.write_text(json.loads((engine.state / "instance.json").read_text())["signer_key_pem"])
    desktop.run("softhsm-setup", str(key), str(work / "leaf.der"), *chain)
    desktop.run("userstore-setup", str(key), str(work / "leaf.der"))
    key.unlink()

    shown = setup(engine, hub)
    fields = dict(line.split(" ", 1) for line in shown if not line.startswith("key "))
    keys = [line.split(" ") for line in shown if line.startswith("key ")]
    assert fields["issuer"] == ISSUER and len(keys) == 1 and keys[0][2] == "active", shown
    kid, thumbprint = keys[0][1], keys[0][3]
    for attempt in range(100):
        try:
            socket.create_connection(("127.0.0.1", HUB_PORT), timeout=1).close()
            break
        except OSError:
            assert attempt < 99, "the Hub did not listen"
            time.sleep(0.1)

    # Provisioning: the product command, the product TLS transport, the values of the operator command.
    added = desktop.run(
        "trust", str(desktop.trust), "trust", "add", "--issuer", ISSUER, "--instance-id", fields["instance_id"],
        "--key", f"{kid}={thumbprint}",
    )
    assert added.strip() == "Done.", added

    def authorize(ttl: int = 120) -> dict:
        return hub.ask(
            op="authorize", pdf=str(engine.pdf), certificate_b64=engine.info["signer_der_b64"],
            chain_b64=engine.info["chain_der_b64"], ttl=ttl,
        )

    def status(issued: dict) -> str:
        return hub.ask(op="status", authorization_id=issued["authorization_id"])["status"]

    def refused(response: dict, code: str) -> None:
        assert response["success"] is False and response["error"]["code"] == code, response
        assert "result" not in response

    def signed(response: dict) -> str:
        assert response["success"] is True, response
        return response["result"]["signatureB64"]

    def case(name: str, consumes: int, action: object) -> None:
        before = wire.consumes()
        action()
        seen = wire.consumes() - before
        assert seen == consumes, f"{name}: {seen} consume requests, expected {consumes}"
        print(f"PASS {name} (consume requests: {seen})")

    for provider in ("pkcs11", "userstore"):

        def complete(provider: str = provider) -> None:
            issued = authorize()
            signature = signed(desktop.sign(provider, command_of(issued)))
            assert status(issued) == "consumed"
            verdict = complete_and_verify(engine, issued, signature, work)
            print(f"{provider}: final PDF verified by OpenSSL; Engine validation decision {verdict}")
            case("replay from another process", 1, lambda: refused(desktop.sign(provider, command_of(issued)), "REPLAY"))

        before = wire.consumes()
        complete()
        assert wire.consumes() - before == 2
        print(f"PASS {provider}: prepare, authorize, consent, consume, sign, complete, verify")

    def concurrent(provider: str) -> None:
        issued = authorize()
        barrier = work / f"barrier-{uuid.uuid4().hex}"
        records = len(desktop.record.read_text().splitlines())
        hosts = [desktop.start(provider, f"barrier:{barrier}") for _ in range(2)]
        for host in hosts:
            desktop.send(host, command_of(issued))
        deadline = time.monotonic() + 60
        while len(desktop.record.read_text().splitlines()) < records + 2:
            assert time.monotonic() < deadline, "both processes must reach consent"
            time.sleep(0.05)
        barrier.touch()
        responses = [desktop.receive(host) for host in hosts]
        won = [r for r in responses if r["success"]]
        assert len(won) == 1, responses
        refused(next(r for r in responses if not r["success"]), "REPLAY")
        assert status(issued) == "consumed"

    case("two concurrent processes, one signature", 2, lambda: concurrent("pkcs11"))

    def declined_then_approved() -> None:
        issued = authorize()
        refused(desktop.sign("pkcs11", command_of(issued), "decline"), "CONSENT_DECLINED")
        assert status(issued) == "issued"
        signed(desktop.sign("pkcs11", command_of(issued)))

    case("declined consent consumes nothing", 1, declined_then_approved)

    def altered(field: str, value: str, code: str) -> None:
        issued = authorize()
        refused(desktop.sign("pkcs11", {**command_of(issued), field: value}), code)
        assert status(issued) == "issued"

    case("altered digest", 0, lambda: altered(
        "signedAttributesDigestB64", base64.b64encode(bytes(32)).decode(), "AUTHORIZATION_INVALID"))
    case("certificate mismatch", 0, lambda: altered("certificateSha256", "0" * 64, "AUTHORIZATION_INVALID"))

    def expired() -> None:
        issued = authorize(ttl=30)
        refused(desktop.sign("pkcs11", command_of(issued), "expire"), "AUTHORIZATION_EXPIRED")
        assert status(issued) != "consumed"

    case("authorization expired while the window was open", 0, expired)

    def revoked() -> None:
        issued = authorize()
        hub.ask(op="revoke", authorization_id=issued["authorization_id"])
        refused(desktop.sign("pkcs11", command_of(issued)), "AUTHORIZATION_REVOKED")

    case("authorization revoked at the Hub", 1, revoked)

    def ambiguous() -> None:
        issued = authorize()
        wire.drop_consume_answer = True
        refused(desktop.sign("pkcs11", command_of(issued)), "AUTHORIZATION_CONSUME_FAILED")
        # The Hub did consume: the lost answer proves nothing and nothing was retried.
        assert status(issued) == "consumed"

    case("answer lost after the Hub consumed", 1, ambiguous)

    def foreign() -> None:
        certificate = foreign_signer(work)
        desktop.run("userstore-setup", str(work / "foreign.key.pem"), str(work / "foreign.der"))
        (work / "foreign.key.pem").unlink()

        def obtain(command: dict) -> dict:
            assert command["certificateSha256"] == certificate["certificateSha256"]
            return desktop.sign("userstore", command)

        summary = campaign_round(engine, hub, certificate, obtain, work)
        print(f"campaign round: {json.dumps(summary)}")
        assert summary["outcome"] == "signed" and summary["hub_status"] == "consumed", summary
        assert summary["openssl_cms"] == "verified", summary
        assert summary["openssl_cms_signature"] == SIGNATURE_ONLY, summary
        assert summary["engine_checks"]["integrity"] == "passed" and summary["engine_checks"]["coverage"] == "passed"

    case("campaign round with a signer outside the Engine's PKI", 1, foreign)

    def untrusted() -> None:
        issued = authorize()
        removed = desktop.run(
            "trust", str(desktop.trust), "trust", "remove", "--instance-id", fields["instance_id"])
        assert removed.strip() == "Done.", removed
        refused(desktop.sign("pkcs11", command_of(issued)), "INSTANCE_UNTRUSTED")
        assert status(issued) == "issued"

    case("trust removed locally", 0, untrusted)

    for line in desktop.record.read_text().splitlines():
        issuer, instance, _ = line.split("\t")
        assert issuer == ISSUER and instance == fields["instance_id"], line
    assert wire.crl_fetches >= 1, "the server certificate revocation was never checked"
    print(f"consume requests on the wire: {wire.consumes()}; CRL fetches: {wire.crl_fetches}")


@contextlib.contextmanager
def services(work: Path, official_basis: Path | None = None) -> Iterator[tuple[Engine, Lines, Wire]]:
    wire = Wire()
    crl = serve_crl(work, wire)
    proxy = serve_tls(work, wire)
    engine = Engine(work, official_basis)
    hub = hub_process(work)
    try:
        yield engine, hub, wire
    finally:
        hub.stop()
        engine.process.terminate()
        proxy.shutdown()
        crl.shutdown()
        shutil.rmtree(work / "engine-state", ignore_errors=True)


def hub_process(work: Path) -> Lines:
    uid = f"{os.getuid()}:{os.getgid()}"
    return Lines([
        "docker", "run", "-i", "--rm", "--network", "host", "--cap-drop", "ALL", "--security-opt",
        "no-new-privileges", "--user", uid, "-v", f"{ROOT}:/repo", "-v", f"{work}:{work}", "-w", "/repo/apps/hub",
        "-e", "HOME=/tmp", "-e", "APP_ENV=testing", "-e", "SIGNPORT_OPERATING_MODE=testing", "-e", "SIGNPORT_DEPLOYMENT=self_hosted",
        "-e", "SIGNPORT_TEST_PG_EPHEMERAL=1", "-e", "LOG_LEVEL=emergency", "-e", "DB_HOST=127.0.0.1",
        "-e", "DB_PORT", "-e", "DB_USERNAME", "-e", "DB_DATABASE", "-e", "DB_PASSWORD",
        os.environ["SIGNPORT_PHP_IMAGE"], "sh", "-ec",
        "php artisan package:discover --ansi >&2 && exec php tests/Support/integration-hub.php",
    ])


def run(work: Path) -> None:
    with services(work) as (engine, hub, wire):
        scenarios(work, engine, hub, wire)
        hub.stop()
        refusals(work, engine, wire)


def refusals(work: Path, engine: Engine, wire: Wire) -> None:
    """A certificate refused at each of the two places, through the diagnostic path, each on a fresh Hub."""
    [authority] = foreign_signer(work)["chainDerB64"]
    (work / "foreign.key.pem").unlink()
    cases = {
        # A DER SEQUENCE that is no certificate passes the Hub's envelope check and is refused by inspection.
        "inspection refusal": (
            base64.b64encode(bytes([0x30, 0x03, 0x02, 0x01, 0x01])).decode(),
            {"stage": "certificate_inspection", "code": "engine_rejected"},
        ),
        # An authority's certificate is inspected, reserved and then refused by the Engine's signer rules.
        "preparation refusal": (
            authority,
            {"stage": "engine_preparation", "code": "refused", "engine_code": "CERTIFICATE_INVALID",
             "http_status": 422},
        ),
    }
    for name, (certificate, expected) in cases.items():
        hub = hub_process(work)
        try:
            setup(engine, hub)
            before = wire.consumes()
            result = diagnose_certificate(
                engine, hub, {"certificateDerB64": certificate, "chainDerB64": []})
        finally:
            hub.stop()
        assert result["diagnosis"] == "failed" and result["child_exit"] == 1, (name, result)
        assert expected.items() <= result.items(), (name, result)
        assert wire.consumes() == before
        print(f"PASS {name}: {json.dumps(result)}")


def setup(engine: Engine, hub: Lines) -> list[str]:
    return hub.ask(
        op="setup", issuer=ISSUER, port=HUB_PORT, engine_url=engine.url, engine_token=engine.info["token"],
        engine_storage=str(engine.storage),
    )["show"].splitlines()


CERTIFICATE_LIMIT = 262_144


def certificate_from(path: Path) -> dict | str:
    """The readCertificate result saved in a file, or why it cannot be used; never anything it contains."""
    try:
        with path.open("rb") as file:
            content = file.read(CERTIFICATE_LIMIT + 1)
    except FileNotFoundError:
        return "certificate.json is not there yet"
    except OSError:
        return "certificate.json cannot be read"
    if not content.strip():
        return "certificate.json is empty"
    if len(content) > CERTIFICATE_LIMIT:
        return "certificate.json is too large"
    try:
        document = json.loads(content.decode("utf-8-sig"))
        result = document.get("result", document)
        chain = result["chainDerB64"]
        if not isinstance(chain, list):
            raise TypeError
        ders = [base64.b64decode(item, validate=True) for item in (result["certificateDerB64"], *chain)]
        for der in ders:
            x509.load_der_x509_certificate(der)
        if result["certificateSha256"] != hashlib.sha256(ders[0]).hexdigest():
            return "certificate.json: the fingerprint is not that of the certificate"
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return "certificate.json is not a readCertificate response"
    return {name: result[name] for name in ("certificateSha256", "certificateDerB64", "chainDerB64")}


def await_certificate(exchange: Path, ask: Callable[[str], str] = input) -> dict:
    """Waits for a usable certificate.json, which may already be there. EOF and Ctrl-C end the wait."""
    while isinstance(found := certificate_from(exchange / "certificate.json"), str):
        ask(f"{found}. Save it in {exchange} and press Enter (Ctrl-D stops)... ")
    return found


def pasted_response(ask: Callable[[str], str] = input) -> dict:
    """The response line copied from the test page; {} when the person gives up."""
    prompt = "command.json written (valid for 120 s). Paste the response line (empty gives up): "
    while line := ask(prompt).strip():
        try:
            response = json.loads(line)
            if response["success"] is True and isinstance(response["result"]["signatureB64"], str):
                return response
            if response["success"] is False and isinstance(response["error"]["code"], str):
                return response
        except (ValueError, KeyError, TypeError, RecursionError):
            pass
        prompt = "That is not a signHash response line. Copy it again (empty gives up): "
    return {}


def campaign(work: Path, exchange: Path, official_basis: Path | None = None) -> None:
    exchange.mkdir(parents=True, exist_ok=True)
    with services(work, official_basis) as (engine, hub, wire):
        print("\nProvision the workstation with these values (read here, on the Hub side):\n")
        print("\n".join(setup(engine, hub)))
        shutil.copy(work / "ca.pem", exchange / "ca.pem")
        print(f"\nBasis: {'official' if official_basis else 'SYNTHETIC (no VALIDAR evidence from these PDFs)'}")
        print(f"Exchange directory: {exchange}\n  ca.pem is there. certificate.json goes there.")
        try:
            rounds(engine, hub, wire, exchange)
        except (EOFError, KeyboardInterrupt):
            print("\nCampaign stopped. The exchange directory is kept as it is.")


def failed_round(error: str) -> dict:
    print(f"round failed: {error}", file=sys.stderr)
    return {"at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "outcome": "ROUND_FAILED", "error": error}


def record_round(exchange: Path, summary: dict, consumes: int) -> None:
    summary["consume_requests"] = consumes
    print(json.dumps(summary, indent=2))
    with (exchange / "summary.jsonl").open("a", encoding="utf-8") as record:
        record.write(json.dumps(summary) + "\n")


def diagnose_certificate(engine: Engine, hub: Lines, certificate: dict) -> dict:
    """One authorization for the certificate, revoked at once: nothing is signed, consented to by a person or kept."""
    try:
        issued = hub.ask(
            op="authorize", pdf=str(engine.pdf), certificate_b64=certificate["certificateDerB64"],
            chain_b64=certificate["chainDerB64"], ttl=30,
        )
        hub.ask(op="revoke", authorization_id=issued["authorization_id"])
    except HubFailure as failure:
        return {"diagnosis": "failed"} | failure.fields
    return {"diagnosis": "passed"}


def diagnose(work: Path, exchange: Path, official_basis: Path | None = None) -> None:
    certificate = certificate_from(exchange / "certificate.json")
    if isinstance(certificate, str):
        sys.exit(certificate)
    with services(work, official_basis) as (engine, hub, _):
        setup(engine, hub)
        result = diagnose_certificate(engine, hub, certificate)
    print(json.dumps(result))
    if result["diagnosis"] != "passed":
        sys.exit(1)


def rounds(engine: Engine, hub: Lines, wire: Wire, exchange: Path) -> None:
    certificate = await_certificate(exchange, input)
    print("certificate.json is usable.")

    def obtain(command: dict) -> dict:
        (exchange / "command.json").write_text(json.dumps(command), encoding="utf-8")
        return pasted_response(input)

    try:
        while (choice := input("\n[Enter] new signature, r = revoke before signing, q = quit: ").strip()) != "q":
            if choice not in ("", "r"):
                continue
            if hub.process.poll() is not None:
                print("The Hub process ended; start the campaign again.", file=sys.stderr)
                return
            before = wire.consumes()
            try:
                summary = campaign_round(engine, hub, certificate, obtain, exchange, revoke=choice == "r")
            except EOFError:
                raise
            except HubFailure as failure:
                # The Hub's state is not to be relied on after this: no further round on it.
                record_round(exchange, failed_round("HubFailure") | failure.fields, wire.consumes() - before)
                print("The Hub process was stopped; start the campaign again.", file=sys.stderr)
                return
            except Exception as error:  # noqa: BLE001 - one round failing must not end the campaign
                summary = failed_round(type(error).__name__)
            record_round(exchange, summary, wire.consumes() - before)
    finally:
        # Kept between rounds, for the replay experiment; not left behind.
        (exchange / "command.json").unlink(missing_ok=True)


if __name__ == "__main__":
    command = {"pki": pki, "run": run, "campaign": campaign, "diagnose": diagnose}[sys.argv[1]]
    try:
        command(*(Path(a).resolve() for a in sys.argv[2:]))
    except HubFailure as failure:
        sys.exit(f"Hub failure: {failure}")
