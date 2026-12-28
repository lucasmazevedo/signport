# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""D5-LAB trust material (ADR-0024): synthetic only, dedicated to one laboratory, never a real anchor.

    lab_pki.py init   --state DIR --hub-env FILE      the signing PKI of the Engine and the TLS authority of localhost
    lab_pki.py issue  --state DIR --csr FILE --out FILE     a signer certificate for a key that stays on Windows
    lab_pki.py verify --storage DIR --state DIR --pdf FILE  revalidates a downloaded PDF with the running Engine;
                          the SHA-256 of the certificate of the session comes on standard input, never on a command line

``init`` writes the ``instance.json`` that apps/hub/tests/Support/engine_server.py loads, so the Engine that serves the
laboratory is the one the Hub's integration tests use. The signing authority carries OU=SIGNPORT-SYNTHETIC, which the
acceptance host requires of a certificate's subject and issuer.
"""

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import time
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "apps" / "engine" / "src"))
sys.path.insert(0, str(ROOT / "apps" / "engine" / "tests"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # noqa: E402
from support import normative, pki  # noqa: E402
from support.lab import evidence_env  # noqa: E402

MARKER = "SIGNPORT-SYNTHETIC"
CRL_URL = "http://localhost:8880/lab-tls.crl"


def name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SignPort Synthetic Test PKI"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, MARKER),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def private(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)


def tls_material(directory: Path) -> None:
    """A CA that signs one certificate, for localhost, and the CRL Windows asks for."""
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    until = now + dt.timedelta(days=7)
    ca_key, leaf_key = pki.new_key(3072), pki.new_key(2048)
    ca_name = name(f"LAB TLS ROOT {secrets.token_hex(4)} - NOT A REAL AUTHORITY")  # one per laboratory
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .add_extension(pki.subject_key_id(ca_key), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    point = x509.DistributionPoint([x509.UniformResourceIdentifier(CRL_URL)], None, None, None)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(name("localhost"))
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(until)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.CRLDistributionPoints([point]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - dt.timedelta(hours=1))
        .next_update(until)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.CRLNumber(1), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "lab-tls-root.cer").write_bytes(ca.public_bytes(serialization.Encoding.DER))
    (directory / "lab-tls-root.pem").write_bytes(pem(ca))
    (directory / "lab-tls.crl").write_bytes(crl.public_bytes(serialization.Encoding.DER))
    (directory / "localhost.pem").write_bytes(pem(leaf))
    private(
        directory / "localhost.key",
        leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
    # The key of the TLS authority is never written: trusting it for a rehearsal can validate this one certificate
    # for localhost and nothing issued later.


def init(state: Path, hub_env: Path) -> None:
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (state / "instance.json").exists():
        raise SystemExit("lab_pki: this laboratory is already initialized; run 'down' first")
    pki.synthetic_name = name  # every certificate of the hierarchy carries the marker
    root = pki.make_root()
    intermediate = pki.make_intermediate(root)
    holder = pki.make_end_entity(intermediate)  # only shapes the policy basis; the signer is issued from the CSR
    lab = pki.LabPki(root, intermediate, holder, holder)
    built = normative.build(lab, state, trust_bundle_id="lab-synthetic", trust_version="lab-2026.12")
    built.env.update(evidence_env(state / "lab-revocation", lab))
    token = secrets.token_urlsafe(32)
    private(
        state / "instance.json",
        json.dumps(
            {
                "token": token,
                "state_key": base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="),
                "normative_env": built.env,
                "signer_der_b64": "",
                "other_signer_der_b64": "",
                "chain_der_b64": [base64.b64encode(der).decode() for der in lab.chain_der],
                "signer_key_pem": "",
            }
        ).encode(),
    )
    private(
        state / "intermediate.key",
        intermediate.key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ),
    )
    (state / "intermediate.pem").write_bytes(intermediate.pem)
    (state / "root.pem").write_bytes(root.pem)
    (state / "intermediate.cer").write_bytes(intermediate.der)
    (state / "root.cer").write_bytes(root.der)
    with hub_env.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(f"ENGINE_SERVICE_TOKEN={token}\n")
    tls_material(state / "tls")


def issue(state: Path, csr_file: Path, out: Path) -> None:
    csr = x509.load_pem_x509_csr(csr_file.read_bytes())
    if not csr.is_signature_valid:
        raise SystemExit("lab_pki: the request is not signed by its key")
    issuer = x509.load_pem_x509_certificate((state / "intermediate.pem").read_bytes())
    key = serialization.load_pem_private_key((state / "intermediate.key").read_bytes(), None)
    now = dt.datetime.now(dt.UTC).replace(microsecond=0)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name("TITULAR SINTETICO DE TESTE"))  # ours, whatever the request says
        .issuer_name(issuer.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=6))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(True, True, False, False, False, False, False, False, False), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.OtherName(pki.ICP_HOLDER_OID, pki.SYNTHETIC_HOLDER_VALUE)]),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()), critical=False)
        .add_extension(pki._crl_dp(pki._cn(issuer)), critical=False)  # pyright: ignore[reportPrivateUsage]
        .sign(key, hashes.SHA256())
    )
    out.write_bytes(cert.public_bytes(serialization.Encoding.DER))


def call(token: str, path: str, body: dict[str, str] | None = None) -> dict[str, object]:
    request = urllib.request.Request(  # noqa: S310 (loopback only)
        "http://127.0.0.1:8080" + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "Idempotency-Key": "lab-" + uuid.uuid4().hex,
        },
    )
    with urllib.request.urlopen(request, timeout=130) as reply:  # noqa: S310
        return json.load(reply)


def verify(state: Path, storage: Path, pdf: Path, signer: str) -> int:
    token = json.loads((state / "instance.json").read_text())["token"]
    data = pdf.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    ref = f"originals/{uuid.uuid4()}/{uuid.uuid4()}.pdf"
    (storage / ref).parent.mkdir(mode=0o750, parents=True)
    shutil.copyfile(pdf, storage / ref)
    body = {"artifact_ref": ref, "expected_sha256": digest, "expected_policy": "icpbr-pades-rb"}
    accepted = call(token, "/v1/pdf/validations", body)
    for _ in range(60):
        report = call(token, f"/v1/pdf/validations/{accepted['validation_id']}")
        if report["status"] in ("completed", "failed"):
            break
        time.sleep(1)
    shutil.rmtree((storage / ref).parent)
    synthetic = str(report.get("trust_bundle_version")).lower().startswith("lab-")
    signatures = [dict(found) for found in report.get("signatures") or []]
    matches = [found.get("signer_certificate_sha256") for found in signatures] == [signer]
    if not synthetic:
        # The evidence may be shared: whether it is the certificate of the session, never which one.
        for found in signatures:
            found.pop("signer_certificate_sha256", None)
    print(
        json.dumps(
            {
                "sha256": digest,
                "status": report["status"],
                "decision": report.get("decision"),
                "trust_bundle_version": report.get("trust_bundle_version"),
                "only_signer_is_the_session_certificate": matches,
                "signatures": signatures,
                "statement": (
                    "validity under the synthetic laboratory PKI only; not ICP-Brasil conformity"
                    if synthetic
                    else "validity for this Engine on the official basis; homologation, not a conformity claim"
                ),
            },
            indent=2,
        )
    )
    return 0 if report.get("decision") == "valid" and matches else 1


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["init", "issue", "verify"])
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--hub-env", type=Path)
    parser.add_argument("--csr", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--storage", type=Path)
    parser.add_argument("--pdf", type=Path)
    args = parser.parse_args()
    if args.command == "init":
        init(args.state, args.hub_env)
    elif args.command == "issue":
        issue(args.state, args.csr, args.out)
    else:
        signer = sys.stdin.readline().strip("\ufeff\r\n ")
        if not re.fullmatch("[0-9a-f]{64}", signer):
            raise SystemExit("lab_pki: the SHA-256 of the certificate of the session is expected on standard input")
        return verify(args.state, args.storage, args.pdf, signer)
    return 0


if __name__ == "__main__":
    sys.exit(main())
