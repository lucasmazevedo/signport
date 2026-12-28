# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""ADR-0025: the pilot's Engine launcher exports what the running Engine prepares for the approval step."""

import hashlib
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ENGINE = Path(__file__).resolve().parents[2]
ROOT = ENGINE.parents[1]


def tool(name: str, *args: str) -> None:
    subprocess.run([sys.executable, str(ROOT / "tools" / name), *args], check=True, timeout=120)


def signing_request(path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab")])
    request = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    path.write_bytes(request.public_bytes(serialization.Encoding.PEM))


def test_the_running_pilot_engine_gives_the_approval_step_one_preparation(tmp_path: Path) -> None:
    state, storage, evidence, out = (tmp_path / name for name in ("state", "storage", "binding", "approval"))
    for directory in (storage, evidence):
        directory.mkdir(mode=0o750)
    hub_env = tmp_path / "hub.env"
    hub_env.touch()
    tool("lab/lab_pki.py", "init", "--state", str(state), "--hub-env", str(hub_env))
    signing_request(tmp_path / "signer.csr")
    certificate = tmp_path / "signer.cer"
    tool(
        "lab/lab_pki.py",
        "issue",
        "--state",
        str(state),
        "--csr",
        str(tmp_path / "signer.csr"),
        "--out",
        str(certificate),
    )
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    document = tmp_path / "documento.pdf"
    with subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "tools" / "pilot" / "pilot_engine.py"),
            "--state",
            str(state),
            "--storage",
            str(storage),
            "--port",
            str(port),
            "--lab-profile",
            "lab-synthetic",
            "--sample-pdf",
            str(document),
        ],
        env=os.environ | {"SIGNPORT_ENGINE_ROOT": str(ENGINE), "SIGNPORT_PILOT_EVIDENCE": str(evidence)},
        stdout=subprocess.PIPE,
        text=True,
    ) as server:
        try:
            assert server.stdout is not None
            assert json.loads(server.stdout.readline())["ready"] is True
            tool(
                "pilot/pilot_prepare.py",
                "--state",
                str(state),
                "--storage",
                str(storage),
                "--evidence",
                str(evidence),
                "--certificate",
                str(certificate),
                "--document",
                str(document),
                "--out",
                str(out),
                "--port",
                str(port),
            )
        finally:
            server.terminate()
            server.wait(timeout=30)

    prepared = (out / "approval.pdf").read_bytes()
    assert prepared.startswith(document.read_bytes())
    attributes = (out / "approval.attrs").read_bytes()
    fingerprint = hashlib.sha256(certificate.read_bytes()).digest()
    assert fingerprint in attributes
    assert list(evidence.iterdir()) == []  # nothing of the approval is left where the host looks
    assert not list((storage / "originals").rglob("*.pdf"))
