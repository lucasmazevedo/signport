# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""ADR-0025: the pilot's Engine launcher exports what the running Engine prepares for the approval step."""

import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ENGINE = Path(__file__).resolve().parents[2]
ROOT = ENGINE.parents[1]


def tool(name: str, *args: str) -> None:
    done = subprocess.run(
        [sys.executable, str(ROOT / "tools" / name), *args], capture_output=True, text=True, timeout=120
    )
    if done.returncode:
        raise Failed(done.stderr)


class Failed(Exception):
    pass


def signing_request(path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab")])
    request = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    path.write_bytes(request.public_bytes(serialization.Encoding.PEM))


def laboratory(tmp_path: Path, name: str) -> Path:
    state = tmp_path / name
    hub_env = tmp_path / f"{name}.env"
    hub_env.touch()
    tool("lab/lab_pki.py", "init", "--state", str(state), "--hub-env", str(hub_env))
    return state


def issued(state: Path) -> Path:
    request, certificate = state / "signer.csr", state / "signer.cer"
    signing_request(request)
    tool("lab/lab_pki.py", "issue", "--state", str(state), "--csr", str(request), "--out", str(certificate))
    return certificate


class Pilot:
    def __init__(self, tmp_path: Path, state: Path) -> None:
        self.state = state
        self.storage, self.evidence, self.out = (tmp_path / n for n in ("storage", "binding", "approval"))
        for directory in (self.storage, self.evidence):
            directory.mkdir(mode=0o750)
        self.document = tmp_path / "documento.pdf"
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = str(probe.getsockname()[1])

    @contextmanager
    def engine(self, launcher: list[str], *args: str, **env: str) -> Generator[None]:
        arguments = ["--state", str(self.state), "--storage", str(self.storage), "--port", self.port]
        with subprocess.Popen(
            [sys.executable, *launcher, *arguments, "--sample-pdf", str(self.document), *args],
            env=os.environ
            | {"SIGNPORT_ENGINE_ROOT": str(ENGINE), "SIGNPORT_PILOT_EVIDENCE": str(self.evidence)}
            | env,
            stdout=subprocess.PIPE,
            text=True,
        ) as server:
            try:
                assert server.stdout is not None
                assert json.loads(server.stdout.readline())["ready"] is True
                yield
            finally:
                server.terminate()
                server.wait(timeout=30)

    def prepare(self, certificate: Path, *args: str) -> None:
        places = {
            "--state": self.state,
            "--storage": self.storage,
            "--evidence": self.evidence,
            "--certificate": certificate,
            "--document": self.document,
            "--out": self.out,
        }
        named = [text for name, path in places.items() for text in (name, str(path))]
        tool("pilot/pilot_prepare.py", *named, "--port", self.port, *args)

    def nothing_is_left(self) -> None:
        assert list(self.evidence.iterdir()) == []  # nothing of the approval is left where the host looks
        assert not list((self.storage / "originals").rglob("*.pdf"))


PILOT_ENGINE = str(ROOT / "tools" / "pilot" / "pilot_engine.py")


def test_the_running_pilot_engine_gives_the_approval_step_one_preparation(tmp_path: Path) -> None:
    state = laboratory(tmp_path, "state")
    certificate = issued(state)
    pilot = Pilot(tmp_path, state)
    with pilot.engine([PILOT_ENGINE], "--lab-profile", "lab-synthetic"):
        pilot.prepare(certificate)

    prepared = (pilot.out / "approval.pdf").read_bytes()
    assert prepared.startswith(pilot.document.read_bytes())
    attributes = (pilot.out / "approval.attrs").read_bytes()
    assert hashlib.sha256(certificate.read_bytes()).digest() in attributes
    pilot.nothing_is_left()


# The code path of the official basis, with a synthetic basis in its place. The official one is pinned in
# the Engine and no argument or variable replaces it, so the test installs its own before the launcher
# starts, and hands over the synthetic CRLs that the official basis would fetch.
OFFICIAL_STAND_IN = """
import json, os, runpy, sys
sys.path[:0] = [os.environ["SIGNPORT_ENGINE_ROOT"] + "/src", os.environ["SIGNPORT_ENGINE_ROOT"] + "/tests"]
from signport_engine.api import app
from support import normative
normative.install_from_env(os.environ)
crls, create = json.loads(os.environ["STAND_IN_CRLS"]), app.create_app
app.create_app = lambda env: create({**env, **crls})
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def provisioned(tmp_path: Path, laboratory_state: Path) -> tuple[Path, str, dict[str, str]]:
    """A directory as pilot_official.py leaves it, holding the synthetic basis of one laboratory."""
    from support import engine, normative

    basis = json.loads((laboratory_state / "instance.json").read_text())["normative_env"]
    workdir = tmp_path / "official"
    workdir.mkdir(mode=0o700)
    key = engine.new_key()
    bundles = {
        name: value for name, value in basis.items() if name.endswith(("_BUNDLE_DIR", "_BUNDLE_SHA256"))
    }
    accept = (
        "import json, os, sys; from support import normative, engine; normative.install_from_env(os.environ);"
        "engine.service(json.loads(sys.argv[1]))"
    )
    env = {
        "ENGINE_DATA_DIR": str(workdir / "engine"),
        "ENGINE_INSTANCE_ID": engine.INSTANCE_ID,
        "ENGINE_STATE_KEY": key,
        "ENGINE_STATE_KEY_ID": "interop1",
    } | bundles
    subprocess.run(
        [sys.executable, "-c", accept, json.dumps(env)],
        env=os.environ
        | {
            "PYTHONPATH": f"{ENGINE / 'src'}{os.pathsep}{ENGINE / 'tests'}",
            normative.ENV_KEY: basis[normative.ENV_KEY],
        },
        check=True,
        timeout=60,
    )
    config = {"instance_id": engine.INSTANCE_ID, "state_key": key, "online_revocation": False} | bundles
    (workdir / "config.json").write_text(json.dumps(config))
    crls = {name: value for name, value in basis.items() if name.startswith("ENGINE_LAB_")}
    return workdir, basis[normative.ENV_KEY], crls


def test_a_provisioned_basis_accepts_only_a_certificate_valid_under_it(tmp_path: Path) -> None:
    from support import normative

    other = laboratory(tmp_path, "issuer")
    certificate = issued(other)
    issuers = [str(other / "intermediate.cer"), str(other / "root.cer")]
    chain = json.loads((other / "instance.json").read_text())["chain_der_b64"]
    for path, der in zip(issuers, chain, strict=True):
        Path(path).write_bytes(base64.b64decode(der))
    workdir, basis, crls = provisioned(tmp_path, other)
    pilot = Pilot(tmp_path, laboratory(tmp_path, "state"))
    launcher = ["-c", OFFICIAL_STAND_IN, PILOT_ENGINE]
    official = ("--official-basis", str(workdir))
    env = {normative.ENV_KEY: basis}

    with pilot.engine(launcher, *official, **env, STAND_IN_CRLS=json.dumps(crls)):
        with pytest.raises(Failed, match=r"is invalid .*chain failed"):
            pilot.prepare(issued(pilot.state))  # the laboratory's own certificate
        with pytest.raises(Failed, match=r"is indeterminate .*chain indeterminate"):
            pilot.prepare(certificate)  # without its issuers
        assert not pilot.out.exists()
        pilot.prepare(certificate, "--chain", *issuers)
    attributes = (pilot.out / "approval.attrs").read_bytes()
    assert hashlib.sha256(certificate.read_bytes()).digest() in attributes
    pilot.nothing_is_left()

    shutil.rmtree(pilot.out)
    with (
        pilot.engine(launcher, *official, **env, STAND_IN_CRLS="{}"),
        pytest.raises(Failed, match="revocation indeterminate"),
    ):  # no revocation data: refused, not assumed
        pilot.prepare(certificate, "--chain", *issuers)
    assert not pilot.out.exists()
