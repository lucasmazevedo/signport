# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""ADR-0025: the pilot's Engine launcher exports what the running Engine prepares for the approval step."""

import base64
import datetime as dt
import hashlib
import json
import os
import runpy
import shutil
import socket
import subprocess
import sys
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtensionOID, NameOID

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
if port := os.environ.get("STAND_IN_CRL_PORT"):
    from signport_engine.validation import service
    from support import netlab
    lookup = netlab.fake_lookup({"crl.signport.invalid": ["127.0.0.1"]})
    options = service.NetworkOptions(netlab.lab_policy(int(port)), lookup)
    service.NetworkOptions = lambda: options
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def provisioned(
    tmp_path: Path, laboratory_state: Path, *, online: bool = False
) -> tuple[Path, str, dict[str, str]]:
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
    config = {"instance_id": engine.INSTANCE_ID, "state_key": key, "online_revocation": online} | bundles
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


def test_the_path_of_the_lpa_signer_is_handed_over_while_its_lists_last(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The Engine refuses the official LPA without them, and downloads nothing for it (ADR-0015). A list
    that would end during a session stops the pilot before anything is signed."""
    from cryptography.hazmat.primitives.serialization import pkcs7

    chain = json.loads((laboratory(tmp_path, "state") / "instance.json").read_text())["chain_der_b64"]
    certificates = [x509.load_der_x509_certificate(base64.b64decode(der)) for der in chain]
    intermediate = next(c for c in certificates if c.subject != c.issuer)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def listing(left: dt.timedelta) -> bytes:
        now = dt.datetime.now(dt.UTC)
        made = x509.CertificateRevocationListBuilder().issuer_name(intermediate.subject)
        made = made.last_update(now - dt.timedelta(hours=1)).next_update(now + left)
        return made.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    official = runpy.run_path(str(ROOT / "tools" / "pilot" / "pilot_official.py"))
    authority, (first, second) = official["SIGNER_AUTHORITY"], official["SIGNER_CRLS"]
    served = {
        authority: pkcs7.serialize_certificates(certificates, serialization.Encoding.DER),
        first: listing(dt.timedelta(hours=3)),
        second: listing(dt.timedelta(days=30)),
    }
    fetch_signer_path = official["fetch_signer_path"]
    monkeypatch.setitem(fetch_signer_path.__globals__, "fetch", served.__getitem__)
    authorities, lists = fetch_signer_path(tmp_path)
    assert [Path(p).read_bytes() for p in authorities] == [
        intermediate.public_bytes(serialization.Encoding.DER)
    ]  # the root is the pinned one, never the copy that came along
    assert [Path(p).read_bytes() for p in lists] == [served[first], served[second]]

    served[first] = listing(dt.timedelta(minutes=110))
    with pytest.raises(ValueError, match="ends too soon"):
        fetch_signer_path(tmp_path)


def test_a_basis_other_than_the_one_provisioned_does_not_start(tmp_path: Path) -> None:
    from support import normative

    state = laboratory(tmp_path, "state")
    workdir, basis, crls = provisioned(tmp_path, state)
    config = json.loads((workdir / "config.json").read_text())
    config["ENGINE_POLICY_BUNDLE_SHA256"] = "0" * 64
    (workdir / "config.json").write_text(json.dumps(config))
    launcher = ["-c", OFFICIAL_STAND_IN, PILOT_ENGINE]
    env = {normative.ENV_KEY: basis, "STAND_IN_CRLS": json.dumps(crls)}
    with (
        pytest.raises(json.JSONDecodeError),  # it ends without its first line
        Pilot(tmp_path, state).engine(launcher, "--official-basis", str(workdir), **env),
    ):
        pass


def test_revocation_is_asked_online_and_a_revoked_certificate_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from support import normative, pki
    from support.netlab import LabServer, Route

    with LabServer() as server:

        def served_here(issuer: str) -> Any:
            slug = issuer.lower().replace(" ", "-")
            uri = x509.UniformResourceIdentifier(f"http://crl.signport.invalid:{server.port}/{slug}.crl")
            return x509.CRLDistributionPoints([x509.DistributionPoint([uri], None, None, None)])

        monkeypatch.setattr(pki, "_crl_dp", served_here)
        monkeypatch.setattr(pki, "synthetic_name", pki.synthetic_name)  # lab_pki replaces it
        lab = runpy.run_path(str(ROOT / "tools" / "lab" / "lab_pki.py"))
        state = tmp_path / "state"
        (tmp_path / "hub.env").touch()
        lab["init"](state, tmp_path / "hub.env")
        for name in ("signer", "revoked"):
            signing_request(state / f"{name}.csr")
            lab["issue"](state, state / f"{name}.csr", state / f"{name}.cer")

        def load(name: str) -> x509.Certificate:
            return x509.load_der_x509_certificate((state / f"{name}.cer").read_bytes())

        def path_of(certificate: x509.Certificate) -> str:
            points: Any = certificate.extensions.get_extension_for_oid(
                ExtensionOID.CRL_DISTRIBUTION_POINTS
            ).value
            return urlsplit(points[0].full_name[0].value).path

        key: Any = serialization.load_pem_private_key((state / "intermediate.key").read_bytes(), None)
        revoked = pki.make_crl(pki.Issued(load("intermediate"), key), [load("revoked")])
        server.routes[path_of(load("signer"))] = Route(body=revoked.public_bytes(serialization.Encoding.DER))
        root_crl = (state / "lab-revocation" / "root.crl").read_bytes()
        server.routes[path_of(load("intermediate"))] = Route(body=root_crl)

        workdir, basis, _ = provisioned(tmp_path, state, online=True)
        pilot = Pilot(tmp_path, state)
        issuers = [str(state / "intermediate.cer"), str(state / "root.cer")]
        env = {normative.ENV_KEY: basis, "STAND_IN_CRLS": "{}", "STAND_IN_CRL_PORT": str(server.port)}
        launcher = ["-c", OFFICIAL_STAND_IN, PILOT_ENGINE]
        with pilot.engine(launcher, "--official-basis", str(workdir), **env):
            with pytest.raises(Failed, match=r"is invalid .*revocation failed"):
                pilot.prepare(state / "revoked.cer", "--chain", *issuers)
            assert not pilot.out.exists()
            pilot.prepare(state / "signer.cer", "--chain", *issuers)
        assert {request.path for request in server.seen} == set(server.routes)
    pilot.nothing_is_left()
