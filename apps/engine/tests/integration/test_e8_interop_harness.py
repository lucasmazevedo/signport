# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E8: the development interoperability harness (tools/engine-research/interop), synthetic only.

Proves the harness before any real certificate is used: process A prepares, a separate external
signer process signs the precomputed digest (key only in its memory), process B completes, then
independent checks (OpenSSL included) and the Engine's own validation run. Everything here is
synthetic (lab PKI, private-arc policy OID, synthetic LPA signer); the harness itself installs no
basis: the test-only wrapper does, exactly like the spawned workers of the multiprocess tests.
"""

import base64
import datetime as dt
import hashlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12
from cryptography.x509.oid import NameOID
from support.icp_policy import LpaItem, lpa_signer, sign_lpa, synthetic_lpa, synthetic_pa
from support.normative import ENV_KEY, PERIOD, POLICY_OID
from support.openssl import openssl_available
from support.pki import NOW, LabPki
from support.revocation import crl

ENGINE = Path(__file__).resolve().parents[2]
REPO = ENGINE.parents[1]
INTEROP = REPO / "tools/engine-research/interop"
TESTS = ENGINE / "tests"
OPENSSL_RUNNABLE = openssl_available() or os.environ.get("SIGNPORT_REQUIRE_OPENSSL") == "1"
PASSWORD = b"synthetic-e8-password"
WRAPPER = (
    "import os, sys\n"
    f"sys.path[:0] = [{str(TESTS)!r}, {str(INTEROP)!r}]\n"
    "from support.normative import install_from_env\n"
    "install_from_env(os.environ)\n"
    "import signport_interop\n"
    "raise SystemExit(signport_interop.main(sys.argv[1:]))\n"
)

pytestmark = pytest.mark.skipif(not OPENSSL_RUNNABLE, reason="openssl CLI not available")


class Harness:
    def __init__(self, base: Path, pki: LabPki) -> None:
        self.pki = pki
        self.workdir = base / "w"
        self.artifacts = base / "artifacts"
        self.artifacts.mkdir()
        pa = synthetic_pa(POLICY_OID, PERIOD)
        lpa = synthetic_lpa(
            [LpaItem(POLICY_OID, PERIOD, hashlib.sha256(pa).hexdigest())], NOW + dt.timedelta(days=60)
        )
        this_update, next_update = NOW - dt.timedelta(days=30), NOW + dt.timedelta(days=365)
        files = {
            "root.der": pki.root.der,
            "pa.der": pa,
            "lpa.der": lpa,
            "lpa.p7s": sign_lpa(lpa, lpa_signer(pki.intermediate)),
            "intermediate.der": pki.intermediate.der,
            "root.crl": crl(pki.root, this_update=this_update, next_update=next_update),
            "intermediate.crl": crl(pki.intermediate, this_update=this_update, next_update=next_update),
        }
        for name, data in files.items():
            (self.artifacts / name).write_bytes(data)
        self.env = dict(os.environ)
        self.env[ENV_KEY] = json.dumps(
            {"pa": pa.hex(), "anchors": [hashlib.sha256(pki.root.der).hexdigest()]}
        )
        self.env.pop("ENGINE_TRUST_BUNDLE_DIR", None)
        self.env.pop("ENGINE_POLICY_BUNDLE_DIR", None)
        self.outputs: list[str] = []

    def p12(self, name: str, signer: Any, password: bytes = PASSWORD) -> Path:
        path = self.artifacts / name
        path.write_bytes(
            pkcs12.serialize_key_and_certificates(
                None,
                signer.key,
                signer.cert,
                [self.pki.intermediate.cert, self.pki.root.cert],
                BestAvailableEncryption(password),
            )
        )
        return path

    def run(
        self, *args: str, stdin: bytes | None = None, ok: bool = True
    ) -> subprocess.CompletedProcess[bytes]:
        r = subprocess.run(
            [sys.executable, "-c", WRAPPER, *args],
            env=self.env,
            input=stdin,
            capture_output=True,
            timeout=300,
            check=False,
        )
        self.outputs += [r.stdout.decode(), r.stderr.decode()]
        assert (r.returncode == 0) is ok, r.stderr.decode()[-2000:]
        return r

    def signer(
        self,
        command: str,
        p12: Path,
        *extra: str,
        password: bytes = PASSWORD,
        ok: bool = True,
        synthetic: bool = True,
        backend: tuple[str, ...] | None = None,
    ) -> str:
        env = dict(os.environ)
        if synthetic:
            env["SIGNPORT_INTEROP_SYNTHETIC"] = "1"
        r = subprocess.run(
            [
                sys.executable,
                "-I",
                str(INTEROP / "external_signer.py"),
                command,
                str(self.workdir),
                *(backend or ("--pkcs12", str(p12))),
                *extra,
                "--password-stdin",
            ],
            env=env,
            input=password + b"\n",
            capture_output=True,
            timeout=120,
            check=False,
        )
        self.outputs += [r.stdout.decode(), r.stderr.decode()]
        assert (r.returncode == 0) is ok, r.stderr.decode()[-2000:]
        return r.stderr.decode()

    def signer_run(self, *args: str, stdin: bytes = b"", ok: bool = True, synthetic: bool = True) -> str:
        """The signer with exactly the given arguments (no implicit backend or password flag)."""
        env = dict(os.environ)
        if synthetic:
            env["SIGNPORT_INTEROP_SYNTHETIC"] = "1"
        command, *rest = args
        r = subprocess.run(
            [sys.executable, "-I", str(INTEROP / "external_signer.py"), command, str(self.workdir), *rest],
            env=env,
            input=stdin,
            capture_output=True,
            timeout=120,
            check=False,
        )
        self.outputs += [r.stdout.decode(), r.stderr.decode()]
        assert (r.returncode == 0) is ok, r.stderr.decode()[-2000:]
        return r.stderr.decode()

    def tty(self, *args: str, answer: bytes) -> tuple[int, str]:
        """The signer with a real pseudo-terminal as stdin (the operator typing ``answer``)."""
        import pty

        command, *rest = args
        master, slave = pty.openpty()
        try:
            p = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    str(INTEROP / "external_signer.py"),
                    command,
                    str(self.workdir),
                    *rest,
                ],
                stdin=slave,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            os.close(slave)
            os.write(master, answer)
            out, err = p.communicate(timeout=120)
        finally:
            os.close(master)
        self.outputs += [out.decode(), err.decode()]
        return p.returncode, err.decode()

    def sign(self, p12: Path, *, password: bytes = PASSWORD, ok: bool = True, name: str = "main") -> str:
        return self.signer("sign", p12, "--name", name, password=password, ok=ok)

    def json(self, *args: str, stdin: bytes | None = None) -> dict[str, Any]:
        return json.loads(self.run(*args, stdin=stdin).stdout)

    def ready(self) -> Path:
        w, a = str(self.workdir), self.artifacts
        self.json("init", w)
        self.json(
            "provision",
            w,
            "--roots",
            str(a / "root.der"),
            "--lpa",
            str(a / "lpa.der"),
            "--lpa-signature",
            str(a / "lpa.p7s"),
            "--pa",
            str(a / "pa.der"),
            "--lpa-chain",
            str(a / "intermediate.der"),
            "--lpa-crl",
            str(a / "root.crl"),
            str(a / "intermediate.crl"),
        )
        self.json("pdf", w)
        return self.p12("signer.p12", self.pki.signer)


@pytest.fixture
def harness(tmp_path: Path, pki: LabPki) -> Harness:
    return Harness(tmp_path, pki)


def test_synthetic_end_to_end_in_separate_processes(harness: Harness) -> None:
    w, a = str(harness.workdir), harness.artifacts
    p12 = harness.ready()
    crls = ["--crl", str(a / "root.crl"), str(a / "intermediate.crl")]
    harness.signer("export-public", p12)  # the PKCS#12 is opened only by the signer process
    diagnosis = harness.json("diagnose", w, *crls)
    assert diagnosis["key"] == {"type": "RSA", "bits": 2048}
    assert diagnosis["usage"]["key_usage"]["digitalSignature"] is True
    assert diagnosis["anchor"] is not None
    assert diagnosis["engine_checks_icp_profile"]["chain"]["status"] == "passed"
    assert diagnosis["engine_checks_icp_profile"]["revocation"]["status"] == "passed"
    prep = harness.json("prepare", w)  # process A
    harness.sign(p12)  # external process: key and password never reach the Engine
    done = harness.json("complete", w)  # process B
    assert done["state"] == "completed"
    evidence = harness.json("verify", w, *crls)
    ind = evidence["independent"]
    for check in (
        "byte_range_covers_all_but_contents",
        "original_preserved_as_prefix",
        "contents_padding_zero",
        "detached",
        "signed_attributes_exactly_mandated",
        "signing_time_absent",
        "content_type_id_data",
        "message_digest_matches_byte_range",
        "signing_certificate_v2_single_and_matches_signer",
        "policy_oid_matches_pa",
        "policy_hash_is_pa_internal_hash",
        "policy_hash_is_not_file_hash",
        "signed_attributes_der_canonical",
        "m_present",
        "filter_pbad",
        "subfilter_pbad",
        "forbidden_cert_r_prop_absent",
        "openssl_signature_math",
        "openssl_chain_to_pinned_roots",
    ):
        assert ind[check] is True, check
    assert ind["signer_infos"] == 1
    assert ind["policy_oid"] == POLICY_OID
    assert ind["signer_digest_algorithm"] == {"oid": "2.16.840.1.101.3.4.2.1", "parameters": "absent"}
    assert ind["signature_algorithm"]["oid"] in {"1.2.840.113549.1.1.11", "1.2.840.113549.1.1.1"}
    assert evidence["input_sha256"] == prep["input_sha256"]
    [signature] = evidence["engine_signatures"]
    assert signature["checks"]["integrity"][0] == "passed"
    assert signature["checks"]["policy"][0] == "passed"
    assert signature["policy_rules"] is not None
    # Sanitized: no subject text, no full serial, no PEM, no private key in any output or file.
    cn = harness.pki.signer.cert.subject.rfc4514_string()
    serial = format(harness.pki.signer.cert.serial_number, "x")
    produced = [p for p in harness.workdir.rglob("*") if p.is_file()]
    for blob in [*harness.outputs, json.dumps(evidence)]:
        assert cn not in blob
        assert serial not in blob
        assert "PRIVATE KEY" not in blob
    for path in produced:
        assert b"PRIVATE KEY" not in path.read_bytes(), path.name
        assert path.suffix not in {".p12", ".pfx", ".pem", ".key"}, path.name
        # harness files are 0600; Engine blobs are 0440 by design (storage/blobs.py), private
        # through their 0700 directories: nothing is ever readable by others.
        assert stat.S_IMODE(path.stat().st_mode) & 0o037 == 0, path.name
    for directory in [harness.workdir, *(p for p in harness.workdir.rglob("*") if p.is_dir())]:
        assert stat.S_IMODE(directory.stat().st_mode) & 0o077 == 0, directory.name
    harness.json("cleanup", w)
    assert not harness.workdir.exists()


def test_external_signer_refusals(harness: Harness) -> None:
    w = str(harness.workdir)
    p12 = harness.ready()
    assert "wrong password" in harness.signer("export-public", p12, password=b"wrong", ok=False)
    harness.run("diagnose", w, ok=False)  # nothing exported yet
    harness.signer("export-public", p12)
    harness.json("prepare", w)
    assert "wrong password" in harness.sign(p12, password=b"wrong", ok=False)
    # --password-stdin only for the synthetic tests; without a terminal nothing is read at all.
    assert "reserved for the synthetic tests" in harness.signer(
        "sign", p12, "--name", "main", synthetic=False, ok=False
    )
    assert "--name must match" in harness.sign(p12, name="../escape", ok=False)
    other = harness.p12("other.p12", harness.pki.other_signer)
    assert "not the certificate the Engine prepared for" in harness.sign(other, ok=False)
    assert not (harness.workdir / "main.signature.bin").exists()
    harness.run("complete", w, ok=False)  # nothing signed: B cannot complete
    harness.sign(p12)
    harness.json("prepare", w)  # a new preparation discards the old signature (no stale mix)
    assert not (harness.workdir / "main.signature.bin").exists()


def test_workdir_rules(harness: Harness, tmp_path: Path) -> None:
    harness.run("init", "relative/dir", ok=False)
    harness.run("init", str(REPO / "tmp-e8-interop"), ok=False)
    dotted = Path("/", *REPO.parts[1:-1], "x", "..", REPO.name, "tmp-e8-interop")
    harness.run("init", str(dotted), ok=False)  # lexical tricks resolve into the repository
    assert not (REPO / "tmp-e8-interop").exists()
    (tmp_path / "plain").mkdir()
    harness.run("pdf", str(tmp_path / "plain"), ok=False)  # not initialized
    harness.run("cleanup", str(tmp_path / "plain"), ok=False)
    forged = tmp_path / "forged"
    forged.mkdir(mode=0o700)
    (forged / ".signport-interop").write_bytes(b"not the marker")
    harness.run("cleanup", str(forged), ok=False)  # marker content must match exactly
    assert (tmp_path / "plain").exists()
    assert forged.exists()


def test_incremental_second_signature(harness: Harness) -> None:
    w, a = str(harness.workdir), harness.artifacts
    p12 = harness.ready()
    crls = ["--crl", str(a / "root.crl"), str(a / "intermediate.crl")]
    harness.signer("export-public", p12)
    harness.json("prepare", w)
    harness.sign(p12)
    harness.json("complete", w)
    second = harness.json(
        "prepare", w, "--name", "second", "--input", str(harness.workdir / "main.signed.pdf")
    )
    first_signed = (harness.workdir / "main.signed.pdf").read_bytes()
    assert second["input_sha256"] == hashlib.sha256(first_signed).hexdigest()
    harness.sign(p12, name="second")
    harness.json("complete", w, "--name", "second")
    evidence = harness.json("verify", w, "--name", "second", *crls)
    assert evidence["independent"]["original_preserved_as_prefix"] is True  # incremental update
    assert evidence["independent"]["openssl_signature_math"] is True
    assert evidence["engine_decision"] == "valid"
    assert [s["decision"] for s in evidence["engine_signatures"]] == ["valid", "valid"]


def test_external_signer_is_not_a_generic_digest_signer(harness: Harness) -> None:
    """The signer re-derives the digest from the document; prep.json alone is never trusted."""
    w = str(harness.workdir)
    p12 = harness.ready()
    harness.signer("export-public", p12)
    harness.json("prepare", w)
    prep_path = harness.workdir / "main.prep.json"
    original = prep_path.read_bytes()
    forged = json.loads(original)
    forged["signed_attributes_digest_b64"] = base64.b64encode(hashlib.sha256(b"attacker").digest()).decode()
    prep_path.write_bytes(json.dumps(forged).encode())
    assert "not SHA-256 of the prepared signed attributes" in harness.sign(p12, ok=False)
    prep_path.write_bytes(original)
    document = harness.workdir / "input.pdf"
    kept = document.read_bytes()
    document.write_bytes(kept.replace(b"synthetic document", b"synthetic DOCUMENT"))
    assert "not an incremental update of the document" in harness.sign(p12, ok=False)
    document.write_bytes(kept)
    attrs = harness.workdir / "main.signed_attrs.der"
    attrs.write_bytes(attrs.read_bytes()[:-1] + b"\x00")
    assert "not SHA-256 of the prepared signed attributes" in harness.sign(p12, ok=False)
    assert not (harness.workdir / "main.signature.bin").exists()


def test_synthetic_mode_refuses_icp_brasil_certificates() -> None:
    sys.path.insert(0, str(INTEROP))
    try:
        import external_signer  # pyright: ignore[reportMissingImports]
    finally:
        sys.path.remove(str(INTEROP))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def cert(name: x509.Name, policies: list[str] = []) -> x509.Certificate:  # noqa: B006
        b = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(1)
            .not_valid_before(NOW)
            .not_valid_after(NOW + dt.timedelta(days=1))
        )
        if policies:
            b = b.add_extension(
                x509.CertificatePolicies(
                    [x509.PolicyInformation(x509.ObjectIdentifier(p), None) for p in policies]
                ),
                critical=False,
            )
        return b.sign(key, hashes.SHA256())

    plain = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SYNTHETIC")])
    icp = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "ICP-Brasil")])
    assert external_signer.looks_like_icp_brasil([cert(plain)]) is False
    assert external_signer.looks_like_icp_brasil([cert(icp)]) is True
    assert external_signer.looks_like_icp_brasil([cert(plain, ["2.16.76.1.2.1.1"])]) is True


FAKE_KEYCHAIN = """#!{python}
# Test double of keychain_signer (synthetic key from a PKCS#12; same argv and I/O contract).
# Every invocation is logged next to it, so tests can prove the helper was never reached.
import hashlib, os, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12
args = sys.argv[1:]
with open(Path(sys.argv[0]).parent / "helper.calls", "a") as log:
    log.write(args[0] + "\\n")
key, cert, _ = pkcs12.load_key_and_certificates(open(os.environ["FAKE_P12"], "rb").read(), b"{password}")
der = cert.public_bytes(Encoding.DER)
if args[args.index("--cn") + 1] != "SYNTHETIC KEYCHAIN CN":
    sys.exit("refused: no identity with that exact common name")
if args[0] == "export-certificate":
    open(args[args.index("--out") + 1], "xb").write(der)
elif args[0] == "sign":
    if hashlib.sha256(der).hexdigest() != args[args.index("--certificate-sha256") + 1]:
        sys.exit("refused: the keychain certificate is not the certificate the Engine prepared for")
    digest = sys.stdin.buffer.read()
    assert len(digest) == 32
    sys.stdout.buffer.write(key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())))
"""
KEYCHAIN = ("--keychain-cn", "SYNTHETIC KEYCHAIN CN")


@pytest.fixture
def keychain(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> Harness:
    """A prepared workdir whose public certificate came from the Keychain test double."""
    p12 = harness.ready()
    helper = harness.workdir / "keychain_signer"
    helper.write_text(FAKE_KEYCHAIN.format(python=sys.executable, password=PASSWORD.decode()))
    helper.chmod(0o700)
    monkeypatch.setenv("FAKE_P12", str(p12))
    harness.signer_run("export-public", *KEYCHAIN)  # no password, no flag: public certificate only
    a = harness.artifacts
    harness.json(  # the keychain exports no chain: supplied to diagnose, as in the real E8 run
        "diagnose",
        str(harness.workdir),
        "--chain",
        str(a / "intermediate.der"),
        "--crl",
        str(a / "root.crl"),
        str(a / "intermediate.crl"),
    )
    harness.json("prepare", str(harness.workdir))
    return harness


def _calls(harness: Harness) -> list[str]:
    log = harness.workdir / "helper.calls"
    return log.read_text().split() if log.exists() else []


def test_keychain_refuses_password_stdin_before_any_helper_call(keychain: Harness) -> None:
    """E8-REV-01: --password-stdin would skip the typed confirmation; never with the Keychain."""
    before = _calls(keychain)
    for synthetic in (True, False):
        r = keychain.signer_run("sign", *KEYCHAIN, "--password-stdin", synthetic=synthetic, ok=False)
        assert "never accepted with --keychain-cn" in r
        r = keychain.signer_run("export-public", *KEYCHAIN, "--password-stdin", synthetic=synthetic, ok=False)
        assert "never accepted with --keychain-cn" in r
    assert _calls(keychain) == before  # the helper (and so the key) was never reached
    assert not (keychain.workdir / "main.signature.bin").exists()


def test_keychain_signing_requires_an_interactive_terminal(keychain: Harness) -> None:
    before = _calls(keychain)
    r = keychain.signer_run("sign", *KEYCHAIN, stdin=b"SIGN\n", ok=False)  # a pipe, not a terminal
    assert "requires an interactive terminal" in r
    assert _calls(keychain) == before


def test_keychain_signing_refuses_anything_but_sign(keychain: Harness) -> None:
    before = _calls(keychain)
    for answer in (b"sign\n", b"YES\n", b"\n", b"SIGN SIGN\n"):
        code, err = keychain.tty("sign", *KEYCHAIN, answer=answer)
        assert code == 1
        assert "not confirmed" in err
    assert _calls(keychain) == before
    assert not (keychain.workdir / "main.signature.bin").exists()


def test_keychain_interactive_flow_with_a_test_double(keychain: Harness) -> None:
    """The authorized flow still works: terminal, typed SIGN, helper signs the bound digest."""
    a = keychain.artifacts
    code, err = keychain.tty("sign", *KEYCHAIN, answer=b"SIGN\n")
    assert code == 0, err[-2000:]
    assert "Type SIGN to continue" in err
    assert _calls(keychain)[-1] == "sign"
    keychain.json("complete", str(keychain.workdir))
    crls = ["--crl", str(a / "root.crl"), str(a / "intermediate.crl")]
    evidence = keychain.json("verify", str(keychain.workdir), *crls)
    assert evidence["independent"]["openssl_signature_math"] is True
    assert evidence["engine_decision"] == "valid"
    assert "SYNTHETIC KEYCHAIN CN" not in "".join(keychain.outputs) + err


def test_keychain_signing_refuses_a_foreign_pa(keychain: Harness) -> None:
    pa = keychain.workdir / "bundles" / "policies" / "PA_PAdES_AD_RB_v1_3.der"
    pa.chmod(0o600)
    pa.write_bytes(synthetic_pa("2.999.7.1.11.1.4", PERIOD))  # another PA: other OID and hash
    before = _calls(keychain)
    code, err = keychain.tty("sign", *KEYCHAIN, answer=b"SIGN\n")
    assert code == 1
    assert "internal hash of the provisioned PA" in err
    assert _calls(keychain) == before


# ------------------------------------------------------------------ E8-REV-02: binding limits
def _der(tag: int, content: bytes) -> bytes:
    n = len(content)
    if n < 0x80:
        return bytes([tag, n]) + content
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + content


def _children(der: bytes) -> list[bytes]:
    from asn1crypto import core

    return [child.dump() for child in core.SetOf.load(der)]  # pyright: ignore[reportUnknownVariableType, reportUnknownMemberType]


def _attribute(oid_der: bytes, value: bytes) -> bytes:
    return _der(0x30, oid_der + _der(0x31, value))


def _rewrite(harness: Harness, attrs: bytes) -> None:
    """The attacker controls the preparation files: new attributes AND a matching digest."""
    (harness.workdir / "main.signed_attrs.der").write_bytes(attrs)
    prep_path = harness.workdir / "main.prep.json"
    prep = json.loads(prep_path.read_text())
    prep["signed_attributes_digest_b64"] = base64.b64encode(hashlib.sha256(attrs).digest()).decode()
    prep_path.write_text(json.dumps(prep))


SHA256_OID = bytes.fromhex("0609608648016503040201")
SHA512_OID = bytes.fromhex("0609608648016503040203")


def _tampered(original: bytes, kind: str) -> bytes:
    children = _children(original)
    if kind == "non-canonical order":
        return _der(0x31, b"".join(reversed(children)))
    out = []
    for child in children:
        if kind == "contentType" and bytes.fromhex("06092a864886f70d010903") in child:  # contentType
            child = _attribute(
                bytes.fromhex("06092a864886f70d010903"), bytes.fromhex("06092a864886f70d010702")
            )
        if kind == "policy hash algorithm" and bytes.fromhex("060b2a864886f70d010910020f") in child:
            child = child.replace(SHA256_OID, SHA512_OID, 1)
        if kind == "ESSCertIDv2 hash algorithm" and bytes.fromhex("060b2a864886f70d010910022f") in child:
            # ESSCertIDv2 with an explicit SHA-512 hashAlgorithm (the default would be SHA-256)
            from asn1crypto import core, tsp

            oid_der = bytes.fromhex("060b2a864886f70d010910022f")
            [value_der] = _children(core.Sequence.load(child)[1].dump())
            value = tsp.SigningCertificateV2.load(value_der)  # pyright: ignore[reportUnknownMemberType]
            value["certs"][0]["hash_algorithm"] = {"algorithm": "sha512"}
            child = _attribute(oid_der, value.dump(force=True))
        out.append(child)
    return _der(0x31, b"".join(sorted(out)))


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("contentType", "contentType is not id-data"),
        ("non-canonical order", "not canonical DER"),
        ("policy hash algorithm", "policy hash algorithm is not SHA-256"),
        ("ESSCertIDv2 hash algorithm", "one SHA-256 ESSCertIDv2"),
    ],
)
def test_binding_refuses_tampered_signed_attributes(harness: Harness, kind: str, message: str) -> None:
    w = str(harness.workdir)
    p12 = harness.ready()
    harness.signer("export-public", p12)
    harness.json("prepare", w)
    original = (harness.workdir / "main.signed_attrs.der").read_bytes()
    tampered = _tampered(original, kind)
    assert tampered != original
    _rewrite(harness, tampered)
    assert message in harness.sign(p12, ok=False)
    assert not (harness.workdir / "main.signature.bin").exists()


def test_binding_refuses_a_foreign_certificate_or_byte_range(harness: Harness) -> None:
    w = str(harness.workdir)
    p12 = harness.ready()
    harness.signer("export-public", p12)
    harness.json("prepare", w)
    prep_path = harness.workdir / "main.prep.json"
    kept = prep_path.read_text()
    prep = json.loads(kept)
    prep["certificate_sha256"] = hashlib.sha256(harness.pki.other_signer.der).hexdigest()
    prep_path.write_text(json.dumps(prep))
    assert "does not name the prepared certificate" in harness.sign(p12, ok=False)
    prep_path.write_text(kept)
    prepared = harness.workdir / "main.prepared.pdf"
    data = prepared.read_bytes()
    at = data.rindex(b"/ByteRange [0 ")
    prepared.write_bytes(data[:at] + b"/ByteRange [1 " + data[at + len(b"/ByteRange [0 ") :])
    assert "ByteRange must cover the whole update" in harness.sign(p12, ok=False)
