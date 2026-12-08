# SPDX-License-Identifier: AGPL-3.0-or-later
"""External signer for the E8 interoperability harness (development only, never shipped).

Runs in its OWN process and deliberately imports nothing from ``signport_engine``: the private
key and its password never reach the Engine. Two commands:

- ``export-public``: opens the operator's PKCS#12 (A1) and writes ONLY its public certificates
  (signer and chain, DER) to ``<workdir>/public``; the key object is dropped unused.
- ``sign``: never a generic digest signer. Before asking for the password it re-derives the
  digest it will sign from public material written by process A, without trusting
  ``<name>.prep.json``: input document -> prepared PDF (incremental: starts with the document
  bytes; ByteRange covers everything but a zero placeholder) -> ``messageDigest`` -> the exact
  DER signed attributes (the four AD-RB attributes; ``signingCertificateV2`` names the prepared
  certificate) -> SHA-256 = the digest. It shows the document, its SHA-256 computed here, the
  preparation and the policy OID, requires a typed confirmation, checks that the PKCS#12
  certificate is the bound certificate, and writes only the raw RSA PKCS#1 v1.5 signature over
  the PRE-COMPUTED digest (``Prehashed``: no second hash).

Backends: ``--pkcs12`` (an A1 file opened in this process) or ``--keychain-cn`` (macOS: an identity
already installed in the keychain, used through ``<workdir>/keychain_signer``, compiled from
``keychain_signer.swift``; the private key never leaves the keychain and is never exported; the
digest goes to ``SecKeyCreateSignature`` with ``rsaSignatureDigestPKCS1v15SHA256``, no second
hash). Both backends run the same binding checks and the same typed confirmation.

Limits (E8-REV-02): a development tool for a controlled local environment. It is not a security
boundary against malicious processes running under the same UID, implements no authenticated
remote authorization, does not replace P1.5 or the P2 Desktop and is not a production signer.

The password is read interactively without echo (``getpass`` on a terminal), never from argv,
the environment or a file. ``--password-stdin`` (no confirmation prompt) is accepted only when
``SIGNPORT_INTEROP_SYNTHETIC=1``: the synthetic automated tests. The key is never exported (no
PEM, no copy of the PKCS#12); core dumps are disabled; Python cannot guarantee zeroing memory, so
the process exits right after its single operation.

    uv run --project apps/engine python -I tools/engine-research/interop/external_signer.py \\
        export-public /abs/private/workdir --pkcs12 /abs/path/cert.pfx
    uv run --project apps/engine python -I tools/engine-research/interop/external_signer.py \\
        sign /abs/private/workdir --pkcs12 /abs/path/cert.pfx [--name main]
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import warnings
from pathlib import Path
from typing import Any

from asn1crypto import cms, core, tsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12

MARKER = ".signport-interop"
MARKER_TEXT = b"SignPort E8 interop workdir; delete with the cleanup command\n"
MAX_PKCS12_BYTES = 256 * 1024
NAME = re.compile(r"[a-z0-9-]{1,32}")
SYNTHETIC = "SIGNPORT_INTEROP_SYNTHETIC"
MANDATED_ATTRIBUTES = {
    "1.2.840.113549.1.9.3",  # contentType
    "1.2.840.113549.1.9.4",  # messageDigest
    "1.2.840.113549.1.9.16.2.47",  # signingCertificateV2
    "1.2.840.113549.1.9.16.2.15",  # sigPolicyId
}
ID_DATA = "1.2.840.113549.1.7.1"
SHA256 = "2.16.840.1.101.3.4.2.1"
_BYTE_RANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


class Refused(Exception):
    pass


def _disable_core_dumps() -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):  # pragma: no cover - platform without rlimits
        pass


def _write_private(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def check_workdir(path: Path) -> Path:
    """The harness rules: absolute, not a symlink, owned by this user, 0700, exact marker."""
    if not path.is_absolute() or path.is_symlink() or not path.is_dir():
        raise Refused("workdir must be an absolute, real directory")
    st = path.stat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o077:
        raise Refused("workdir must be owned by the current user and not accessible to others (0700)")
    marker = path / MARKER
    if marker.is_symlink() or not marker.is_file() or marker.read_bytes() != MARKER_TEXT:
        raise Refused("workdir is not an initialized interop directory")
    return path


def _password(from_stdin: bool) -> bytes:
    if from_stdin:
        if os.environ.get(SYNTHETIC) != "1":
            raise Refused("--password-stdin is reserved for the synthetic tests")
        return sys.stdin.buffer.readline().rstrip(b"\r\n")
    if not sys.stdin.isatty():
        raise Refused("run from an interactive terminal: the password is read without echo")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)  # never fall back to echoing
        try:
            return getpass.getpass("PKCS#12 password (not echoed): ").encode("utf-8")
        except getpass.GetPassWarning:
            raise Refused("the terminal cannot disable echo; password not read") from None


def looks_like_icp_brasil(certificates: list[Any]) -> bool:
    """Synthetic mode guard: a certificate naming the ICP-Brasil organization or carrying an
    ICP-Brasil certificate policy (arc 2.16.76.1) is never treated as a test fixture."""
    for cert in certificates:
        for name in (cert.subject, cert.issuer):
            if any(
                a.value == "ICP-Brasil" for a in name.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
            ):
                return True
        try:
            policies = cert.extensions.get_extension_for_class(x509.CertificatePolicies).value
        except x509.ExtensionNotFound:
            continue
        except ValueError:
            return True  # unreadable: never presume synthetic
        if any(p.policy_identifier.dotted_string.startswith("2.16.76.1.") for p in policies):
            return True
    return False


def _open_pkcs12(pkcs12_path: Path, password_stdin: bool) -> tuple[Any, Any, list[Any]]:
    if not pkcs12_path.is_absolute() or not pkcs12_path.is_file():
        raise Refused("--pkcs12 must be an absolute path to an existing file")
    if pkcs12_path.stat().st_size > MAX_PKCS12_BYTES:
        raise Refused("PKCS#12 file too large")
    data = pkcs12_path.read_bytes()
    password = _password(password_stdin)
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(data, password)
    except ValueError:
        raise Refused("PKCS#12 could not be opened (wrong password or invalid file)") from None
    finally:
        del password
    if key is None or cert is None:
        raise Refused("PKCS#12 has no private key or no certificate")
    if password_stdin and looks_like_icp_brasil([cert, *extra]):
        del key
        raise Refused("synthetic mode refuses an ICP-Brasil certificate: use the interactive mode")
    return key, cert, list(extra)


def _backend(pkcs12_path: Path | None, keychain_cn: str | None, password_stdin: bool) -> None:
    """E8-REV-01: checked before any helper call or key access. The Keychain backend always
    needs an interactive terminal and the typed confirmation: --password-stdin (which skips the
    confirmation in the synthetic PKCS#12 tests) is refused with it, synthetic mode or not."""
    if (pkcs12_path is None) == (keychain_cn is None):
        raise Refused("choose exactly one backend: --pkcs12 or --keychain-cn")
    if keychain_cn is not None and password_stdin:
        raise Refused("--password-stdin is never accepted with --keychain-cn")


def export_public(
    workdir: Path, pkcs12_path: Path | None, *, password_stdin: bool = False, keychain_cn: str | None = None
) -> dict[str, object]:
    _backend(pkcs12_path, keychain_cn, password_stdin)
    workdir = check_workdir(workdir)
    if keychain_cn is not None:
        public = workdir / "public"
        public.mkdir(mode=0o700, exist_ok=True)
        for old in public.glob("*.der"):
            old.unlink()
        _keychain_export(workdir, keychain_cn, public / "signer.der")
        signer_der = _regular(public / "signer.der")
        x509.load_der_x509_certificate(signer_der)  # must be a certificate
        # The keychain holds no chain for this purpose: supply it to diagnose with --chain.
        return {
            "certificate_sha256_prefix": hashlib.sha256(signer_der).hexdigest()[:16],
            "chain_certificates": 0,
        }
    assert pkcs12_path is not None  # noqa: S101
    key, cert, extra = _open_pkcs12(pkcs12_path, password_stdin)
    del key  # only the public certificates leave this process
    public = workdir / "public"
    public.mkdir(mode=0o700, exist_ok=True)
    for old in public.glob("*.der"):
        old.unlink()
    signer_der = cert.public_bytes(Encoding.DER)
    _write_private(public / "signer.der", signer_der)
    for i, c in enumerate(extra):
        _write_private(public / f"chain_{i}.der", c.public_bytes(Encoding.DER))
    return {
        "certificate_sha256_prefix": hashlib.sha256(signer_der).hexdigest()[:16],
        "chain_certificates": len(extra),
    }


def _regular(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise Refused(f"{path.name} must be a regular file in the workdir")
    return path.read_bytes()


def bind(workdir: Path, name: str) -> dict[str, Any]:
    """Re-derive the digest from the document instead of trusting the preparation file."""
    prep = json.loads(_regular(workdir / f"{name}.prep.json"))
    digest = base64.b64decode(prep["signed_attributes_digest_b64"], validate=True)
    if len(digest) != 32:
        raise Refused("the prepared digest is not a SHA-256 value")
    input_name = prep["input"]
    if not isinstance(input_name, str) or "/" in input_name or input_name.startswith("."):
        raise Refused("the preparation names no document inside the workdir")
    document = _regular(workdir / input_name)
    prepared = _regular(workdir / f"{name}.prepared.pdf")
    attrs_der = _regular(workdir / f"{name}.signed_attrs.der")
    if hashlib.sha256(attrs_der).digest() != digest:
        raise Refused("the digest is not SHA-256 of the prepared signed attributes")
    if not prepared.startswith(document) or len(prepared) <= len(document):
        raise Refused("the prepared PDF is not an incremental update of the document")
    ranges = list(_BYTE_RANGE.finditer(prepared[len(document) :]))
    if len(ranges) != 1:
        raise Refused("the prepared update must carry exactly one ByteRange")
    a, b, c, d = (int(x) for x in ranges[0].groups())
    gap = prepared[a + b : c]
    if a != 0 or c + d != len(prepared) or not re.fullmatch(rb"<0+>", gap) or a + b < len(document):
        raise Refused("the ByteRange must cover the whole update except a zero placeholder")
    try:
        attrs = cms.CMSAttributes.load(attrs_der, strict=True)
        values = {x["type"].dotted: x["values"] for x in attrs}
        if len(attrs) != 4 or set(values) != MANDATED_ATTRIBUTES or any(len(v) != 1 for v in values.values()):
            raise Refused("the signed attributes are not exactly the four AD-RB attributes")
        if attrs.dump(force=True) != attrs_der:
            raise Refused("the signed attributes are not canonical DER")
        content_type = core.ObjectIdentifier.load(
            values["1.2.840.113549.1.9.3"][0].dump(), strict=True
        ).dotted
        if content_type != ID_DATA:
            raise Refused("contentType is not id-data")
        message_digest = values["1.2.840.113549.1.9.4"][0].native
        # explicit types: without pyHanko loaded, asn1crypto leaves these OIDs as Any
        scv2 = tsp.SigningCertificateV2.load(values["1.2.840.113549.1.9.16.2.47"][0].dump(), strict=True)
        certs = scv2["certs"]
        spid = core.Sequence.load(values["1.2.840.113549.1.9.16.2.15"][0].dump(), strict=True)
        policy_oid = core.ObjectIdentifier.load(spid[0].dump(), strict=True).dotted
        policy_hash = core.Sequence.load(spid[1].dump(), strict=True)
        policy_hash_alg = core.Sequence.load(policy_hash[0].dump(), strict=True)
        if (
            len(policy_hash_alg) != 1
            or core.ObjectIdentifier.load(policy_hash_alg[0].dump()).dotted != SHA256
        ):
            raise Refused("the policy hash algorithm is not SHA-256 without parameters")
        policy_hash_value = core.OctetString.load(policy_hash[1].dump(), strict=True).native
        if len(certs) != 1 or certs[0]["hash_algorithm"]["algorithm"].dotted != SHA256:
            raise Refused("signingCertificateV2 must carry one SHA-256 ESSCertIDv2")
        cert_hash = certs[0]["cert_hash"].native
    except (ValueError, KeyError, TypeError) as exc:
        raise Refused("the signed attributes are malformed") from exc
    if message_digest != hashlib.sha256(prepared[a : a + b] + prepared[c : c + d]).digest():
        raise Refused("messageDigest does not cover the prepared document")
    if cert_hash.hex() != prep["certificate_sha256"]:
        raise Refused("signingCertificateV2 does not name the prepared certificate")
    pa_oid, pa_hash = pa_internal_hash(_regular(workdir / "bundles" / "policies" / "PA_PAdES_AD_RB_v1_3.der"))
    if policy_oid != pa_oid or policy_hash_value != pa_hash:
        raise Refused("sigPolicyId does not carry the OID and internal hash of the provisioned PA")
    return {
        "digest": digest,
        "preparation_id": prep["preparation_id"],
        "document": input_name,
        "document_sha256": hashlib.sha256(document).hexdigest(),
        "policy_oid": policy_oid,
        "certificate_sha256": prep["certificate_sha256"],
    }


def pa_internal_hash(pa: bytes) -> tuple[str, bytes]:
    """(policy OID, SHA-256 over signPolicyHashAlg || signPolicyInfo): DOC-ICP-15.03 Table A.1 note 2."""
    top = core.Sequence.load(pa, strict=True)
    alg, info = top[0].dump(), top[1].dump()
    oid = core.ObjectIdentifier.load(core.Sequence.load(info)[0].dump(), strict=True).dotted
    return oid, hashlib.sha256(alg + info).digest()


def _helper(workdir: Path) -> Path:
    helper = workdir / "keychain_signer"
    if helper.is_symlink() or not helper.is_file():
        raise Refused("compile keychain_signer.swift into the workdir first")
    st = helper.stat()
    if st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise Refused("the keychain helper must be owned by this user and not writable by others")
    return helper


def _keychain_export(workdir: Path, cn: str, out: Path) -> None:
    r = subprocess.run(  # noqa: S603 - fixed argv, helper checked by _helper
        [str(_helper(workdir)), "export-certificate", "--cn", cn, "--out", str(out)],
        capture_output=True,
        timeout=120,
        check=False,
    )
    if r.returncode != 0:
        raise Refused(
            "keychain: " + r.stderr.decode(errors="replace").strip().removeprefix("refused: ")[:200]
        )


def _keychain_sign(workdir: Path, cn: str, certificate_sha256: str, digest: bytes) -> bytes:
    r = subprocess.run(  # noqa: S603 - fixed argv, helper checked by _helper
        [str(_helper(workdir)), "sign", "--cn", cn, "--certificate-sha256", certificate_sha256],
        input=digest,
        capture_output=True,
        timeout=300,  # the native dialog may wait for the user
        check=False,
    )
    if r.returncode != 0:
        raise Refused(
            "keychain: " + r.stderr.decode(errors="replace").strip().removeprefix("refused: ")[:200]
        )
    return r.stdout


def sign(
    workdir: Path,
    pkcs12_path: Path | None,
    name: str,
    *,
    password_stdin: bool = False,
    keychain_cn: str | None = None,
) -> str:
    _backend(pkcs12_path, keychain_cn, password_stdin)
    if keychain_cn is not None and not sys.stdin.isatty():
        raise Refused("Keychain signing requires an interactive terminal (typed SIGN confirmation)")
    if not NAME.fullmatch(name):
        raise Refused("--name must match [a-z0-9-]{1,32}")
    workdir = check_workdir(workdir)
    bound = bind(workdir, name)  # before any password: refuses a digest not derived from the document
    digest = bound["digest"]
    if not password_stdin:  # always the case with the Keychain backend (see _backend)
        # Consent complements (never replaces) the binding checked above.
        print(
            f"About to sign with the {'keychain' if keychain_cn else 'PKCS#12'} key "
            "(digest re-derived from the document):\n"
            f"  workdir             {workdir}\n"
            f"  preparation_id      {bound['preparation_id']}\n"
            f"  document            {bound['document']}\n"
            f"  document SHA-256    {bound['document_sha256']}  (computed here)\n"
            f"  signature policy    {bound['policy_oid']} (internal PA hash matches the bundle)\n"
            f"  certificate SHA-256 {bound['certificate_sha256'][:16]}...\n"
            f"  digest (first 16)   {digest.hex()[:16]}\n"
            "Type SIGN to continue: ",
            end="",
            file=sys.stderr,
            flush=True,
        )
        if sys.stdin.readline().strip() != "SIGN":
            raise Refused("not confirmed")
    if keychain_cn is not None:
        signer_der = _regular(workdir / "public" / "signer.der")
        if hashlib.sha256(signer_der).hexdigest() != bound["certificate_sha256"]:
            raise Refused("the exported certificate is not the certificate the Engine prepared for")
        signature = _keychain_sign(workdir, keychain_cn, bound["certificate_sha256"], digest)
        public = x509.load_der_x509_certificate(signer_der).public_key()
        if (
            not isinstance(public, rsa.RSAPublicKey)
            or public.key_size < 2048
            or len(signature) != public.key_size // 8
        ):
            raise Refused("only RSA keys of at least 2048 bits are supported")
        try:  # the keychain signed exactly this digest, once (no second hash)
            public.verify(signature, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        except InvalidSignature:
            raise Refused("signature self-check failed") from None
        _write_private(workdir / f"{name}.signature.bin", signature)
        return hashlib.sha256(signature).hexdigest()
    assert pkcs12_path is not None  # noqa: S101
    key, cert, _ = _open_pkcs12(pkcs12_path, password_stdin)
    try:
        if hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest() != bound["certificate_sha256"]:
            raise Refused("PKCS#12 certificate is not the certificate the Engine prepared for")
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
            raise Refused("only RSA keys of at least 2048 bits are supported")
        signature = key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        try:  # self-check with the public key only
            cert.public_key().verify(signature, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        except InvalidSignature:
            raise Refused("signature self-check failed") from None
    finally:
        del key
    _write_private(workdir / f"{name}.signature.bin", signature)
    return hashlib.sha256(signature).hexdigest()


def main(argv: list[str] | None = None) -> int:
    _disable_core_dumps()
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="E8 external signer (key stays in this process)")
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("export-public", "sign"):
        p = sub.add_parser(command)
        p.add_argument("workdir", type=Path)
        backend = p.add_mutually_exclusive_group(required=True)
        backend.add_argument("--pkcs12", type=Path)
        backend.add_argument("--keychain-cn", help="macOS: exact CN of an installed identity (never printed)")
        p.add_argument("--password-stdin", action="store_true", help=f"synthetic tests only ({SYNTHETIC}=1)")
        if command == "sign":
            p.add_argument("--name", default="main")
    args = parser.parse_args(argv)
    try:
        if args.command == "export-public":
            result = export_public(
                args.workdir, args.pkcs12, password_stdin=args.password_stdin, keychain_cn=args.keychain_cn
            )
        else:
            result = {
                "signature_sha256": sign(
                    args.workdir,
                    args.pkcs12,
                    args.name,
                    password_stdin=args.password_stdin,
                    keychain_cn=args.keychain_cn,
                )
            }
    except (Refused, OSError, KeyError, ValueError) as exc:
        # Refused texts are fixed; other exception messages are not shown (they may hold paths).
        print(f"refused: {exc if isinstance(exc, Refused) else type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
