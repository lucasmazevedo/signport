# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator provisioning of the ``icp-brasil`` trust bundle (E7c.1, D-09; SPEC §23 L08).

Run explicitly by the operator, never by the Engine::

    uv run python -m signport_engine.policies.icp_brasil.trust_bundle \\
        --out /abs/path/trust-icp-brasil --version 2026.12 ac-raiz-v5.crt ac-raiz-v12.crt

- **No download.** The operator obtains the AC Raiz certificates from the official ITI channel
  (E7a note §2: the v5 and v12 certificates of the AC-Raiz repository are byte-identical to the
  anchors embedded in PA AD-RB 1.3) and passes the files. Nothing here opens a socket.
- **Pinned.** Every file must be, byte for byte (DER after an optional PEM armour), a root whose
  SHA-256 is pinned in the build (``current_basis()``: the anchors of the registry entries this
  build generates or validates, and the LPA signer anchors). Anything else is refused: no
  intermediate, no other root, no substitution by configuration.
- **Complete and deterministic.** Exactly the pinned set, in hash order, fixed file names and a
  canonical manifest (E5 format 1), so the same inputs always give the same manifest hash.
- **Separate from policy authorization.** The bundle is the E5 trust store; which of its anchors
  a policy accepts stays the policy's own list (``SignaturePolicy.trust_anchors``), checked by the
  evaluator on the path the library validated.

The official files are never committed to Git (L08); tests use the synthetic PKI.
"""

import argparse
import hashlib
import json
import os
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from signport_engine.errors import ConfigurationError
from signport_engine.policies.icp_brasil.basis import current_basis
from signport_engine.policies.icp_brasil.registry import Support
from signport_engine.validation.trust import MANIFEST_NAME, MAX_CERT_BYTES, load_trust_bundle

BUNDLE_ID = "icp-brasil"


def pinned_anchors() -> frozenset[str]:
    """Anchors this build may need: policies it generates or validates, and the LPA signer."""
    basis = current_basis()
    anchors = {
        a
        for p in basis.registry
        if p.support & {Support.GENERATION, Support.VALIDATION}
        for a in p.trust_anchors
    }
    return frozenset(anchors | set(basis.lpa_signer_anchors))


def _der(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) > 4 * MAX_CERT_BYTES:
        raise ConfigurationError(f"certificate file too large: {path.name}")
    try:
        cert = (
            x509.load_pem_x509_certificate(data)
            if data.lstrip().startswith(b"-----BEGIN")
            else x509.load_der_x509_certificate(data)
        )
    except ValueError:
        raise ConfigurationError(f"not an X.509 certificate: {path.name}") from None
    return cert.public_bytes(Encoding.DER)


def _write_synced(path: Path, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def build_trust_bundle(sources: Sequence[Path], out: Path, *, version: str) -> str:
    """Write the bundle to ``out`` (absolute, must not exist) and return the manifest SHA-256
    to pin in ``ENGINE_TRUST_BUNDLE_SHA256``. Raises ``ConfigurationError``; writes nothing then."""
    if not out.is_absolute():
        raise ConfigurationError("the output directory must be an absolute path")
    if out.exists() or out.is_symlink():
        raise ConfigurationError("the output directory already exists")
    pinned = pinned_anchors()
    found: dict[str, bytes] = {}
    for source in sources:
        der = _der(source)
        digest = hashlib.sha256(der).hexdigest()
        if digest not in pinned:
            raise ConfigurationError(f"certificate is not a pinned ICP-Brasil anchor: {source.name}")
        if digest in found:
            raise ConfigurationError(f"certificate given twice: {source.name}")
        found[digest] = der
    missing = pinned - set(found)
    if missing:
        raise ConfigurationError(f"{len(missing)} pinned anchor(s) missing")
    entries = [{"file": f"{BUNDLE_ID}-{d[:16]}.der", "sha256": d} for d in sorted(found)]
    manifest = {"format": 1, "bundle_id": BUNDLE_ID, "version": version, "certificates": entries}
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")
    try:
        out.mkdir(mode=0o700)  # exclusive reservation: fails if anything appears at ``out``
    except OSError:
        raise ConfigurationError("the output directory already exists or cannot be created") from None
    staging = Path(tempfile.mkdtemp(prefix=".icp-trust-", dir=out.parent))
    try:
        for name, data in [*((e["file"], found[e["sha256"]]) for e in entries), (MANIFEST_NAME, raw)]:
            _write_synced(staging / name, data)
        _fsync_directory(staging)
        digest = hashlib.sha256(raw).hexdigest()
        load_trust_bundle(staging, expected_manifest_sha256=digest)  # the Engine's own loader
        os.rename(staging, out)  # replaces only our empty reservation (non-empty: OSError)
        _fsync_directory(out.parent)
    except BaseException:
        for child in staging.iterdir() if staging.is_dir() else ():
            child.unlink()
        if staging.is_dir():
            staging.rmdir()
        if out.is_dir() and not out.is_symlink() and not any(out.iterdir()):
            out.rmdir()
        raise
    return digest


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--version", required=True)
    parser.add_argument("certificates", nargs="+", type=Path)
    args = parser.parse_args(argv)
    try:
        digest = build_trust_bundle(args.certificates, args.out, version=args.version)
    except ConfigurationError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    print(digest)
    return 0


if __name__ == "__main__":  # pragma: no cover - operator entry point
    raise SystemExit(main())
