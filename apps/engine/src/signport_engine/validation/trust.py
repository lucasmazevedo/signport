# SPDX-License-Identifier: AGPL-3.0-or-later
"""Explicit, versioned trust bundles (E5a).

Trust comes only from a bundle directory whose manifest hash is pinned in configuration.
There is no fallback: no operating-system roots, no ``certifi``, no roots sent by clients,
and intermediates are never trust anchors. Any inconsistency refuses to load (fail safe).

Bundle layout::

    <dir>/manifest.json   {"format": 1, "bundle_id": "...", "version": "...",
                           "certificates": [{"file": "root-1.der", "sha256": "<hex>"}]}
    <dir>/root-1.der      DER, self-signed CA root with keyCertSign

Accepting only self-signed CA roots with keyCertSign is a decision of this initial profile,
not a universal PKIX rule (PKIX trust anchors need not be self-signed certificates).
The bytes that are hashed against the manifest are exactly the bytes that are parsed and
kept: each file is read once (no symlinks, bounded size) and never re-read.

The ICP-Brasil bundle is out of scope until E7 (L08: obtained by script with pinned hashes,
never redistributed in Git).
"""

import hashlib
import hmac
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding

from signport_engine.errors import ConfigurationError

MANIFEST_NAME = "manifest.json"
MANIFEST_FORMAT = 1
MAX_MANIFEST_BYTES = 256 * 1024
MAX_CERT_BYTES = 64 * 1024
MAX_ROOTS = 500
_BUNDLE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.der$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class TrustAnchor:
    sha256: str
    der: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class TrustStore:
    """Immutable, never empty. ``version`` becomes ``ValidationReport.trust_bundle_version``."""

    bundle_id: str
    version: str
    manifest_sha256: str
    anchors: tuple[TrustAnchor, ...]

    def __post_init__(self) -> None:
        if not self.anchors:
            raise ConfigurationError("a trust store must contain at least one root")

    def roots(self) -> list[asn1_x509.Certificate]:
        return [asn1_x509.Certificate.load(a.der) for a in self.anchors]

    def contains(self, der: bytes) -> bool:
        digest = hashlib.sha256(der).hexdigest()
        return any(hmac.compare_digest(a.sha256, digest) for a in self.anchors)


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ConfigurationError("trust bundle manifest has a duplicate key")
        out[key] = value
    return out


def _read_regular(path: Path, limit: int) -> bytes:
    """Read a regular file (never a symlink) of bounded size."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise ConfigurationError(f"trust bundle file missing: {path.name}") from None
    if not stat.S_ISREG(st.st_mode):
        raise ConfigurationError(f"trust bundle entry is not a regular file: {path.name}")
    if st.st_size > limit:
        raise ConfigurationError(f"trust bundle file too large: {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ConfigurationError(f"trust bundle file too large: {path.name}")
    return data


def _check_root(der: bytes, name: str) -> None:
    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        raise ConfigurationError(f"trust bundle certificate is not valid DER: {name}") from None
    if cert.public_bytes(Encoding.DER) != der:
        raise ConfigurationError(f"trust bundle certificate is not canonical DER: {name}")
    if cert.subject != cert.issuer:
        raise ConfigurationError(f"trust bundle entry is not a self-issued root: {name}")
    try:
        cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature):
        raise ConfigurationError(f"trust bundle root is not self-signed: {name}") from None
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        raise ConfigurationError(f"trust bundle root lacks basicConstraints/keyUsage: {name}") from None
    if not bc.ca or not ku.key_cert_sign:
        raise ConfigurationError(f"trust bundle entry is not a CA root with keyCertSign: {name}")


def load_trust_bundle(directory: Path, *, expected_manifest_sha256: str) -> TrustStore:
    """Load and verify a bundle. Every inconsistency raises ConfigurationError."""
    if not _SHA256.fullmatch(expected_manifest_sha256):
        raise ConfigurationError("trust bundle manifest hash must be 64 lowercase hex characters")
    directory = Path(directory)
    if not directory.is_absolute():
        raise ConfigurationError("trust bundle directory must be an absolute path")
    if directory.is_symlink() or not directory.is_dir():
        raise ConfigurationError("trust bundle directory is missing or not a directory")
    raw = _read_regular(directory / MANIFEST_NAME, MAX_MANIFEST_BYTES)
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(manifest_sha256, expected_manifest_sha256):
        raise ConfigurationError("trust bundle manifest does not match the configured hash")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigurationError("trust bundle manifest is not valid JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"format", "bundle_id", "version", "certificates"}:
        raise ConfigurationError("trust bundle manifest has unexpected or missing keys")
    manifest: dict[str, Any] = doc
    if type(manifest["format"]) is not int or manifest["format"] != MANIFEST_FORMAT:
        raise ConfigurationError("unsupported trust bundle manifest format")
    bundle_id, version, entries = manifest["bundle_id"], manifest["version"], manifest["certificates"]
    if not isinstance(bundle_id, str) or not _BUNDLE_ID.fullmatch(bundle_id):
        raise ConfigurationError("invalid trust bundle id")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ConfigurationError("invalid trust bundle version")
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ROOTS:
        raise ConfigurationError("trust bundle must list between 1 and 500 certificates")
    anchors: list[TrustAnchor] = []
    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"file", "sha256"}:
            raise ConfigurationError("trust bundle certificate entry has unexpected keys")
        item: dict[str, Any] = entry
        name, digest = item["file"], item["sha256"]
        if not isinstance(name, str) or not _FILE.fullmatch(name) or name in names:
            raise ConfigurationError("invalid or duplicate trust bundle file name")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ConfigurationError("invalid trust bundle certificate hash")
        names.add(name)
        der = _read_regular(directory / name, MAX_CERT_BYTES)
        if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), digest):
            raise ConfigurationError(f"trust bundle certificate hash mismatch: {name}")
        _check_root(der, name)
        if any(a.sha256 == digest for a in anchors):
            raise ConfigurationError("trust bundle lists the same certificate twice")
        anchors.append(TrustAnchor(digest, der))
    unexpected = {p.name for p in directory.iterdir()} - names - {MANIFEST_NAME}
    if unexpected:
        raise ConfigurationError("trust bundle directory contains files not listed in the manifest")
    return TrustStore(bundle_id, version, manifest_sha256, tuple(anchors))


def load_trust_store_from_env(env: Mapping[str, str]) -> TrustStore:
    """``ENGINE_TRUST_BUNDLE_DIR`` + ``ENGINE_TRUST_BUNDLE_SHA256`` are both mandatory."""
    directory = env.get("ENGINE_TRUST_BUNDLE_DIR", "")
    digest = env.get("ENGINE_TRUST_BUNDLE_SHA256", "")
    if not directory or not digest:
        raise ConfigurationError("ENGINE_TRUST_BUNDLE_DIR and ENGINE_TRUST_BUNDLE_SHA256 are required")
    return load_trust_bundle(Path(directory), expected_manifest_sha256=digest)
