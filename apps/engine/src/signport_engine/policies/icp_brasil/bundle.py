# SPDX-License-Identifier: AGPL-3.0-or-later
"""Operator provisioning of the official policy artifacts (ADR-0015, D-05).

No download ever happens: the operator places the files in a directory whose manifest SHA-256 is
pinned in configuration, as for the E5 trust bundle. Layout::

    <dir>/manifest.json  {"format": 1, "bundle_id": "...", "version": "...",
                          "lpa": {"file": "LPA_PAdES.der", "sha256": "<hex>"},
                          "lpa_signature": {"file": "LPA_PAdES.p7s", "sha256": "<hex>"},
                          "policies": [{"file": "PA_PAdES_AD_RB_v1_3.der", "sha256": "<hex>"}],
                          "certificates": [...], "crls": [...], "ocsps": [...]}

``certificates`` are intermediate CA certificates for the LPA signer's path: never trust anchors.
``crls``/``ocsps`` are revocation evidence for that path. Every inconsistency refuses the bundle:
unlisted files, duplicates, size limits, hash mismatches, malformed DER, policy files unknown to
the registry, and disagreement between PA files, registry and LPA. A loaded bundle is NOT
authenticated: ``lpa.authenticate_lpa`` decides that.
"""

import hashlib
import hmac
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from signport_engine.errors import ConfigurationError
from signport_engine.policies.icp_brasil.artifacts import (
    MAX_LPA_BYTES,
    MAX_PA_BYTES,
    ArtifactError,
    Lpa,
    check_lpa_against_registry,
    parse_lpa,
    parse_policy_artifact,
    verify_policy_artifact,
)
from signport_engine.policies.icp_brasil.registry import REGISTRY, SignaturePolicy, by_oid

MANIFEST_NAME = "manifest.json"
MANIFEST_FORMAT = 1
MAX_MANIFEST_BYTES = 256 * 1024
MAX_SIGNATURE_BYTES = 64 * 1024
MAX_CERT_BYTES = 64 * 1024
MAX_CRL_BYTES = 16 * 1024 * 1024
MAX_OCSP_BYTES = 256 * 1024
MAX_ITEMS = 50
_KEYS = frozenset(
    {"format", "bundle_id", "version", "lpa", "lpa_signature", "policies", "certificates", "crls", "ocsps"}
)
_BUNDLE_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(der|p7s|crl|ocsp)$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class PolicyBundle:
    bundle_id: str
    version: str
    manifest_sha256: str
    lpa_der: bytes
    lpa: Lpa
    lpa_signature: bytes
    policies: tuple[tuple[SignaturePolicy, bytes], ...]  # (registry entry, verified PA file)
    certificates: tuple[bytes, ...]
    crls: tuple[bytes, ...]
    ocsps: tuple[bytes, ...]


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ConfigurationError("policy bundle manifest has a duplicate key")
        out[key] = value
    return out


def _read_regular(path: Path, limit: int) -> bytes:
    """A regular file (never a symlink) of bounded size, read once."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise ConfigurationError(f"policy bundle file missing: {path.name}") from None
    if not stat.S_ISREG(st.st_mode):
        raise ConfigurationError(f"policy bundle entry is not a regular file: {path.name}")
    if st.st_size > limit:
        raise ConfigurationError(f"policy bundle file too large: {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise ConfigurationError(f"policy bundle file too large: {path.name}")
    return data


class _Reader:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.names: set[str] = set()

    def file(self, entry: object, limit: int) -> bytes:
        if not isinstance(entry, dict) or set(entry) != {"file", "sha256"}:  # pyright: ignore[reportUnknownArgumentType]
            raise ConfigurationError("policy bundle file entry has unexpected keys")
        item: dict[str, Any] = entry  # pyright: ignore[reportUnknownVariableType]
        name, digest = item["file"], item["sha256"]
        if not isinstance(name, str) or not _FILE.fullmatch(name) or name in self.names:
            raise ConfigurationError("invalid or duplicate policy bundle file name")
        if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
            raise ConfigurationError("invalid policy bundle file hash")
        self.names.add(name)
        data = _read_regular(self.directory / name, limit)
        if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), digest):
            raise ConfigurationError(f"policy bundle file hash mismatch: {name}")
        return data

    def files(self, entries: object, limit: int, *, minimum: int = 0) -> tuple[bytes, ...]:
        if not isinstance(entries, list) or not minimum <= len(entries) <= MAX_ITEMS:  # pyright: ignore[reportUnknownArgumentType]
            raise ConfigurationError("policy bundle list has an invalid number of entries")
        out = tuple(self.file(e, limit) for e in entries)  # pyright: ignore[reportUnknownVariableType]
        if len({hashlib.sha256(d).digest() for d in out}) != len(out):
            raise ConfigurationError("policy bundle lists the same content twice")
        return out


def load_policy_bundle(
    directory: Path,
    *,
    expected_manifest_sha256: str,
    registry: tuple[SignaturePolicy, ...] = REGISTRY,
) -> PolicyBundle:
    if not _SHA256.fullmatch(expected_manifest_sha256):
        raise ConfigurationError("policy bundle manifest hash must be 64 lowercase hex characters")
    directory = Path(directory)
    if not directory.is_absolute():
        raise ConfigurationError("policy bundle directory must be an absolute path")
    if directory.is_symlink() or not directory.is_dir():
        raise ConfigurationError("policy bundle directory is missing or not a directory")
    raw = _read_regular(directory / MANIFEST_NAME, MAX_MANIFEST_BYTES)
    manifest_sha256 = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(manifest_sha256, expected_manifest_sha256):
        raise ConfigurationError("policy bundle manifest does not match the configured hash")
    try:
        doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigurationError("policy bundle manifest is not valid JSON") from None
    if not isinstance(doc, dict) or frozenset(doc) != _KEYS:  # pyright: ignore[reportUnknownArgumentType]
        raise ConfigurationError("policy bundle manifest has unexpected or missing keys")
    manifest: dict[str, Any] = doc  # pyright: ignore[reportUnknownVariableType]
    if type(manifest["format"]) is not int or manifest["format"] != MANIFEST_FORMAT:
        raise ConfigurationError("unsupported policy bundle manifest format")
    bundle_id, version = manifest["bundle_id"], manifest["version"]
    if not isinstance(bundle_id, str) or not _BUNDLE_ID.fullmatch(bundle_id):
        raise ConfigurationError("invalid policy bundle id")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ConfigurationError("invalid policy bundle version")
    reader = _Reader(directory)
    lpa_der = reader.file(manifest["lpa"], MAX_LPA_BYTES)
    lpa_signature = reader.file(manifest["lpa_signature"], MAX_SIGNATURE_BYTES)
    pa_files = reader.files(manifest["policies"], MAX_PA_BYTES, minimum=1)
    certificates = reader.files(manifest["certificates"], MAX_CERT_BYTES)
    crls = reader.files(manifest["crls"], MAX_CRL_BYTES)
    ocsps = reader.files(manifest["ocsps"], MAX_OCSP_BYTES)
    unexpected = {p.name for p in directory.iterdir()} - reader.names - {MANIFEST_NAME}
    if unexpected:
        raise ConfigurationError("policy bundle directory contains files not listed in the manifest")
    try:
        lpa = parse_lpa(lpa_der)
        check_lpa_against_registry(lpa, registry)
        policies: list[tuple[SignaturePolicy, bytes]] = []
        for der in pa_files:
            policy = by_oid(parse_policy_artifact(der).oid, registry)
            if policy is None:
                raise ConfigurationError("policy bundle contains a policy unknown to the registry")
            if any(p.internal_id == policy.internal_id for p, _ in policies):
                raise ConfigurationError("policy bundle contains two files for the same policy")
            verify_policy_artifact(der, policy)
            policies.append((policy, der))
    except ArtifactError as exc:
        raise ConfigurationError(f"policy bundle artifact rejected: {exc}") from None
    return PolicyBundle(
        bundle_id=bundle_id,
        version=version,
        manifest_sha256=manifest_sha256,
        lpa_der=lpa_der,
        lpa=lpa,
        lpa_signature=lpa_signature,
        policies=tuple(policies),
        certificates=certificates,
        crls=crls,
        ocsps=ocsps,
    )
