# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5a: explicit, versioned trust bundles. Every inconsistency refuses to load."""

import dataclasses
import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest
from support.pki import LabPki, make_root
from support.revocation import write_bundle

from signport_engine.errors import ConfigurationError
from signport_engine.validation.trust import TrustStore, load_trust_bundle, load_trust_store_from_env


def _load(directory: Path, digest: str) -> TrustStore:
    return load_trust_bundle(directory, expected_manifest_sha256=digest)


def test_valid_bundle_loads(tmp_path: Path, pki: LabPki) -> None:
    digest = write_bundle(tmp_path / "b", [pki.root])
    store = _load(tmp_path / "b", digest)
    assert (store.bundle_id, store.version, store.manifest_sha256) == (
        "synthetic-test",
        "2026.11.30-1",
        digest,
    )
    assert store.contains(pki.root.der)
    assert not store.contains(pki.intermediate.der)
    assert len(store.roots()) == 1


def test_store_is_immutable_and_never_empty(tmp_path: Path, pki: LabPki) -> None:
    store = _load(tmp_path / "b", write_bundle(tmp_path / "b", [pki.root]))
    with pytest.raises(dataclasses.FrozenInstanceError):
        store.version = "other"  # type: ignore[misc]
    with pytest.raises(ConfigurationError):
        TrustStore("x", "1", "0" * 64, ())


def test_manifest_hash_must_match_configuration(tmp_path: Path, pki: LabPki) -> None:
    write_bundle(tmp_path / "b", [pki.root])
    with pytest.raises(ConfigurationError, match="configured hash"):
        _load(tmp_path / "b", "0" * 64)
    with pytest.raises(ConfigurationError, match="64 lowercase hex"):
        _load(tmp_path / "b", "ABC")


def _rewrite(directory: Path, mutate: Callable[[dict[str, object]], None]) -> str:
    doc = json.loads((directory / "manifest.json").read_text())
    mutate(doc)
    raw = json.dumps(doc).encode()
    (directory / "manifest.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def _first(doc: dict[str, object]) -> dict[str, object]:
    certs = doc["certificates"]
    assert isinstance(certs, list)
    entry = certs[0]
    assert isinstance(entry, dict)
    return entry  # type: ignore[return-value]


def _set(**changes: object) -> Callable[[dict[str, object]], None]:
    def apply(doc: dict[str, object]) -> None:
        doc.update(changes)

    return apply


def _set_first(**changes: object) -> Callable[[dict[str, object]], None]:
    def apply(doc: dict[str, object]) -> None:
        _first(doc).update(changes)

    return apply


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (_set(format=2), "format"),
        (_set(format=True), "format"),
        (_set(bundle_id="Bad Id"), "bundle id"),
        (_set(version="../x"), "version"),
        (_set(certificates=[]), "between 1 and 500"),
        (_set(extra=1), "unexpected or missing keys"),
        (_set_first(sha256="0" * 64), "hash mismatch"),
        (_set_first(file="../root-1.der"), "file name"),
        (_set_first(file="missing.der"), r"file name|missing"),
    ],
)
def test_malformed_manifests_are_refused(
    tmp_path: Path, pki: LabPki, mutate: Callable[[dict[str, object]], None], message: str
) -> None:
    write_bundle(tmp_path / "b", [pki.root])
    digest = _rewrite(tmp_path / "b", mutate)
    with pytest.raises(ConfigurationError, match=message):
        _load(tmp_path / "b", digest)


def test_duplicate_json_keys_are_refused(tmp_path: Path, pki: LabPki) -> None:
    write_bundle(tmp_path / "b", [pki.root])
    raw = (
        (tmp_path / "b" / "manifest.json")
        .read_bytes()
        .replace(b'{"format": 1', b'{"format": 1, "format": 1', 1)
    )
    (tmp_path / "b" / "manifest.json").write_bytes(raw)
    with pytest.raises(ConfigurationError, match="duplicate key"):
        _load(tmp_path / "b", hashlib.sha256(raw).hexdigest())


def test_intermediates_and_end_entities_are_never_anchors(tmp_path: Path, pki: LabPki) -> None:
    for n, cert in enumerate((pki.intermediate, pki.signer)):
        directory = tmp_path / f"b{n}"
        with pytest.raises(ConfigurationError, match=r"self-issued root|CA root"):
            _load(directory, write_bundle(directory, [cert]))


def test_duplicates_unlisted_files_and_symlinks_are_refused(tmp_path: Path, pki: LabPki) -> None:
    dup = tmp_path / "dup"
    with pytest.raises(ConfigurationError, match="twice"):
        _load(dup, write_bundle(dup, [pki.root, pki.root]))
    extra = tmp_path / "extra"
    digest = write_bundle(extra, [pki.root])
    (extra / "stray.der").write_bytes(b"x")
    with pytest.raises(ConfigurationError, match="not listed"):
        _load(extra, digest)
    link = tmp_path / "link"
    digest = write_bundle(link, [pki.root])
    os.replace(link / "root-1.der", tmp_path / "real.der")
    os.symlink(tmp_path / "real.der", link / "root-1.der")
    with pytest.raises(ConfigurationError, match="regular file"):
        _load(link, digest)


def test_relative_directory_and_missing_configuration_are_refused(tmp_path: Path, pki: LabPki) -> None:
    write_bundle(tmp_path / "b", [pki.root])
    with pytest.raises(ConfigurationError, match="absolute"):
        load_trust_bundle(Path("relative"), expected_manifest_sha256="0" * 64)
    with pytest.raises(ConfigurationError, match="required"):
        load_trust_store_from_env({"ENGINE_TRUST_BUNDLE_DIR": str(tmp_path / "b")})


def test_env_loader_loads_the_pinned_bundle(tmp_path: Path) -> None:
    root = make_root("SYNTHETIC SECOND ROOT")
    digest = write_bundle(tmp_path / "b", [root])
    store = load_trust_store_from_env(
        {"ENGINE_TRUST_BUNDLE_DIR": str(tmp_path / "b"), "ENGINE_TRUST_BUNDLE_SHA256": digest}
    )
    assert store.contains(root.der)


def test_self_issued_but_not_self_signed_root_is_refused(tmp_path: Path, pki: LabPki) -> None:
    """Same subject and issuer, but signed by another key: the root's own signature is verified."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from support.pki import NOW, Issued, new_key, synthetic_name

    key, other = new_key(), new_key()
    name = synthetic_name("SELF ISSUED NOT SELF SIGNED")
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - dt.timedelta(days=1))
        .not_valid_after(NOW + dt.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
        .sign(other, hashes.SHA256())
    )
    with pytest.raises(ConfigurationError, match="not self-signed"):
        _load(tmp_path / "b", write_bundle(tmp_path / "b", [Issued(cert, key)]))


def test_loaded_anchor_bytes_are_exactly_the_authenticated_bytes(tmp_path: Path, pki: LabPki) -> None:
    store = _load(tmp_path / "b", write_bundle(tmp_path / "b", [pki.root]))
    on_disk = (tmp_path / "b" / "root-1.der").read_bytes()
    (anchor,) = store.anchors
    assert anchor.der == on_disk == pki.root.der
    assert anchor.sha256 == hashlib.sha256(on_disk).hexdigest()
    assert store.roots()[0].dump() == on_disk
