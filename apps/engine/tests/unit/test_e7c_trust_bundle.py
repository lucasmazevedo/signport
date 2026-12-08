# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7c.1 operator trust-bundle builder: pinned, complete, deterministic, offline. Synthetic roots."""

import ast
import dataclasses
import hashlib
import json
import os
import stat
from collections.abc import Sequence
from pathlib import Path

import pytest
from support.icp_policy import synthetic_pa
from support.normative import PERIOD, POLICY_OID, synthetic_basis
from support.pki import Issued, LabPki, make_root

from signport_engine.errors import ConfigurationError
from signport_engine.policies.icp_brasil import basis as basis_mod
from signport_engine.policies.icp_brasil import trust_bundle as tb
from signport_engine.policies.icp_brasil.trust_bundle import build_trust_bundle, main, pinned_anchors
from signport_engine.validation.trust import MANIFEST_NAME, MAX_CERT_BYTES, load_trust_bundle


def _sha(root: Issued) -> str:
    return hashlib.sha256(root.der).hexdigest()


@pytest.fixture(scope="module")
def roots() -> tuple[Issued, Issued, Issued]:
    return make_root("SYNTHETIC ROOT A"), make_root("SYNTHETIC ROOT B"), make_root("SYNTHETIC ROOT C")


@pytest.fixture
def pinned(monkeypatch: pytest.MonkeyPatch, roots: tuple[Issued, Issued, Issued]) -> tuple[Issued, Issued]:
    """The build pins roots A and B (registry anchors and LPA signer anchors)."""
    a, b, _ = roots
    pa = synthetic_pa(POLICY_OID, PERIOD)
    monkeypatch.setattr(basis_mod, "_ACTIVE", synthetic_basis(pa, (_sha(a), _sha(b))))
    return a, b


def _write(directory: Path, *files: tuple[str, bytes]) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, data in files:
        path = directory / name
        path.write_bytes(data)
        paths.append(path)
    return paths


def _der_sources(directory: Path, *issued: Issued) -> list[Path]:
    return _write(directory, *((f"root-{n}.crt", i.der) for n, i in enumerate(issued)))


def _entries(directory: Path) -> set[str]:
    return {p.name for p in directory.iterdir()}


def test_pinned_set_is_the_policy_anchors_plus_the_lpa_signer_anchors(
    monkeypatch: pytest.MonkeyPatch, roots: tuple[Issued, Issued, Issued]
) -> None:
    a, b, c = roots
    basis = synthetic_basis(synthetic_pa(POLICY_OID, PERIOD), (_sha(a),))
    monkeypatch.setattr(
        basis_mod, "_ACTIVE", dataclasses.replace(basis, lpa_signer_anchors=(_sha(b), _sha(c)))
    )
    assert pinned_anchors() == {_sha(a), _sha(b), _sha(c)}


def test_recognized_only_entries_do_not_add_anchors(pinned: tuple[Issued, Issued]) -> None:
    a, b = pinned
    assert pinned_anchors() == {_sha(a), _sha(b)}  # the official 1.0-1.2 anchors are not pinned


def test_success_returns_the_manifest_hash_the_engine_loader_accepts(
    tmp_path: Path, pinned: tuple[Issued, Issued]
) -> None:
    a, b = pinned
    out = tmp_path / "out" / "trust"
    out.parent.mkdir()
    sources = _der_sources(tmp_path / "src", a, b)
    digest = build_trust_bundle(sources, out, version="2026.12")
    manifest = (out / MANIFEST_NAME).read_bytes()
    assert digest == hashlib.sha256(manifest).hexdigest()
    store = load_trust_bundle(out, expected_manifest_sha256=digest)
    assert (store.bundle_id, store.version, store.manifest_sha256) == ("icp-brasil", "2026.12", digest)
    assert store.contains(a.der)
    assert store.contains(b.der)
    assert len(store.roots()) == 2
    doc = json.loads(manifest)
    assert [e["sha256"] for e in doc["certificates"]] == sorted([_sha(a), _sha(b)])
    assert _entries(out) == {MANIFEST_NAME, *(e["file"] for e in doc["certificates"])}
    assert all(stat.S_IMODE(os.stat(out / name).st_mode) == 0o600 for name in _entries(out))
    assert _entries(out.parent) == {"trust"}  # no staging left behind


def test_the_bundle_is_deterministic_regardless_of_input_order_and_encoding(
    tmp_path: Path, pinned: tuple[Issued, Issued]
) -> None:
    a, b = pinned
    first = _der_sources(tmp_path / "s1", a, b)
    second = _write(tmp_path / "s2", ("z.pem", b.pem), ("a.der", a.der))
    d1 = build_trust_bundle(first, tmp_path / "o1", version="v1")
    d2 = build_trust_bundle(list(reversed(first)), tmp_path / "o2", version="v1")
    d3 = build_trust_bundle(second, tmp_path / "o3", version="v1")
    assert d1 == d2 == d3
    for name in _entries(tmp_path / "o1"):
        assert (tmp_path / "o1" / name).read_bytes() == (tmp_path / "o2" / name).read_bytes()
        assert (tmp_path / "o1" / name).read_bytes() == (tmp_path / "o3" / name).read_bytes()
    assert build_trust_bundle(first, tmp_path / "o4", version="v2") != d1  # the version is in the manifest


def test_pem_input_is_accepted_with_leading_whitespace(tmp_path: Path, pinned: tuple[Issued, Issued]) -> None:
    a, b = pinned
    sources = _write(tmp_path / "src", ("a.pem", b"\n  " + a.pem), ("b.crt", b.pem))
    digest = build_trust_bundle(sources, tmp_path / "out", version="1")
    assert load_trust_bundle(tmp_path / "out", expected_manifest_sha256=digest).contains(a.der)


def _refuses(sources: Sequence[Path], out: Path, match: str) -> None:
    with pytest.raises(ConfigurationError, match=match):
        build_trust_bundle(sources, out, version="1")
    assert not out.exists()
    assert not out.is_symlink()
    assert not [p for p in out.parent.iterdir() if p.name.startswith(".icp-trust-")]


def test_an_intermediate_is_refused_not_promoted(
    tmp_path: Path, pinned: tuple[Issued, Issued], pki: LabPki
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b, pki.intermediate)
    _refuses(sources, tmp_path / "out", "not a pinned")
    _refuses(_der_sources(tmp_path / "src2", pki.intermediate), tmp_path / "out", "not a pinned")


def test_an_unpinned_root_is_refused(
    tmp_path: Path, pinned: tuple[Issued, Issued], roots: tuple[Issued, Issued, Issued]
) -> None:
    a, b = pinned
    _refuses(_der_sources(tmp_path / "src", a, b, roots[2]), tmp_path / "out", "not a pinned")
    _refuses(_der_sources(tmp_path / "src2", roots[2]), tmp_path / "out", "not a pinned")


def test_a_pinned_root_with_other_bytes_is_refused(tmp_path: Path, pinned: tuple[Issued, Issued]) -> None:
    a, b = pinned
    tampered = bytearray(a.der)
    tampered[-1] ^= 0x01  # a different file is a different SHA-256, even if it still parses
    sources = _write(tmp_path / "src", ("a.crt", bytes(tampered)), ("b.crt", b.der))
    with pytest.raises(ConfigurationError):
        build_trust_bundle(sources, tmp_path / "out", version="1")
    assert not (tmp_path / "out").exists()


def test_a_duplicate_is_refused(tmp_path: Path, pinned: tuple[Issued, Issued]) -> None:
    a, b = pinned
    _refuses(_der_sources(tmp_path / "s1", a, a, b), tmp_path / "out", "twice")
    mixed = _write(tmp_path / "s2", ("a.der", a.der), ("a.pem", a.pem), ("b.der", b.der))
    _refuses(mixed, tmp_path / "out", "twice")


def test_a_missing_pinned_anchor_is_refused(tmp_path: Path, pinned: tuple[Issued, Issued]) -> None:
    a, _ = pinned
    _refuses(_der_sources(tmp_path / "src", a), tmp_path / "out", r"1 pinned anchor\(s\) missing")


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not a certificate",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        b"\x30\x00",
    ],
    ids=["empty", "text", "bad-pem", "bad-der"],
)
def test_a_file_that_is_not_a_certificate_is_refused(
    tmp_path: Path, pinned: tuple[Issued, Issued], content: bytes
) -> None:
    a, b = pinned
    sources = [*_der_sources(tmp_path / "src", a, b), *_write(tmp_path / "bad", ("x.crt", content))]
    _refuses(sources, tmp_path / "out", "not an X.509 certificate")


def test_an_oversized_file_is_refused(tmp_path: Path, pinned: tuple[Issued, Issued]) -> None:
    sources = _write(tmp_path / "src", ("big.crt", b"\x00" * (4 * MAX_CERT_BYTES + 1)))
    _refuses(sources, tmp_path / "out", "too large")


def test_a_missing_source_file_is_not_silently_ignored(tmp_path: Path, pinned: tuple[Issued, Issued]) -> None:
    with pytest.raises(FileNotFoundError):
        build_trust_bundle([tmp_path / "absent.crt"], tmp_path / "out", version="1")
    assert not (tmp_path / "out").exists()


def test_a_relative_output_is_refused(
    tmp_path: Path, pinned: tuple[Issued, Issued], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigurationError, match="absolute"):
        build_trust_bundle(sources, Path("relative-out"), version="1")
    assert not (tmp_path / "relative-out").exists()
    assert _entries(tmp_path) == {"src"}


def test_an_existing_output_is_refused_and_left_untouched(
    tmp_path: Path, pinned: tuple[Issued, Issued]
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)
    existing_dir = tmp_path / "dir"
    existing_dir.mkdir()
    (existing_dir / "keep").write_bytes(b"1")
    existing_file = tmp_path / "file"
    existing_file.write_bytes(b"2")
    link = tmp_path / "link"
    link.symlink_to(tmp_path / "nowhere")  # dangling symlink still counts as existing
    for target in (existing_dir, existing_file, link):
        with pytest.raises(ConfigurationError, match="already exists"):
            build_trust_bundle(sources, target, version="1")
    assert (existing_dir / "keep").read_bytes() == b"1"
    assert existing_file.read_bytes() == b"2"
    assert _entries(tmp_path) == {"src", "dir", "file", "link"}


def test_an_empty_directory_already_at_the_output_is_refused_and_left_untouched(
    tmp_path: Path, pinned: tuple[Issued, Issued]
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)
    (tmp_path / "out").mkdir()  # an empty directory is not a reservation of ours
    with pytest.raises(ConfigurationError, match="already exists"):
        build_trust_bundle(sources, tmp_path / "out", version="1")
    assert (tmp_path / "out").is_dir()
    assert list((tmp_path / "out").iterdir()) == []
    assert _entries(tmp_path) == {"src", "out"}


def test_a_failure_after_the_reservation_removes_it_and_the_staging(
    tmp_path: Path, pinned: tuple[Issued, Issued], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)
    seen: list[bool] = []

    def refuse(*_: object, **__: object) -> None:
        seen.append((tmp_path / "out").is_dir())  # the reservation exists while staging is checked
        raise ConfigurationError("loader refused")

    monkeypatch.setattr(tb, "load_trust_bundle", refuse)
    with pytest.raises(ConfigurationError, match="loader refused"):
        build_trust_bundle(sources, tmp_path / "out", version="1")
    assert seen == [True]
    assert not (tmp_path / "out").exists()
    assert _entries(tmp_path) == {"src"}


def test_a_failure_after_staging_removes_the_staging_directory(
    tmp_path: Path, pinned: tuple[Issued, Issued], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)

    def refuse(*_: object, **__: object) -> None:
        raise ConfigurationError("loader refused")

    monkeypatch.setattr(tb, "load_trust_bundle", refuse)
    with pytest.raises(ConfigurationError, match="loader refused"):
        build_trust_bundle(sources, tmp_path / "out", version="1")
    assert _entries(tmp_path) == {"src"}


def test_a_non_configuration_failure_also_cleans_up(
    tmp_path: Path, pinned: tuple[Issued, Issued], monkeypatch: pytest.MonkeyPatch
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)

    def boom(*_: object, **__: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(tb.os, "rename", boom)
    with pytest.raises(KeyboardInterrupt):
        build_trust_bundle(sources, tmp_path / "out", version="1")
    assert _entries(tmp_path) == {"src"}


# ------------------------------------------------------------------ CLI
def test_cli_prints_only_the_hash(
    tmp_path: Path, pinned: tuple[Issued, Issued], capsys: pytest.CaptureFixture[str]
) -> None:
    a, b = pinned
    sources = _der_sources(tmp_path / "src", a, b)
    code = main(["--out", str(tmp_path / "out"), "--version", "2026.12", *map(str, sources)])
    captured = capsys.readouterr()
    manifest = (tmp_path / "out" / MANIFEST_NAME).read_bytes()
    assert code == 0
    assert captured.out == hashlib.sha256(manifest).hexdigest() + "\n"
    assert captured.err == ""


def test_cli_reports_a_refusal_on_stderr_only(
    tmp_path: Path, pinned: tuple[Issued, Issued], capsys: pytest.CaptureFixture[str]
) -> None:
    a, _ = pinned
    sources = _der_sources(tmp_path / "src", a)
    code = main(["--out", str(tmp_path / "out"), "--version", "1", *map(str, sources)])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""
    assert captured.err.startswith("refused: ")
    assert not (tmp_path / "out").exists()


@pytest.mark.parametrize(
    "argv",
    [[], ["--out", "/x"], ["--version", "1", "a.crt"], ["--out", "/x", "--version", "1"]],
    ids=["none", "no-version", "no-out", "no-certificates"],
)
def test_cli_requires_every_argument(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as raised:
        main(argv)
    assert raised.value.code == 2
    assert capsys.readouterr().out == ""


# ------------------------------------------------------------------ offline
FORBIDDEN_MODULES = {
    "socket", "ssl", "urllib", "http", "httpx", "requests", "aiohttp", "ftplib", "smtplib", "asyncio",
    "certifi", "pyhanko_certvalidator", "signport_engine.validation.fetch", "signport_engine.egress",
}  # fmt: skip


def test_the_module_imports_no_network_code() -> None:
    tree = ast.parse(Path(tb.__file__).read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            imported.add(node.module)
    assert imported, "the module has imports"
    offenders = {m for m in imported if m.split(".")[0] in FORBIDDEN_MODULES or m in FORBIDDEN_MODULES}
    assert not offenders
    assert {m for m in imported if m.startswith("signport_engine")} == {
        "signport_engine.errors",
        "signport_engine.policies.icp_brasil.basis",
        "signport_engine.policies.icp_brasil.registry",
        "signport_engine.validation.trust",
    }
