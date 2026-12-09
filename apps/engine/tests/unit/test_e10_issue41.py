# SPDX-License-Identifier: AGPL-3.0-or-later
"""Issue #41 (E10): the one intermittent failure with recorded evidence (CI run 47733056753,
``test_concurrent_acceptances_are_serialized_and_monotonic``: "trust bundle manifest does not
match the configured hash") came from the TEST HARNESS: ``write_bundle`` truncated and rewrote
``manifest.json`` while another thread of the same test was loading it. That test was changed in
E7b to build its trust store once; E10 makes the helper itself atomic, so no test can hit the
race again. Deterministic regression: a load during a rewrite always sees a complete bundle."""

import threading
from pathlib import Path

import pytest
from support.pki import LabPki
from support.revocation import write_bundle

from signport_engine.validation.trust import load_trust_bundle


def test_a_load_during_a_rewrite_always_sees_a_complete_bundle(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch
) -> None:
    directory = tmp_path / "trust"
    digest = write_bundle(directory, [pki.root])
    inside, release = threading.Event(), threading.Event()
    real = Path.write_bytes

    def slow_write(self: Path, data: bytes) -> int:
        if threading.current_thread().name == "rewriter":
            with self.open("wb") as f:  # the truncation a non-atomic writer performs first
                inside.set()
                assert release.wait(30)
                return f.write(data)
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", slow_write)
    rewriter = threading.Thread(target=write_bundle, args=(directory, [pki.root]), name="rewriter")
    rewriter.start()
    try:
        assert inside.wait(30)  # the rewriter holds a truncated file open right now
        store = load_trust_bundle(directory, expected_manifest_sha256=digest)  # never partial
        assert store.manifest_sha256 == digest
    finally:
        release.set()
        rewriter.join(30)
    assert load_trust_bundle(directory, expected_manifest_sha256=digest).manifest_sha256 == digest


def test_concurrent_rewrites_of_one_bundle_never_fail_a_loader(tmp_path: Path, pki: LabPki) -> None:
    """The original symptom, as a stress check (bounded: 3 threads x 100 rewrites+loads)."""
    errors: list[str] = []

    def worker() -> None:
        for _ in range(100):
            try:
                digest = write_bundle(tmp_path / "trust", [pki.root])
                load_trust_bundle(tmp_path / "trust", expected_manifest_sha256=digest)
            except Exception as exc:  # noqa: BLE001 - collected and asserted below
                errors.append(str(exc))

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
