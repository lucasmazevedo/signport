# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Reuse of an installed vendor/ tree (plan P2 D7b): accepted only when it is exactly the reviewed one.

The real script, manifest verifier, lock check and licence gate run on a small synthetic project. Composer is a
stand-in that records what it was asked to do, and sha256sum is stubbed to accept it: the pin of the real phar
is exercised by the integration job.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[2] / "apps" / "hub" / "tools"
PACKAGE = {"name": "acme/thing", "version": "1.0.0", "license": ["MIT"], "dist": {"reference": "a" * 40}}


class ReuseVendorTest(unittest.TestCase):
    def setUp(self) -> None:
        self.php = shutil.which("php")
        if self.php is None:
            self.assertNotEqual(os.environ.get("CI"), "true", "CI must have php")
            self.skipTest("php is not installed")
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name).resolve()
        self.project = root / "project"
        self.log = root / "composer.log"
        (self.project / "tools").mkdir(parents=True)
        for tool in ("install-dependencies.sh", "vendor-manifest.php", "check-installed.php", "check-licenses.php"):
            shutil.copy(TOOLS / tool, self.project / "tools" / tool)
        self.lock([PACKAGE])
        vendor = self.project / "vendor"
        (vendor / "composer").mkdir(parents=True)
        (vendor / "composer" / "installed.json").write_text(json.dumps({"packages": [PACKAGE]}))
        (vendor / "acme").mkdir()
        (vendor / "acme" / "thing.php").write_text("<?php\n")
        self.manifest("create", "vendor", "vendor-manifest.sources.txt")
        (vendor / "autoload.php").write_text("<?php // generated\n")
        self.manifest("create-generated", "vendor", "vendor-manifest.sources.txt", "vendor-manifest.generated.txt")

        self.composer = root / "composer.phar"
        self.composer.write_text(
            "<?php file_put_contents(getenv('COMPOSER_LOG'), implode(' ', array_slice($argv, 1)).\"\\n\", FILE_APPEND);\n"
        )
        stubs = root / "bin"
        stubs.mkdir()
        (stubs / "sha256sum").write_text("#!/bin/sh\ncat >/dev/null\n")
        (stubs / "sha256sum").chmod(0o755)
        self.environment = {
            **os.environ, "PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}",
            "COMPOSER_PHAR": str(self.composer), "COMPOSER_LOG": str(self.log),
        }

    def lock(self, packages: list) -> None:
        (self.project / "composer.lock").write_text(json.dumps({"packages": packages, "packages-dev": []}))

    def manifest(self, *arguments: str) -> None:
        subprocess.run([self.php, "tools/vendor-manifest.php", *arguments], cwd=self.project, check=True,
                       capture_output=True)

    def install(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["sh", "tools/install-dependencies.sh", *arguments], cwd=self.project,
                              env=self.environment, capture_output=True, text=True, check=False)

    def tree(self) -> dict[str, bytes]:
        vendor = self.project / "vendor"
        return {str(p.relative_to(vendor)): p.read_bytes() for p in vendor.rglob("*") if p.is_file()}

    def composer_calls(self) -> list[str]:
        return self.log.read_text().splitlines() if self.log.exists() else []

    def refused(self, message: str) -> None:
        before = self.tree() if (self.project / "vendor").is_dir() else None
        done = self.install("--reuse-verified-vendor")
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn(message, done.stderr)
        self.assertNotIn("audit", " ".join(self.composer_calls()))
        if before is not None:
            self.assertEqual(self.tree(), before, "a refused tree is left as it was")

    def test_the_reviewed_tree_is_reused_without_installing_or_writing(self) -> None:
        before = self.tree()
        done = self.install("--reuse-verified-vendor")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(
            [call.split()[1] for call in self.composer_calls()], ["validate", "check-platform-reqs", "audit"])
        self.assertEqual(self.tree(), before)

    def test_without_the_option_an_existing_tree_is_refused(self) -> None:
        done = self.install()
        self.assertEqual(done.returncode, 1)
        self.assertIn("already exists", done.stderr)
        self.assertEqual(self.composer_calls(), [])

    def test_a_changed_file_is_refused_before_composer_runs(self) -> None:
        (self.project / "vendor" / "acme" / "thing.php").write_text("<?php exit;\n")
        self.refused("changed acme/thing.php")
        self.assertEqual(self.composer_calls(), [])

    def test_a_changed_generated_file_is_refused(self) -> None:
        (self.project / "vendor" / "autoload.php").write_text("<?php exit;\n")
        self.refused("changed autoload.php")
        self.assertEqual(self.composer_calls(), [])

    def test_an_incomplete_tree_is_refused(self) -> None:
        (self.project / "vendor" / "acme" / "thing.php").unlink()
        self.refused("missing acme/thing.php")

    def test_an_unexpected_file_is_refused(self) -> None:
        (self.project / "vendor" / "acme" / "extra.php").write_text("<?php\n")
        self.refused("unexpected acme/extra.php")

    def test_a_lock_file_the_tree_was_not_installed_from_is_refused(self) -> None:
        self.lock([{**PACKAGE, "version": "1.0.1"}])
        self.refused("differ from composer.lock: acme/thing")

    def test_a_linked_or_absent_tree_is_refused(self) -> None:
        vendor = self.project / "vendor"
        vendor.rename(self.project / "elsewhere")
        self.refused("no vendor/ directory")
        vendor.symlink_to(self.project / "elsewhere")
        self.refused("no vendor/ directory")

    def test_a_missing_reviewed_manifest_is_refused(self) -> None:
        (self.project / "vendor-manifest.generated.txt").unlink()
        self.refused("cannot read vendor-manifest.generated.txt")

    def test_an_unknown_argument_is_refused(self) -> None:
        for arguments in (["--reuse"], ["--reuse-verified-vendor", "extra"]):
            done = self.install(*arguments)
            self.assertEqual(done.returncode, 64, done.stderr)
        self.assertEqual(self.composer_calls(), [])


if __name__ == "__main__":
    unittest.main()
