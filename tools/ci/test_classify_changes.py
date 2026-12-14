# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Quick CI scope classification and the workflow wiring that uses it. Standard library only."""

import pathlib
import subprocess
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CLASSIFY = ROOT / "tools/ci/classify-changes.sh"


def classify(*paths):
    run = subprocess.run(
        ["bash", str(CLASSIFY)], input="".join(f"{p}\n" for p in paths), capture_output=True, text=True, check=True
    )
    return {line.removesuffix("=true") for line in run.stdout.splitlines()}


class Classification(unittest.TestCase):
    def test_extension_only(self):
        self.assertEqual(classify("apps/extension/src/lib/transport.ts"), {"extension"})

    def test_inputs_of_the_extension(self):
        self.assertEqual(classify("packages/protocol/schemas/v1/common.schema.json"), {"desktop", "integration", "extension"})
        self.assertEqual(classify("apps/desktop/tests/golden/responses.jsonl"), {"desktop", "integration", "extension"})
        self.assertEqual(classify("tools/ci/install-node.sh"), {"desktop", "integration", "extension"})
        self.assertEqual(classify(".github/workflows/scaffold.yml"), {"desktop", "integration", "extension"})

    def test_other_components_do_not_run_the_extension(self):
        self.assertEqual(classify("apps/desktop/src/x.cs"), {"desktop", "integration"})
        self.assertEqual(classify("apps/hub/app/x.php", "apps/engine/x.py"), {"integration"})
        self.assertEqual(classify("docs/release-gates.md", "README.md"), set())

    def test_no_prefix_confusion(self):
        self.assertEqual(classify("docs/apps/extension/x.md", "apps/extension-old/x.ts"), set())
        self.assertEqual(classify(), set())


class Wiring(unittest.TestCase):
    scaffold = (ROOT / ".github/workflows/scaffold.yml").read_text(encoding="utf-8")

    def test_quick_uses_the_classifier_and_exports_the_output(self):
        self.assertIn("bash tools/ci/classify-changes.sh", self.scaffold)
        self.assertIn("extension: ${{ steps.changes.outputs.extension }}", self.scaffold)

    def test_targeted_extension_is_selectable(self):
        self.assertIn("|targeted:extension)", self.scaffold)
        targeted = (ROOT / ".github/workflows/targeted-ci.yml").read_text(encoding="utf-8")
        self.assertRegex(targeted, r"options: \[[^\]]*\bextension\b")

    def test_extension_job_stays_outside_full(self):
        job = self.scaffold.split("\n  extension:\n", 1)[1].split("runs-on:", 1)[0]
        self.assertIn("needs.scope.outputs.extension == 'true'", job)
        self.assertIn("inputs.scope == 'extension'", job)
        self.assertNotIn("full", job)


if __name__ == "__main__":
    unittest.main()
