# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Quick CI scope classification and the workflow wiring that uses it. Standard library only."""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
CLASSIFY = ROOT / "tools/ci/classify-changes.sh"
DIFF = ROOT / "tools/ci/classify-diff.sh"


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


GIT_ENV = {
    **os.environ,
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_SYSTEM": os.devnull,
}


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=GIT_ENV, capture_output=True, text=True, check=True).stdout.strip()


class DiffClassification(unittest.TestCase):
    """classify-diff.sh in a throwaway repository: it must fail closed and print nothing on any error."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = pathlib.Path(self.tmp.name) / "repo"
        (self.repo / "tools/ci").mkdir(parents=True)
        for name in ("classify-diff.sh", "classify-changes.sh"):
            shutil.copy(ROOT / "tools/ci" / name, self.repo / "tools/ci" / name)
        git(self.repo, "init", "-q")
        (self.repo / "README.md").write_text("x\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "base")
        self.base = git(self.repo, "rev-parse", "HEAD")

    def tearDown(self):
        self.tmp.cleanup()

    def commit(self, path):
        full = self.repo / path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text("y\n")
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "change")
        return git(self.repo, "rev-parse", "HEAD")

    def run_diff(self, base, head, script="tools/ci/classify-diff.sh"):
        # No shell flags from the caller: the script must fail closed on its own, as `bash script` in the step.
        return subprocess.run(
            ["bash", str(self.repo / script), base, head],
            cwd=self.repo, env=GIT_ENV, capture_output=True, text=True,
        )

    def test_valid_change_list(self):
        head = self.commit("apps/extension/src/x.ts")
        run = self.run_diff(self.base, head)
        self.assertEqual((run.returncode, run.stdout), (0, "extension=true\n"))

    def test_empty_valid_change_list_succeeds_with_no_outputs(self):
        run = self.run_diff(self.base, self.base)
        self.assertEqual((run.returncode, run.stdout), (0, ""))

    def test_unrelated_change_succeeds_with_no_outputs(self):
        head = self.commit("docs/x.md")
        run = self.run_diff(self.base, head)
        self.assertEqual((run.returncode, run.stdout), (0, ""))

    def test_invalid_base_ref_fails_closed(self):
        run = self.run_diff("no-such-ref", self.base)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout, "")

    def test_invalid_head_ref_fails_closed(self):
        run = self.run_diff(self.base, "no-such-ref")
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout, "")

    def test_missing_arguments_fail(self):
        run = subprocess.run(["bash", str(self.repo / "tools/ci/classify-diff.sh")], cwd=self.repo, env=GIT_ENV, capture_output=True, text=True)
        self.assertNotEqual(run.returncode, 0)

    def test_failed_diff_command_fails_closed(self):
        # Both refs resolve, but the object store is damaged so the diff itself fails.
        head = self.commit("apps/extension/src/x.ts")
        tree = git(self.repo, "rev-parse", f"{head}^{{tree}}")
        (self.repo / ".git/objects" / tree[:2] / tree[2:]).chmod(0o600)
        (self.repo / ".git/objects" / tree[:2] / tree[2:]).write_bytes(b"corrupt")
        run = self.run_diff(self.base, head)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout, "")

    def stub_classifier(self, body):
        (self.repo / "tools/ci/classify-changes.sh").write_text(body)

    def test_classifier_failure_fails_closed(self):
        self.stub_classifier("echo extension=true\nexit 3\n".replace("\\n", "\n"))
        head = self.commit("apps/extension/src/x.ts")
        run = self.run_diff(self.base, head)
        self.assertNotEqual(run.returncode, 0)
        self.assertEqual(run.stdout, "")

    def test_malformed_classifier_output_fails_closed(self):
        for body in ("echo 'extension=maybe'\n", "echo 'evil=true'\n", "echo 'extension=true x'\n"):
            with self.subTest(body=body):
                self.stub_classifier(body)
                head = self.commit(f"apps/extension/src/{abs(hash(body))}.ts")
                run = self.run_diff(self.base, head)
                self.assertNotEqual(run.returncode, 0)
                self.assertEqual(run.stdout, "")

    def test_the_replaced_pipeline_form_hid_a_failed_diff(self):
        """Documents the original defect: without pipefail a failed diff leaves the step green, with no outputs."""
        old = "git diff --name-only no-such-ref HEAD | bash tools/ci/classify-changes.sh"
        run = subprocess.run(["bash", "-e", "-c", old], cwd=self.repo, env=GIT_ENV, capture_output=True, text=True)
        self.assertEqual((run.returncode, run.stdout), (0, ""))
        fixed = self.run_diff("no-such-ref", self.base)
        self.assertNotEqual(fixed.returncode, 0)


class Wiring(unittest.TestCase):
    scaffold = (ROOT / ".github/workflows/scaffold.yml").read_text(encoding="utf-8")

    def test_quick_uses_the_fail_closed_classifier_and_exports_the_output(self):
        step = self.scaffold.split("name: Detect component-relevant changes", 1)[1].split("\n  check:", 1)[0]
        self.assertIn("shell: bash -eo pipefail {0}", step)
        self.assertIn('bash tools/ci/classify-diff.sh HEAD^1 HEAD >> "$GITHUB_OUTPUT"', step)
        self.assertNotIn("git diff", step.split("run:", 1)[1])
        self.assertNotIn("| bash", step.split("run:", 1)[1])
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
