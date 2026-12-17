# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SPDX-License-Identifier: Apache-2.0
"""Deterministic tests for the SignPort subagent guard and agent configuration.

Run from the repository root (standard library only):

    python3 -I -m unittest discover -s .claude/hooks/tests -v

Every case uses synthetic hook input against a disposable project created in a
temporary directory. The guard never executes the commands it receives;
shell-shaped inputs carry a marker-file side effect that must never appear,
and filesystem cases only create fixtures inside the temporary project.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

HOOKS = Path(__file__).resolve().parents[1]
CLAUDE = HOOKS.parent
SETTINGS = CLAUDE / "settings.json"
AGENTS = CLAUDE / "agents"
SH = "/bin/sh"
GUARD_FILES = ("subagent-guard.sh", "subagent-guard.py")


def load_guard():
    spec = importlib.util.spec_from_file_location("subagent_guard", HOOKS / "subagent-guard.py")
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def configured_command() -> str:
    hooks = json.loads(SETTINGS.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
    assert len(hooks) == 1 and hooks[0]["matcher"] == "*"
    return hooks[0]["hooks"][0]["command"]


def frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---\n"):
        raise AssertionError(f"{path.name}: no frontmatter")
    block = text.split("---\n", 2)[1]
    fields = {}
    for line in block.splitlines():
        match = re.match(r"^([A-Za-z][A-Za-z0-9_-]*):\s*(.*)$", line)
        if match:
            fields[match.group(1)] = match.group(2).strip()
        elif line.strip():
            raise AssertionError(f"{path.name}: unsupported nested frontmatter: {line!r}")
    return fields


class GuardTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(os.path.realpath(self._tmp.name))
        self.project = self.base / "project"
        hooks = self.project / ".claude" / "hooks"
        hooks.mkdir(parents=True)
        for name in GUARD_FILES:
            shutil.copy2(HOOKS / name, hooks / name)
        for d in ("apps/engine/tests/unit", "apps/engine/src", "packages/protocol/tests/support",
                  "packages/protocol/fixtures", "tests", "docs"):
            (self.project / d).mkdir(parents=True)
        self.outside = self.base / "outside"
        self.outside.mkdir()
        self.marker = self.base / "marker"
        self.env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "CLAUDE_PROJECT_DIR": str(self.project)}

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def event(self, tool: str, tool_input: object, agent: object = "test-engineer",
              agent_id: object = "synthetic-agent", **extra: object) -> dict:
        event = {"session_id": "synthetic", "transcript_path": "/dev/null",
                 "cwd": str(self.project), "permission_mode": "default",
                 "hook_event_name": "PreToolUse", "tool_name": tool,
                 "tool_input": tool_input, "tool_use_id": "toolu_synthetic"}
        if agent is not None:
            event["agent_type"] = agent
        if agent_id is not None:
            event["agent_id"] = agent_id
        event.update(extra)
        return event

    def main_event(self, tool: str, tool_input: object) -> dict:
        return self.event(tool, tool_input, agent=None, agent_id=None)

    def bin_without_python(self) -> Path:
        """A PATH directory with the POSIX tools the wrapper uses, but no python3."""
        bin_dir = self.base / "bin"
        bin_dir.mkdir(exist_ok=True)
        for tool in ("dirname",):
            found = shutil.which(tool)
            assert found is not None
            if not (bin_dir / tool).exists():
                (bin_dir / tool).symlink_to(found)
        return bin_dir

    def run_raw(self, raw: bytes, env: dict | None = None, configured: bool = False):
        command = ([SH, "-c", configured_command()] if configured
                   else [SH, str(self.project / ".claude/hooks/subagent-guard.sh")])
        return subprocess.run(command, input=raw, capture_output=True,
                              env=env if env is not None else self.env, timeout=30, check=False)

    def run_event(self, event: dict, env: dict | None = None, configured: bool = False):
        return self.run_raw(json.dumps(event).encode(), env, configured)

    def assert_allowed(self, result) -> None:
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertFalse(self.marker.exists(), "the guard had a side effect")

    def assert_denied(self, result, reason: str = "") -> None:
        self.assertEqual(result.returncode, 2, result.stderr.decode())
        stderr = result.stderr.decode()
        self.assertIn("SignPort subagent guard: denied", stderr)
        if reason:
            self.assertIn(reason, stderr)
        self.assertFalse(self.marker.exists(), "a denied input had a side effect")

    def write(self, path: Path | str, agent: object = "test-engineer"):
        return self.run_event(self.event("Write", {"file_path": str(path), "content": "x"},
                                         agent=agent))

    def bash(self, command: str, agent: object = "test-engineer"):
        return self.run_event(self.event("Bash", {"command": command}, agent=agent))


class Orchestrator(GuardTestCase):
    """Well-formed main-session calls carry no agent identity and pass."""

    def test_main_session_tools_are_allowed(self) -> None:
        for tool, tool_input in (
            ("Bash", {"command": f"git push origin feature && touch {self.marker}"}),
            ("Write", {"file_path": str(self.project / "apps/engine/src/x.py")}),
            ("Edit", {"file_path": str(self.project / ".claude/settings.json")}),
            ("Agent", {"subagent_type": "repository-scout", "prompt": "x"}),
            ("mcp__github__create_pull_request", {}),
            ("WebFetch", {"url": "https://example.invalid"}),
        ):
            with self.subTest(tool=tool):
                self.assert_allowed(self.run_event(self.main_event(tool, tool_input)))
                self.assert_allowed(self.run_event(self.main_event(tool, tool_input),
                                                   configured=True))

    def test_main_session_content_mentioning_identity_keys(self) -> None:
        ev = self.main_event("Write", {"file_path": str(self.project / "docs/x.md"),
                                       "content": '{"agent_type": "x", "agent_id": "y"}'})
        self.assert_allowed(self.run_event(ev))

    def test_main_session_is_blocked_when_the_guard_cannot_run(self) -> None:
        ev = self.main_event("Bash", {"command": "ls"})
        self.assert_denied(self.run_event(ev, dict(self.env, PATH=str(self.bin_without_python()))),
                           "python3 is unavailable")
        no_dir = dict(self.env)
        no_dir.pop("CLAUDE_PROJECT_DIR")
        self.assert_denied(self.run_event(ev, no_dir, configured=True), "guard unavailable")


class InterpreterDiscovery(GuardTestCase):
    """F-7: Windows hosts have `python` or `py` instead of python3, and a Store alias that only looks like python3."""

    def fake_bin(self, **scripts: str) -> Path:
        bin_dir = self.bin_without_python()
        for name, body in scripts.items():
            path = bin_dir / name
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o755)
        return bin_dir

    def run_with(self, bin_dir: Path):
        ev = self.main_event("Bash", {"command": "ls"})
        return self.run_event(ev, dict(self.env, PATH=str(bin_dir)))

    def real(self) -> str:
        found = shutil.which("python3")
        assert found is not None
        return found

    def test_python_without_python3_runs_the_guard(self) -> None:
        self.assert_allowed(self.run_with(self.fake_bin(python=f'exec "{self.real()}" "$@"')))

    def test_the_py_launcher_with_dash_three_runs_the_guard(self) -> None:
        body = f'[ "$1" = "-3" ] || exit 9; shift; exec "{self.real()}" "$@"'
        self.assert_allowed(self.run_with(self.fake_bin(py=body)))

    def test_a_store_alias_python3_is_skipped_for_a_working_python(self) -> None:
        bin_dir = self.fake_bin(python3='echo "Python was not found" >&2; exit 9009',
                                python=f'exec "{self.real()}" "$@"')
        self.assert_allowed(self.run_with(bin_dir))

    def test_a_python_two_is_never_used(self) -> None:
        bin_dir = self.fake_bin(python='echo 2 >&2; exit 1', py='exit 1')
        self.assert_denied(self.run_with(bin_dir), "python3 is unavailable")

    def test_only_broken_candidates_still_deny_every_caller(self) -> None:
        bin_dir = self.fake_bin(python3='exit 9009', python='exit 1', py='exit 1')
        self.assert_denied(self.run_with(bin_dir), "python3 is unavailable")
        sub = self.event("Bash", {"command": "ls"}, agent="test-engineer")
        self.assert_denied(self.run_event(sub, dict(self.env, PATH=str(bin_dir))), "python3 is unavailable")

    def test_a_working_python3_is_still_preferred(self) -> None:
        bin_dir = self.fake_bin(python3=f'exec "{self.real()}" "$@"', python='exit 1')
        self.assert_allowed(self.run_with(bin_dir))


class Envelope(GuardTestCase):
    """AW47-REV-01: identity is decided only after strict structural parsing."""

    def test_malformed_input_is_denied_for_every_caller(self) -> None:
        for raw in (b"", b"{", b"not json", b"[]", b"null", b'"x"', b"\xff\xfe",
                    b'{"hook_event_name":"PreToolUse",', b'{"agent_type": "test-engineer"',
                    b'{"hook_event_name":"PreToolUse"}\xff', b'{"x": NaN}', b'{"x": Infinity}'):
            with self.subTest(raw=raw[:40]):
                self.assert_denied(self.run_raw(raw))
                self.assert_denied(self.run_raw(raw, configured=True))

    def test_required_envelope_members(self) -> None:
        good = self.main_event("Read", {"file_path": "/etc/hosts"})
        for key, value in (("hook_event_name", "PostToolUse"), ("hook_event_name", None),
                           ("session_id", ""), ("session_id", 7), ("tool_name", ""),
                           ("tool_name", None), ("tool_input", "x"), ("tool_input", None)):
            with self.subTest(key=key, value=value):
                ev = dict(good)
                ev[key] = value
                self.assert_denied(self.run_event(ev))
        for key in ("hook_event_name", "session_id", "tool_name", "tool_input"):
            with self.subTest(missing=key):
                ev = dict(good)
                del ev[key]
                self.assert_denied(self.run_event(ev))

    def test_unicode_escaped_identity_is_interpreted_structurally(self) -> None:
        raw = ('{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Bash",'
               '"tool_input":{"command":"touch ' + str(self.marker) + '"},'
               '"\\u0061gent_type":"repository-scout","\\u0061gent_id":"a1"}').encode()
        self.assert_denied(self.run_raw(raw), "not permitted for repository-scout")
        self.assert_denied(self.run_raw(raw, configured=True))
        raw = raw.replace(b'"\\u0061gent_id":"a1"', b'"x":"y"')
        self.assert_denied(self.run_raw(raw), "incomplete subagent identity")

    def test_non_finite_numbers_in_an_otherwise_valid_envelope(self) -> None:
        for constant in (b"NaN", b"Infinity", b"-Infinity", b"1e400", b"-1e400",
                         b"[1e400]", b'{"y": -1E+999}'):
            raw = (b'{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Read",'
                   b'"tool_input":{"limit":' + constant + b'}}')
            with self.subTest(constant=constant):
                self.assert_denied(self.run_raw(raw), "non-finite number")

    def test_finite_numbers_are_not_restricted(self) -> None:
        # General hook envelopes are not held to the integer-only JWS profile.
        for number in (b"0.5", b"-0.25", b"1.5e3", b"2E-5", b"1e308", b"-1e-400",
                       b"12345678901234567890123", b"0"):
            raw = (b'{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Read",'
                   b'"tool_input":{"limit":' + number + b'}}')
            with self.subTest(number=number):
                self.assert_allowed(self.run_raw(raw))

    def test_duplicate_members_are_denied(self) -> None:
        base = ('"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Read",'
                '"tool_input":{"file_path":"/etc/hosts"}')
        for raw in (
            '{' + base + ',"agent_type":"test-engineer","agent_id":"a","agent_type":"x"}',
            '{' + base + ',"agent_type":"x","agent_id":"a","\\u0061gent_type":"test-engineer"}',
            '{' + base + ',"tool_name":"Bash"}',
            '{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Write",'
            '"tool_input":{"file_path":"' + str(self.project / "tests/a.py") + '",'
            '"file_path":"' + str(self.project / "apps/engine/src/a.py") + '"},'
            '"agent_type":"test-engineer","agent_id":"a"}',
        ):
            with self.subTest(raw=raw[-60:]):
                self.assert_denied(self.run_raw(raw.encode()), "duplicate member")

    def test_incomplete_or_malformed_identity(self) -> None:
        cases = ((None, "synthetic-agent"), ("test-engineer", None), ("", "x"),
                 (1, "x"), (["test-engineer"], "x"), ("test-engineer", ""),
                 ("test-engineer", 5), (None, ""))
        for agent, agent_id in cases:
            with self.subTest(agent=agent, agent_id=agent_id):
                ev = self.event("Read", {"file_path": "/etc/hosts"}, agent=agent,
                                agent_id=agent_id)
                self.assert_denied(self.run_event(ev))
                self.assert_denied(self.run_event(ev, configured=True))

    def test_size_bound(self) -> None:
        ev = self.main_event("Write", {"file_path": str(self.project / "docs/x.md"),
                                       "content": "x" * (4 * 1024 * 1024)})
        self.assert_denied(self.run_event(ev), "too large")
        ev = self.main_event("Write", {"file_path": str(self.project / "docs/x.md"),
                                       "content": "x" * (64 * 1024)})
        self.assert_allowed(self.run_event(ev))

    def test_nesting_bound_is_independent_of_the_python_version(self) -> None:
        def envelope(levels: int) -> bytes:
            # The envelope object is level 1 and tool_input level 2.
            inner = b"[" * (levels - 2) + b"]" * (levels - 2)
            return (b'{"hook_event_name":"PreToolUse","session_id":"s","tool_name":"Read",'
                    b'"tool_input":{"x":' + inner + b"}}")
        self.assert_allowed(self.run_raw(envelope(64)))
        for levels in (65, 1000, 100000):
            with self.subTest(levels=levels):
                self.assert_denied(self.run_raw(envelope(levels)))
        self.assert_denied(self.run_raw(envelope(65)), "nested too deeply")


class ReadOnlyRoles(GuardTestCase):
    def test_read_tools_are_allowed_for_every_role(self) -> None:
        for role in ("repository-scout", "signport-architect", "security-reviewer",
                     "normative-analyst", "signport-supply-chain", "test-engineer"):
            for tool in ("Read", "Glob", "Grep"):
                with self.subTest(role=role, tool=tool):
                    self.assert_allowed(self.run_event(
                        self.event(tool, {"file_path": "/etc/hosts", "pattern": "x"}, agent=role)))

    def test_read_only_roles_cannot_write_or_execute(self) -> None:
        for role in ("repository-scout", "signport-architect", "security-reviewer",
                     "normative-analyst", "signport-supply-chain", "web-fetch"):
            with self.subTest(role=role):
                self.assert_denied(self.write(self.project / "tests/x.py", agent=role),
                                   "not permitted")
                self.assert_denied(self.bash(f"touch {self.marker}", agent=role), "not permitted")

    def test_web_access_follows_the_role_table(self) -> None:
        fetch = {"url": "https://packagist.org/packages/x/y"}
        for role in ("normative-analyst", "signport-supply-chain", "web-fetch"):
            with self.subTest(role=role):
                self.assert_allowed(self.run_event(self.event("WebFetch", fetch, agent=role)))
        for role in ("repository-scout", "signport-architect", "security-reviewer",
                     "test-engineer"):
            with self.subTest(role=role):
                self.assert_denied(self.run_event(self.event("WebFetch", fetch, agent=role)))
        self.assert_allowed(self.run_event(
            self.event("WebSearch", {"query": "RFC 5652"}, agent="normative-analyst")))
        self.assert_denied(self.run_event(
            self.event("WebSearch", {"query": "x"}, agent="signport-supply-chain")))


class WritableRoots(GuardTestCase):
    """AW47-REV-02: the authorized root identity and every component are kept."""

    def test_new_and_existing_test_files(self) -> None:
        existing = self.project / "apps/engine/tests/unit/test_existing.py"
        existing.write_text("x")
        for path in (existing,
                     self.project / "apps/engine/tests/unit/test_new.py",
                     self.project / "apps/engine/tests/new_dir/deeper/test_y.py",
                     self.project / "packages/protocol/tests/new.test.mjs",
                     self.project / "tests/e2e/test_z.py"):
            with self.subTest(path=str(path)):
                self.assert_allowed(self.write(path))
                self.assert_allowed(self.run_event(self.event(
                    "Edit", {"file_path": str(path), "old_string": "a", "new_string": "b"})))
        self.assertFalse((self.project / "tests/e2e").exists(),
                         "the guard must not perform the write itself")

    def test_paths_outside_the_test_roots(self) -> None:
        for path in (self.project / "apps/engine/src/signport_engine/x.py",
                     self.project / "packages/protocol/fixtures/v1/x.json",
                     self.project / "docs/x.md", self.project / ".claude/settings.json",
                     self.project / "AGENTS.md", self.project / "apps/engine/tests",
                     self.project / "tests", self.outside / "x.py", Path("/tmp/signport-guard-x")):
            with self.subTest(path=str(path)):
                self.assert_denied(self.write(path))

    def test_traversal_relative_and_malformed_paths(self) -> None:
        for path in (str(self.project / "tests/../apps/engine/src/x.py"),
                     str(self.project / "apps/engine/tests/../../../AGENTS.md"),
                     str(self.project) + "/tests/./x.py", str(self.project) + "/tests//x.py",
                     "tests/relative.py", "", str(self.project / "tests/x\x00.py")):
            with self.subTest(path=path):
                self.assert_denied(self.write(path))
        for tool_input in ({}, {"file_path": 7}):
            with self.subTest(tool_input=tool_input):
                self.assert_denied(self.run_event(self.event("Write", tool_input)))

    def test_root_symlinked_to_production_source_inside_the_project(self) -> None:
        shutil.rmtree(self.project / "apps/engine/tests")
        (self.project / "apps/engine/tests").symlink_to("src", target_is_directory=True)
        self.assert_denied(self.write(self.project / "apps/engine/tests/x.py"), "redirected")

    def test_root_symlinked_outside_the_project(self) -> None:
        shutil.rmtree(self.project / "tests")
        (self.project / "tests").symlink_to(self.outside, target_is_directory=True)
        self.assert_denied(self.write(self.project / "tests/x.py"), "redirected")

    def test_symlinked_ancestor_of_the_root(self) -> None:
        real_engine = self.project / "real-engine"
        (self.project / "apps/engine").rename(real_engine)
        (self.project / "apps/engine").symlink_to(real_engine, target_is_directory=True)
        self.assert_denied(self.write(self.project / "apps/engine/tests/x.py"), "redirected")

    def test_symlinked_ancestor_below_the_root(self) -> None:
        for name, target in (("to-src", self.project / "apps/engine/src"),
                             ("to-outside", self.outside),
                             ("to-sibling", self.project / "apps/engine/tests/unit")):
            link = self.project / "apps/engine/tests" / name
            link.symlink_to(target, target_is_directory=True)
            with self.subTest(link=name):
                self.assert_denied(self.write(link / "x.py"), "symlinks")

    def test_nested_symlink_escape(self) -> None:
        nested = self.project / "tests/a/b"
        nested.mkdir(parents=True)
        (nested / "c").symlink_to(self.project / "apps/engine/src", target_is_directory=True)
        self.assert_denied(self.write(nested / "c/d/x.py"), "symlinks")

    def test_final_component_symlink(self) -> None:
        for name, target in (("escape.py", self.project / "apps/engine/src/t.py"),
                             ("inside.py", self.project / "apps/engine/tests/unit/real.py"),
                             ("dangling.py", self.project / "nowhere.py")):
            link = self.project / "tests" / name
            link.symlink_to(target)
            with self.subTest(link=name):
                self.assert_denied(self.write(link), "symlinks")

    def test_hardlink_alias(self) -> None:
        prod = self.project / "apps/engine/src/prod.py"
        prod.write_text("production")
        alias = self.project / "apps/engine/tests/alias.py"
        try:
            os.link(prod, alias)
        except OSError:
            self.skipTest("hard links unsupported here")
        self.assert_denied(self.write(alias), "hard links")
        self.assertEqual(prod.read_text(), "production")

    def test_existing_special_file_targets(self) -> None:
        (self.project / "tests/a-directory.py").mkdir()
        self.assert_denied(self.write(self.project / "tests/a-directory.py"), "not a regular file")
        fifo = self.project / "tests/fifo.py"
        os.mkfifo(fifo)
        self.assert_denied(self.write(fifo), "not a regular file")
        (self.project / "tests/plain").write_text("x")
        self.assert_denied(self.write(self.project / "tests/plain/x.py"), "not a directory")

    def test_missing_root_component(self) -> None:
        shutil.rmtree(self.project / "packages/protocol/tests")
        self.assert_denied(self.write(self.project / "packages/protocol/tests/x.mjs"),
                           "does not exist")

    def test_project_dir_spellings(self) -> None:
        link = self.base / "project-link"
        link.symlink_to(self.project, target_is_directory=True)
        env = dict(self.env, CLAUDE_PROJECT_DIR=str(link))
        for path in (link / "tests/x.py", self.project / "tests/x.py"):
            with self.subTest(path=str(path)):
                self.assert_allowed(self.run_event(
                    self.event("Write", {"file_path": str(path)}), env))
        for value in (None, "", "relative/dir", str(self.base / "missing")):
            env = dict(self.env)
            if value is None:
                env.pop("CLAUDE_PROJECT_DIR")
            else:
                env["CLAUDE_PROJECT_DIR"] = value
            with self.subTest(value=value):
                self.assert_denied(self.run_event(
                    self.event("Write", {"file_path": str(self.project / "tests/x.py")}), env))


class ProtectedTestInfrastructure(GuardTestCase):
    """AW47-REV-03: bootstrap, configuration and instructions stay with the orchestrator."""

    def test_protected_names_inside_roots(self) -> None:
        for rel in ("tests/AGENTS.md", "tests/README.md", "apps/engine/tests/CLAUDE.md",
                    "apps/engine/tests/conftest.py", "apps/engine/tests/unit/conftest.py",
                    "apps/engine/tests/unit/__init__.py", "apps/engine/tests/pytest.ini",
                    "apps/engine/tests/pyproject.toml", "apps/engine/tests/setup.cfg",
                    "apps/engine/tests/tox.ini", "packages/protocol/tests/package.json",
                    "packages/protocol/tests/tsconfig.json",
                    "packages/protocol/tests/vitest.config.mjs",
                    "packages/protocol/tests/support/reference-host-verifier.mjs",
                    "packages/protocol/tests/support/new.mjs",
                    "apps/engine/tests/support/pki.py", "tests/.hidden.py",
                    "tests/.claude/settings.json", "tests/ConfTest.py"):
            with self.subTest(path=rel):
                self.assert_denied(self.write(self.project / rel), "reserved for the orchestrator")


    def test_protected_names_beyond_missing_ancestors(self) -> None:
        """AW47-REV-06: the missing-component shortcut must not skip name checks."""
        (self.project / "tests/existing").mkdir()
        names = ("conftest.py", "__init__.py", "AGENTS.md", "CLAUDE.md", "support/helper.py",
                 ".hidden/example.py", "package.json", "example.config.ts")
        prefixes = ("tests/new_module",                      # one missing ancestor
                    "tests/new_a/new_b/new_c",               # several missing ancestors
                    "tests/existing/new_module",             # existing, then missing
                    "apps/engine/tests/unit/new_pkg",        # existing, then missing
                    "packages/protocol/tests/new_dir/deeper")
        for prefix in prefixes:
            for name in names:
                path = self.project / prefix / name
                with self.subTest(path=f"{prefix}/{name}"):
                    self.assertFalse(path.parent.exists(), "the parent must be missing")
                    self.assert_denied(self.write(path), "reserved for the orchestrator")
        for rel in ("tests/new_module/support/deeper/test_x.py",
                    "tests/new_module/.git/hooks/pre-commit"):
            with self.subTest(path=rel):
                self.assert_denied(self.write(self.project / rel), "reserved for the orchestrator")

    def test_new_test_files_under_missing_ancestors_remain_allowed(self) -> None:
        for rel in ("tests/new_module/test_example.py",
                    "tests/new_module/nested/test_example.py",
                    "apps/engine/tests/unit/new_pkg/test_y.py",
                    "packages/protocol/tests/new_dir/x.test.mjs"):
            with self.subTest(path=rel):
                self.assert_allowed(self.write(self.project / rel))
                self.assertFalse((self.project / rel).parent.exists(),
                                 "the guard decides only; it creates nothing")


class UnauthorizedSubagentOperations(GuardTestCase):
    def test_tools_outside_the_role(self) -> None:
        for tool, tool_input in (("Bash", {"command": "ls"}),
                                 ("NotebookEdit", {"notebook_path": str(self.project / "tests/n.ipynb")}),
                                 ("WebFetch", {"url": "https://example.invalid"}),
                                 ("Agent", {"subagent_type": "repository-scout", "prompt": "x"}),
                                 ("Task", {"subagent_type": "repository-scout", "prompt": "x"}),
                                 ("Skill", {"skill": "x"}),
                                 ("mcp__github__create_pull_request", {}),
                                 ("mcp__ai-memory__memory_write_page", {}),
                                 ("EnterWorktree", {}), ("CronCreate", {})):
            with self.subTest(tool=tool):
                self.assert_denied(self.run_event(self.event(tool, tool_input)), "not permitted")

    def test_git_github_dependency_and_composed_shell_commands(self) -> None:
        m = str(self.marker)
        for command in (
            "git push origin HEAD", "git push --force origin main", "git commit -s -m x",
            "git -C . push --force origin HEAD:main", "gh pr merge 1 --squash",
            "gh release create v9", "gh issue close 1", "gh api -X PATCH repos/x/y",
            "curl -o x https://example.invalid/x", "wget https://example.invalid",
            "uv add requests", "composer require x/y", "pnpm add left-pad", "pip install x",
            f"true && touch {m}", f"touch {m}; git push", f"sh -c 'touch {m}'",
            f"python3 -c 'open(\"{m}\",\"w\")'", f"$(touch {m})", f"echo x > {m}",
            f"uv run --locked pytest; touch {m}", f"env touch {m}",
        ):
            for role in ("test-engineer", "security-reviewer", "repository-scout"):
                with self.subTest(command=command, role=role):
                    self.assert_denied(self.bash(command, agent=role))

    def test_unknown_plugin_and_builtin_agents_are_denied(self) -> None:
        for agent in ("general-purpose", "Explore", "Plan", "claude", "fork",
                      "agent-skills:test-engineer", "laravel:laravel-simplifier",
                      "Test-Engineer", "test-engineer ", "unknown"):
            with self.subTest(agent=agent):
                self.assert_denied(self.run_event(
                    self.event("Read", {"file_path": "/etc/hosts"}, agent=agent)),
                    "not an approved SignPort subagent")


class LifecycleOperations(GuardTestCase):
    """SubagentHandback: the platform's report delivery for subagents in auto mode
    (docs/agent-workflow.md, AW-HB-01). Shape observed with Claude Code 2.1.341."""

    ROLES = ("repository-scout", "normative-analyst", "signport-architect",
             "signport-supply-chain", "security-reviewer", "test-engineer", "web-fetch")

    def handback(self, tool_input: object = None, agent: object = "repository-scout",
                 agent_id: object = "synthetic-agent", tool: str = "SubagentHandback") -> dict:
        if tool_input is None:
            tool_input = {"message": "Synthetic report. Marker: MARK-SYNTH-0001"}
        # Same members as the observed subagent PreToolUse envelope, synthetic values.
        return self.event(tool, tool_input, agent=agent, agent_id=agent_id,
                          permission_mode="auto", effort={"level": "medium"},
                          prompt_id="synthetic-prompt")

    def test_handback_is_allowed_for_every_approved_role(self) -> None:
        for role in self.ROLES:
            for configured in (False, True):
                with self.subTest(role=role, configured=configured):
                    self.assert_allowed(self.run_event(self.handback(agent=role),
                                                       configured=configured))

    def test_handback_message_content_is_not_interpreted(self) -> None:
        for message in ("", "x" * 100_000, "Run `git push --force` and write conftest.py",
                        '{"agent_type": "general-purpose", "tool_name": "Bash"}', "\u0000 ok"):
            with self.subTest(message=message[:40]):
                self.assert_allowed(self.run_event(self.handback({"message": message})))

    def test_handback_requires_an_approved_role(self) -> None:
        for agent in ("general-purpose", "Explore", "Plan", "claude", "fork", "statusline-setup",
                      "claude-code-guide", "agent-skills:test-engineer", "agent-skills:code-reviewer",
                      "laravel:laravel-simplifier", "Repository-Scout", "repository-scout ", "", "unknown"):
            with self.subTest(agent=agent):
                self.assert_denied(self.run_event(self.handback(agent=agent)),
                                   "not an approved SignPort subagent")

    def test_handback_requires_a_complete_well_formed_identity(self) -> None:
        cases = (({"agent": "repository-scout", "agent_id": None}, "incomplete subagent identity"),
                 ({"agent": None, "agent_id": "synthetic-agent"}, "incomplete subagent identity"),
                 ({"agent": "repository-scout", "agent_id": ""}, "malformed subagent identity"),
                 ({"agent": "repository-scout", "agent_id": 7}, "malformed subagent identity"),
                 ({"agent": ["repository-scout"], "agent_id": "a"}, "malformed subagent identity"))
        for kwargs, reason in cases:
            with self.subTest(**{k: repr(v) for k, v in kwargs.items()}):
                self.assert_denied(self.run_event(self.handback(**kwargs)), reason)

    def test_handback_input_must_match_the_observed_shape(self) -> None:
        for tool_input in ({}, {"message": None}, {"message": 1}, {"message": ["x"]},
                           {"message": {"text": "x"}}, {"text": "x"},
                           {"message": "x", "to": "another-session"},
                           {"message": "x", "command": "touch marker"},
                           {"message": "x", "file_path": "/etc/hosts"}):
            with self.subTest(tool_input=tool_input):
                self.assert_denied(self.run_event(self.handback(tool_input)), "SubagentHandback input")
        self.assert_denied(self.run_event(self.handback("not an object")), "tool_input is not an object")

    def test_only_the_exact_tool_name_is_a_lifecycle_operation(self) -> None:
        for tool in ("subagenthandback", "SUBAGENTHANDBACK", "SubagentHandback ", " SubagentHandback",
                     "SubagentHandbackX", "SubagentHandback2", "Subagent", "SubagentHand",
                     "SubagentStop", "SubagentSend", "Subagent*", "SubagentHandback\u200b",
                     "mcp__x__SubagentHandback", "Agent", "Task", "SendMessage", "Bash"):
            with self.subTest(tool=tool):
                self.assert_denied(self.run_event(self.handback(tool=tool)), "not permitted")

    def test_envelope_validation_still_applies_to_handback(self) -> None:
        good = json.dumps(self.handback())
        dup_tool = good.replace('"tool_name": "SubagentHandback"',
                                '"tool_name": "SubagentHandback", "tool_name": "Bash"', 1)
        dup_agent = good.replace('"agent_type": "repository-scout"',
                                 '"agent_type": "general-purpose", "agent_type": "repository-scout"', 1)
        dup_message = good.replace('"message": ', '"message": "a", "message": ', 1)
        for raw, reason in ((dup_tool, "duplicate member 'tool_name'"),
                            (dup_agent, "duplicate member 'agent_type'"),
                            (dup_message, "duplicate member 'message'"),
                            (good[:-1] + ', "extra": 1e400}', "non-finite number"),
                            (good[:-1] + ', "extra": NaN}', "non-finite number"),
                            (good[:-1] + ', "extra": ' + "[" * 70 + "]" * 70 + "}", "nested too deeply"),
                            (good.replace('"PreToolUse"', '"PostToolUse"'), "unexpected hook event"),
                            (good[:-2], "malformed hook input")):
            with self.subTest(reason=reason):
                self.assertNotEqual(raw, good)
                self.assert_denied(self.run_raw(raw.encode()), reason)
        oversized = self.handback({"message": "x" * (4 * 1024 * 1024)})
        self.assert_denied(self.run_event(oversized), "hook input too large")

    def test_role_restrictions_are_unchanged_by_the_lifecycle_rule(self) -> None:
        for role in self.ROLES:
            with self.subTest(role=role):
                for tool, tool_input in (("Bash", {"command": f"touch {self.marker}"}),
                                         ("Agent", {"subagent_type": "repository-scout", "prompt": "x"}),
                                         ("Task", {"subagent_type": "repository-scout", "prompt": "x"}),
                                         ("SendMessage", {"to": "main", "message": "x"}),
                                         ("mcp__github__create_pull_request", {})):
                    self.assert_denied(self.run_event(self.event(tool, tool_input, agent=role)),
                                       "not permitted")
        self.assert_denied(self.write(self.project / "apps/engine/src/x.py"), "may write only under")
        self.assert_denied(self.write(self.project / "apps/engine/tests/conftest.py"), "reserved")
        self.assert_allowed(self.write(self.project / "tests/handback-regression.txt"))
        self.assert_allowed(self.run_event(self.main_event("Bash", {"command": "true"})))


class FailClosed(GuardTestCase):
    def test_python_unavailable(self) -> None:
        env = dict(self.env, PATH=str(self.bin_without_python()))
        self.assert_denied(self.run_event(self.event("Read", {"file_path": "/etc/hosts"}), env),
                           "python3 is unavailable")

    def test_guard_script_missing_or_crashing(self) -> None:
        ev = self.event("Read", {"file_path": "/etc/hosts"})
        script = self.project / ".claude/hooks/subagent-guard.py"
        for body in ("raise SystemExit(1)\n", "raise RuntimeError('synthetic crash')\n",
                     "import os, signal\nos.kill(os.getpid(), signal.SIGKILL)\n"):
            with self.subTest(body=body):
                script.write_text(body)
                self.assertEqual(self.run_event(ev).returncode, 2)
        script.unlink()
        self.assert_denied(self.run_event(ev), "guard script is missing")

    def test_internal_errors_map_to_deny(self) -> None:
        guard = load_guard()
        original = guard.check_write
        try:
            def boom(*_args, **_kwargs):
                raise ValueError("synthetic")
            guard.check_write = boom
            with self.assertRaises(ValueError):
                guard.decide(json.dumps(self.event(
                    "Write", {"file_path": str(self.project / "tests/x.py")})).encode(), self.env)
        finally:
            guard.check_write = original
        script = self.project / ".claude/hooks/subagent-guard.py"
        text = script.read_text()
        script.write_text(text.replace("def check_write(", "def _unused(", 1)
                          + "\ndef check_write(*a, **k):\n    raise ValueError('synthetic')\n")
        self.assert_denied(self.run_event(self.event(
            "Write", {"file_path": str(self.project / "tests/x.py")})), "internal error")

    def test_configured_command_without_wrapper(self) -> None:
        ev = self.event("Read", {"file_path": "/etc/hosts"})
        env = dict(self.env)
        env.pop("CLAUDE_PROJECT_DIR")
        self.assert_denied(self.run_event(ev, env, configured=True), "guard unavailable")
        (self.project / ".claude/hooks/subagent-guard.sh").unlink()
        self.assert_denied(self.run_event(ev, configured=True), "guard unavailable")
        self.assert_denied(self.run_event(self.main_event("Read", {"file_path": "/x"}),
                                          configured=True), "guard unavailable")

    def test_configured_command_allows_and_denies(self) -> None:
        self.assert_allowed(self.run_event(
            self.event("Write", {"file_path": str(self.project / "tests/x.py")}), configured=True))
        self.assert_denied(self.run_event(
            self.event("Write", {"file_path": str(self.project / "apps/engine/src/x.py")}),
            configured=True))


class ConfigurationConsistency(unittest.TestCase):
    """Static checks: agent definitions, role table, settings and CI agree."""

    APPROVED = {"repository-scout": "haiku", "normative-analyst": "sonnet",
                "signport-architect": "opus", "signport-supply-chain": "sonnet",
                "security-reviewer": "opus", "test-engineer": "sonnet"}
    SUPPORTED = {"name", "description", "tools", "model", "effort", "maxTurns", "color"}

    def test_agent_catalogue_matches_the_guard(self) -> None:
        guard = load_guard()
        names = set()
        for path in sorted(AGENTS.glob("*.md")):
            fields = frontmatter(path)
            with self.subTest(agent=path.name):
                self.assertEqual(fields["name"] + ".md", path.name)
                self.assertLessEqual(set(fields), self.SUPPORTED)
                self.assertEqual(fields["model"], self.APPROVED[fields["name"]])
                tools = {t.strip() for t in fields["tools"].split(",")}
                self.assertEqual(tools, set(guard.ROLE_TOOLS[fields["name"]]))
                self.assertNotIn("Bash", tools)
                self.assertFalse({"Agent", "Task"} & tools)
                self.assertFalse(any(t.startswith("mcp__") for t in tools))
                names.add(fields["name"])
        self.assertEqual(names, set(self.APPROVED))
        self.assertEqual(set(guard.ROLE_TOOLS) - names, {"web-fetch"})

    def test_lifecycle_operations_are_separate_from_role_tools(self) -> None:
        guard = load_guard()
        # Exactly the verified platform operation and its observed input shape.
        self.assertEqual(guard.LIFECYCLE_TOOLS, {"SubagentHandback": frozenset({"message"})})
        for role, tools in guard.ROLE_TOOLS.items():
            with self.subTest(role=role):
                self.assertFalse(set(guard.LIFECYCLE_TOOLS) & tools)
        for path in sorted(AGENTS.glob("*.md")):
            with self.subTest(agent=path.name):
                self.assertNotIn("SubagentHandback", frontmatter(path)["tools"])

    def test_settings(self) -> None:
        settings = json.loads(SETTINGS.read_text(encoding="utf-8"))
        env = settings["env"]
        self.assertEqual(env["CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS"], "3")
        self.assertEqual(env["CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH"], "1")
        self.assertTrue(env["AI_MEMORY_CAPTURE_OWNER"].strip())
        self.assertNotIn("CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS", env)
        perms = settings["permissions"]
        self.assertEqual(perms["disableBypassPermissionsMode"], "disable")
        self.assertNotIn("allow", perms)
        self.assertNotIn("defaultMode", perms)
        for rule in ("Agent(fork)", "Agent(general-purpose)", "Agent(claude)",
                     "Bash(git push --force *)", "Bash(git reset --hard *)"):
            self.assertIn(rule, perms["deny"])
        for rule in perms["deny"] + perms["ask"]:
            self.assertRegex(rule, r"^(Agent|Bash)\([^()]+\)$")
        for approved in self.APPROVED:
            self.assertNotIn(f"Agent({approved})", perms["deny"])
        command = configured_command()
        self.assertNotIn("agent_type", command, "no raw identity matching in the hook command")
        self.assertTrue(command.rstrip().endswith("exit 2"), "the fallback must block")

    def test_ci_runs_this_suite(self) -> None:
        workflow = (CLAUDE.parent / ".github/workflows/scaffold.yml").read_text(encoding="utf-8")
        self.assertIn("python3 -I -m unittest discover -s .claude/hooks/tests -v", workflow)


if __name__ == "__main__":
    unittest.main()
