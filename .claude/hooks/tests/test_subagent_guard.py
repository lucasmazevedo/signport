# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SPDX-License-Identifier: Apache-2.0
"""Deterministic tests for the SignPort subagent guard and agent configuration.

Run from the repository root (standard library only):

    python3 -I -m unittest discover -s .claude/hooks/tests -v

Every case uses synthetic hook input against a temporary project copy. The
guard never executes the commands it receives; shell-shaped inputs carry a
marker-file side effect that must never appear.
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
        for d in ("apps/engine/tests", "apps/engine/src", "packages/protocol/tests",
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
        event = {"session_id": "synthetic", "hook_event_name": "PreToolUse",
                 "tool_name": tool, "tool_input": tool_input, "cwd": str(self.project)}
        if agent is not None:
            event["agent_type"] = agent
        if agent_id is not None:
            event["agent_id"] = agent_id
        event.update(extra)
        return event

    def bin_without_python(self) -> Path:
        """A PATH directory with the POSIX tools the wrapper uses, but no python3."""
        bin_dir = self.base / "bin"
        bin_dir.mkdir(exist_ok=True)
        for tool in ("cat", "dirname"):
            found = shutil.which(tool)
            assert found is not None
            if not (bin_dir / tool).exists():
                (bin_dir / tool).symlink_to(found)
        return bin_dir

    def main_event(self, tool: str, tool_input: object) -> dict:
        return self.event(tool, tool_input, agent=None, agent_id=None)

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
    """Main-session calls carry no agent identity and are never blocked."""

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

    def test_main_session_content_mentioning_agent_type(self) -> None:
        ev = self.main_event("Write", {"file_path": str(self.project / "docs/x.md"),
                                       "content": 'the "agent_type" and "agent_id" keys'})
        self.assert_allowed(self.run_event(ev))

    def test_main_session_without_python_or_guard(self) -> None:
        env = dict(self.env, PATH=str(self.bin_without_python()))
        ev = self.main_event("Bash", {"command": "ls"})
        self.assert_allowed(self.run_event(ev, env))
        no_dir = dict(self.env)
        no_dir.pop("CLAUDE_PROJECT_DIR")
        self.assert_allowed(self.run_event(ev, no_dir, configured=True))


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
                self.assert_denied(self.run_event(self.event(
                    "Edit", {"file_path": str(self.project / "tests/x.py")}, agent=role)))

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


class TestEngineerWrites(GuardTestCase):
    def test_write_and_edit_inside_each_test_root(self) -> None:
        for rel in ("apps/engine/tests/test_new.py", "apps/engine/tests/deep/x/test_y.py",
                    "packages/protocol/tests/new.test.mjs", "tests/README.md"):
            with self.subTest(path=rel):
                self.assert_allowed(self.write(self.project / rel))
                self.assert_allowed(self.run_event(self.event(
                    "Edit", {"file_path": str(self.project / rel), "old_string": "a",
                             "new_string": "b"})))
        self.assertFalse((self.project / "tests/README.md").exists(),
                         "the guard must not perform the write itself")

    def test_paths_outside_the_test_roots(self) -> None:
        for path in (self.project / "apps/engine/src/signport_engine/x.py",
                     self.project / "packages/protocol/fixtures/v1/x.json",
                     self.project / "docs/x.md",
                     self.project / ".claude/settings.json",
                     self.project / ".claude/hooks/subagent-guard.py",
                     self.project / "AGENTS.md",
                     self.project / "apps/engine/tests",
                     self.project / "tests",
                     self.outside / "x.py",
                     Path("/tmp/signport-guard-x")):
            with self.subTest(path=str(path)):
                self.assert_denied(self.write(path), "may write only under")

    def test_traversal_relative_and_malformed_paths(self) -> None:
        for path in (str(self.project / "tests/../apps/engine/src/x.py"),
                     str(self.project / "apps/engine/tests/../../../AGENTS.md"),
                     "tests/relative.py", "", str(self.project / "tests/x\x00.py")):
            with self.subTest(path=path):
                self.assert_denied(self.write(path))
        for tool_input in ({}, {"file_path": 7}, [], "x", None):
            with self.subTest(tool_input=tool_input):
                self.assert_denied(self.run_event(self.event("Write", tool_input)))

    def test_symlink_escapes_are_denied(self) -> None:
        link = self.project / "tests/escape.py"
        link.symlink_to(self.project / "apps/engine/src/target.py")
        self.assert_denied(self.write(link))
        dir_link = self.project / "tests/outdir"
        dir_link.symlink_to(self.outside, target_is_directory=True)
        self.assert_denied(self.write(dir_link / "x.py"))
        inside = self.project / "apps/engine/tests/real.py"
        inside.write_text("x")
        (self.project / "tests/inside.py").symlink_to(inside)
        self.assert_allowed(self.write(self.project / "tests/inside.py"))

    def test_test_root_that_is_a_symlink_out_of_the_project(self) -> None:
        shutil.rmtree(self.project / "tests")
        (self.project / "tests").symlink_to(self.outside, target_is_directory=True)
        self.assert_denied(self.write(self.project / "tests/x.py"))

    def test_missing_or_relative_project_dir(self) -> None:
        for value in (None, "", "relative/dir", str(self.base / "missing")):
            env = dict(self.env)
            if value is None:
                env.pop("CLAUDE_PROJECT_DIR")
            else:
                env["CLAUDE_PROJECT_DIR"] = value
            with self.subTest(value=value):
                self.assert_denied(self.run_event(
                    self.event("Write", {"file_path": str(self.project / "tests/x.py")}), env))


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
                                 ("EnterWorktree", {}), ("CronCreate", {}), ("", {}), (None, {})):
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
            f"uv run --locked pytest; touch {m}", f"env touch {m}", f"xargs touch <<< {m}",
        ):
            for role in ("test-engineer", "security-reviewer", "repository-scout"):
                with self.subTest(command=command, role=role):
                    self.assert_denied(self.bash(command, agent=role))


class IdentityAndInput(GuardTestCase):
    def test_unknown_plugin_and_builtin_agents_are_denied(self) -> None:
        for agent in ("general-purpose", "Explore", "Plan", "claude", "fork",
                      "agent-skills:test-engineer", "laravel:laravel-simplifier",
                      "Test-Engineer", "test-engineer ", "unknown"):
            with self.subTest(agent=agent):
                self.assert_denied(self.run_event(
                    self.event("Read", {"file_path": "/etc/hosts"}, agent=agent)),
                    "not an approved SignPort subagent")

    def test_incomplete_or_malformed_identity(self) -> None:
        cases = ((None, "synthetic-agent"), ("test-engineer", None), ("", "x"),
                 (1, "x"), (["test-engineer"], "x"), ("test-engineer", ""),
                 ("test-engineer", 5))
        for agent, agent_id in cases:
            with self.subTest(agent=agent, agent_id=agent_id):
                ev = self.event("Read", {"file_path": "/etc/hosts"}, agent=agent,
                                agent_id=agent_id)
                self.assert_denied(self.run_event(ev))
                self.assert_denied(self.run_event(ev, configured=True))

    def test_malformed_subagent_input(self) -> None:
        for raw in (b'{"agent_type": "test-engineer"', b'{"agent_id": "x", ',
                    b'["agent_type"]', b'"agent_type"', b'{"agent_type":"test-engineer"}\xff'):
            with self.subTest(raw=raw[:30]):
                self.assert_denied(self.run_raw(raw))
        for event_name in ("PostToolUse", "UserPromptSubmit", None):
            with self.subTest(event=event_name):
                self.assert_denied(self.run_event(self.event(
                    "Read", {"file_path": "/etc/hosts"}, hook_event_name=event_name)))

    def test_oversized_subagent_input(self) -> None:
        ev = self.event("Write", {"file_path": str(self.project / "tests/x.py"),
                                  "content": "x" * (4 * 1024 * 1024 + 10)})
        self.assert_denied(self.run_event(ev), "too large")


class FailClosed(GuardTestCase):
    def test_python_unavailable_for_a_subagent(self) -> None:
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
                result = self.run_event(ev)
                self.assertEqual(result.returncode, 2)
        script.unlink()
        self.assert_denied(self.run_event(ev), "guard script is missing")

    def test_configured_command_without_wrapper(self) -> None:
        ev = self.event("Read", {"file_path": "/etc/hosts"})
        env = dict(self.env)
        env.pop("CLAUDE_PROJECT_DIR")
        self.assert_denied(self.run_event(ev, env, configured=True), "guard unavailable")
        (self.project / ".claude/hooks/subagent-guard.sh").unlink()
        self.assert_denied(self.run_event(ev, configured=True), "guard unavailable")

    def test_configured_command_allows_and_denies(self) -> None:
        self.assert_allowed(self.run_event(
            self.event("Write", {"file_path": str(self.project / "tests/x.py")}), configured=True))
        self.assert_denied(self.run_event(
            self.event("Write", {"file_path": str(self.project / "apps/engine/src/x.py")}),
            configured=True))


class ConfigurationConsistency(unittest.TestCase):
    """Static checks: agent definitions, role table and settings agree."""

    APPROVED = {"repository-scout": "haiku", "normative-analyst": "sonnet",
                "signport-architect": "opus", "signport-supply-chain": "sonnet",
                "security-reviewer": "opus", "test-engineer": "sonnet"}
    SUPPORTED = {"name", "description", "tools", "model", "effort", "maxTurns", "color"}

    def test_agent_catalogue_matches_the_guard(self) -> None:
        guard = load_guard()
        files = sorted(AGENTS.glob("*.md"))
        names = set()
        for path in files:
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


if __name__ == "__main__":
    unittest.main()
