# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SPDX-License-Identifier: Apache-2.0
"""PreToolUse guard for SignPort subagents (defense in depth, not a sandbox).

Registered in ``.claude/settings.json`` for every tool call. The complete
hook input is parsed as strict JSON before anything is classified. Claude Code
adds ``agent_id`` and ``agent_type`` to hook input when the call comes from a
subagent (or from a session started with ``--agent``) and omits both for the
main session. That contract was observed with Claude Code 2.1.341 and is
documented at https://code.claude.com/docs/en/hooks.

Decision:
- input that is not a well-formed PreToolUse envelope (size, encoding, JSON
  syntax, duplicate members, non-finite numbers, member types): denied;
- neither identity member present: the main session (the orchestrator);
  allowed, so the guard never blocks the orchestrator's authorized work;
- only one identity member present, or either malformed: denied;
- a known role: only the tools in its row of ROLE_TOOLS and, for writes,
  only safe paths inside its writable roots (see check_write), plus the
  platform lifecycle operations in LIFECYCLE_TOOLS (see check_lifecycle);
- any other agent type: denied.

Exit 0 allows the call; exit 2 blocks it and stderr is the reason. The POSIX
wrapper ``subagent-guard.sh`` maps every other outcome to exit 2. The guard
never executes, evaluates or parses commands.
"""

from __future__ import annotations

import json
import math
import os
import stat
import sys

READ = frozenset({"Read", "Glob", "Grep"})
WRITE = frozenset({"Edit", "Write"})

# Must match the `tools` field of each definition in .claude/agents/. The
# guard is a second layer: Claude Code already withholds unlisted tools.
ROLE_TOOLS: dict[str, frozenset[str]] = {
    "repository-scout": READ,
    "signport-architect": READ,
    "security-reviewer": READ,
    "normative-analyst": READ | {"WebFetch", "WebSearch"},
    "signport-supply-chain": READ | {"WebFetch"},
    "test-engineer": READ | WRITE,
    # Built-in documentation fetcher used by the orchestrator (WebFetch only).
    "web-fetch": frozenset({"WebFetch"}),
}

# Platform lifecycle operations: not model-facing capabilities, so they are not
# in the agent `tools` fields. In auto mode Claude Code (v2.1.271 or later)
# gives every local, non-fork subagent the SubagentHandback tool, whatever its
# `tools` field says, and the subagent delivers its final report through it;
# the platform chooses the receiving conversation. Denying it loses the report
# (https://code.claude.com/docs/en/hooks, observed with 2.1.341). Allowed only
# for an approved role, after the envelope and identity checks, and only with
# the observed input shape: exactly one string member, `message`. Any other
# shape is denied until the contract is revalidated (docs/agent-workflow.md).
LIFECYCLE_TOOLS: dict[str, frozenset[str]] = {
    "SubagentHandback": frozenset({"message"}),
}

# Repository-relative roots a role may write to, as path components. Each
# component must be a real directory (not a symlink) for the root to count.
WRITABLE_ROOTS: dict[str, tuple[tuple[str, ...], ...]] = {
    "test-engineer": (
        ("apps", "engine", "tests"),
        ("packages", "protocol", "tests"),
        ("tests",),
    ),
}

# Inside a writable root, these stay with the orchestrator: governance and
# configuration files, test bootstrap that runs before any test, shared test
# support code and hidden entries. Names are compared case-insensitively.
PROTECTED_NAMES = frozenset({
    "agents.md", "claude.md", "readme.md", "conftest.py", "__init__.py",
    "pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini", "package.json",
    "tsconfig.json",
})
PROTECTED_DIRS = frozenset({"support"})
PROTECTED_SUFFIXES = (".config.js", ".config.mjs", ".config.cjs", ".config.ts")

MAX_INPUT_BYTES = 4 * 1024 * 1024
# Explicit nesting bound: the json module's own recursion behaviour differs
# between Python versions, so the decision must not depend on it.
MAX_DEPTH = 64


class Denied(Exception):
    """Raised for any request the guard does not positively allow."""


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise Denied(f"duplicate member {key!r} in hook input")
        obj[key] = value
    return obj


def _no_constant(name: str) -> object:
    raise Denied(f"non-finite number {name} in hook input")


def _check_values(value: object) -> None:
    """Bound container nesting and reject non-finite numbers (e.g. 1e400)."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, float) and not math.isfinite(item):
            raise Denied("non-finite number in hook input")
        if isinstance(item, (dict, list)):
            if depth > MAX_DEPTH:
                raise Denied("hook input is nested too deeply")
            children = item.values() if isinstance(item, dict) else item
            stack.extend((child, depth + 1) for child in children)


def parse_envelope(raw: bytes) -> dict[str, object]:
    if len(raw) > MAX_INPUT_BYTES:
        raise Denied("hook input too large")
    try:
        text = raw.decode("utf-8", errors="strict")
        event = json.loads(text, object_pairs_hook=_no_duplicates,
                           parse_constant=_no_constant)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise Denied("malformed hook input") from exc
    _check_values(event)
    if not isinstance(event, dict):
        raise Denied("hook input is not an object")
    if event.get("hook_event_name") != "PreToolUse":
        raise Denied("unexpected hook event")
    if not isinstance(event.get("session_id"), str) or not event["session_id"]:
        raise Denied("session_id is missing")
    if not isinstance(event.get("tool_name"), str) or not event["tool_name"]:
        raise Denied("tool_name is missing")
    if not isinstance(event.get("tool_input"), dict):
        raise Denied("tool_input is not an object")
    return event


def _project_root(environ: dict[str, str]) -> tuple[str, str]:
    """Return (spelling given by Claude Code, resolved real path)."""
    given = environ.get("CLAUDE_PROJECT_DIR", "")
    if not given or not os.path.isabs(given) or "\x00" in given:
        raise Denied("CLAUDE_PROJECT_DIR is missing or not absolute")
    given = given.rstrip(os.sep) or os.sep
    real = os.path.realpath(given)
    if not os.path.isdir(real):
        raise Denied("CLAUDE_PROJECT_DIR is not a directory")
    return given, real


def _components_below(path: str, spellings: tuple[str, ...]) -> list[str]:
    """Components of `path` below the project root, rejecting traversal."""
    for prefix in spellings:
        if path.startswith(prefix + os.sep):
            parts = path[len(prefix) + 1:].split(os.sep)
            if any(part in ("", ".", "..") for part in parts):
                raise Denied("file_path must not contain empty, '.' or '..' components")
            return parts
    raise Denied("file_path is outside the project")


def _is_protected(name: str, is_dir: bool) -> bool:
    lowered = name.lower()
    if lowered.startswith("."):
        return True
    if is_dir:
        return lowered in PROTECTED_DIRS
    return lowered in PROTECTED_NAMES or lowered.endswith(PROTECTED_SUFFIXES)


def check_write(role: str, tool_input: dict[str, object], environ: dict[str, str]) -> None:
    file_path = tool_input.get("file_path")
    if not isinstance(file_path, str) or not file_path:
        raise Denied("file_path is missing")
    if "\x00" in file_path or not os.path.isabs(file_path):
        raise Denied("file_path must be an absolute path")
    given, real = _project_root(environ)
    parts = _components_below(file_path, (given, real))
    for root in WRITABLE_ROOTS.get(role, ()):
        if len(parts) > len(root) and tuple(parts[:len(root)]) == root:
            _check_under_root(real, root, parts[len(root):])
            return
    allowed = ", ".join("/".join(r) for r in WRITABLE_ROOTS.get(role, ())) or "nothing"
    raise Denied(f"{role} may write only under {allowed}")


def _check_under_root(project: str, root: tuple[str, ...], rest: list[str]) -> None:
    """Walk the real path without following symlinks, from the project down."""
    current = project
    # The root itself: every component must be an existing real directory.
    for part in root:
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except OSError as exc:
            raise Denied("writable root does not exist") from exc
        if not stat.S_ISDIR(st.st_mode):
            raise Denied("writable root is redirected or not a directory")
    # Pass 1, lexical: every component below the root, whether or not it
    # exists yet, is checked against the protected names.
    for index, part in enumerate(rest):
        if _is_protected(part, is_dir=index < len(rest) - 1):
            raise Denied(f"{part!r} is reserved for the orchestrator")
    # Pass 2, filesystem: existing directories must be real directories; once
    # a component is missing, the rest is created fresh and cannot be a link.
    for index, part in enumerate(rest):
        last = index == len(rest) - 1
        current = os.path.join(current, part)
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise Denied("cannot inspect the write target") from exc
        if stat.S_ISLNK(st.st_mode):
            raise Denied("symlinks are not writable targets or ancestors")
        if not last:
            if not stat.S_ISDIR(st.st_mode):
                raise Denied("an ancestor of the target is not a directory")
            continue
        if not stat.S_ISREG(st.st_mode):
            raise Denied("existing target is not a regular file")
        if st.st_nlink != 1:
            raise Denied("existing target has other hard links")


def check_lifecycle(tool: str, tool_input: dict[str, object]) -> None:
    if set(tool_input) != LIFECYCLE_TOOLS[tool]:
        raise Denied(f"{tool} input must hold exactly: "
                     + ", ".join(sorted(LIFECYCLE_TOOLS[tool])))
    if not all(isinstance(value, str) for value in tool_input.values()):
        raise Denied(f"{tool} input members must be strings")


def decide(raw: bytes, environ: dict[str, str]) -> None:
    """Return normally to allow; raise Denied to block."""
    event = parse_envelope(raw)
    has_type, has_id = "agent_type" in event, "agent_id" in event
    if not has_type and not has_id:
        return  # main session (orchestrator): not restricted by this guard
    if not (has_type and has_id):
        raise Denied("incomplete subagent identity")
    role, agent_id = event["agent_type"], event["agent_id"]
    if not isinstance(role, str) or not isinstance(agent_id, str) or not agent_id:
        raise Denied("malformed subagent identity")
    allowed = ROLE_TOOLS.get(role)
    if allowed is None:
        raise Denied(f"agent type {role!r} is not an approved SignPort subagent")
    tool = event["tool_name"]
    assert isinstance(tool, str)
    if tool in LIFECYCLE_TOOLS:
        tool_input = event["tool_input"]
        assert isinstance(tool_input, dict)
        check_lifecycle(tool, tool_input)
        return
    if tool not in allowed:
        raise Denied(f"tool {tool!r} is not permitted for {role}")
    if tool in WRITE:
        tool_input = event["tool_input"]
        assert isinstance(tool_input, dict)
        check_write(role, tool_input, environ)


def main() -> int:
    try:
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        decide(raw, dict(os.environ))
    except Denied as exc:
        print(f"SignPort subagent guard: denied: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001 - any guard fault must block
        print(f"SignPort subagent guard: denied: internal error ({type(exc).__name__})",
              file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
