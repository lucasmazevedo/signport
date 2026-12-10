# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SPDX-License-Identifier: Apache-2.0
"""PreToolUse guard for SignPort subagents (defense in depth, not a sandbox).

Registered in ``.claude/settings.json`` for every tool call. Claude Code adds
``agent_id`` and ``agent_type`` to hook input when the call comes from a
subagent (or from a session started with ``--agent``) and omits both for the
main session. That contract was observed with Claude Code 2.1.341 and is
documented at https://code.claude.com/docs/en/hooks.

Decision:
- neither field present: the main session (the orchestrator); allowed, so the
  guard never blocks the orchestrator's authorized work;
- only one of the two present, or either malformed: denied;
- a known role: only the tools in its row of ROLE_TOOLS, and writes only to
  resolved paths inside its writable roots;
- any other agent type: denied.

Exit 0 allows the call; exit 2 blocks it and stderr is the reason. The POSIX
wrapper ``subagent-guard.sh`` maps every other outcome to exit 2. The guard
never executes, evaluates or parses commands: it compares tool names and
resolved filesystem paths.
"""

from __future__ import annotations

import json
import os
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

# Repository-relative roots a role may write to. Production code, contracts,
# fixtures, configuration and documentation are outside them.
WRITABLE_ROOTS: dict[str, tuple[str, ...]] = {
    "test-engineer": ("apps/engine/tests", "packages/protocol/tests", "tests"),
}

MAX_INPUT_BYTES = 4 * 1024 * 1024


class Denied(Exception):
    """Raised for any subagent request the guard does not positively allow."""


def _within(path: str, root: str) -> bool:
    return os.path.commonpath([path, root]) == root


def _project_root(environ: dict[str, str]) -> str:
    root = environ.get("CLAUDE_PROJECT_DIR", "")
    if not root or not os.path.isabs(root) or "\x00" in root:
        raise Denied("CLAUDE_PROJECT_DIR is missing or not absolute")
    real = os.path.realpath(root)
    if not os.path.isdir(real):
        raise Denied("CLAUDE_PROJECT_DIR is not a directory")
    return real


def check_write(role: str, tool_input: object, environ: dict[str, str]) -> None:
    if not isinstance(tool_input, dict):
        raise Denied("tool_input is not an object")
    file_path = tool_input.get("file_path")
    if not isinstance(file_path, str) or not file_path:
        raise Denied("file_path is missing")
    if "\x00" in file_path or not os.path.isabs(file_path):
        raise Denied("file_path must be an absolute path")
    project = _project_root(environ)
    # realpath resolves every existing symlink, including a final one, so a
    # link inside a writable root that points elsewhere resolves outside it.
    target = os.path.realpath(file_path)
    for relative in WRITABLE_ROOTS.get(role, ()):
        root = os.path.realpath(os.path.join(project, relative))
        # A root that resolves outside the project is not writable.
        if root == project or not _within(root, project):
            continue
        if target != root and _within(target, root):
            return
    raise Denied(f"{role} may write only under " + ", ".join(WRITABLE_ROOTS.get(role, ("nothing",))))


def decide(raw: bytes, environ: dict[str, str]) -> None:
    """Return normally to allow; raise Denied to block."""
    if len(raw) > MAX_INPUT_BYTES:
        raise Denied("hook input too large")
    try:
        event = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise Denied("malformed hook input") from exc
    if not isinstance(event, dict):
        raise Denied("hook input is not an object")
    if event.get("hook_event_name") != "PreToolUse":
        raise Denied("unexpected hook event")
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
    tool = event.get("tool_name")
    if not isinstance(tool, str) or tool not in allowed:
        raise Denied(f"tool {tool!r} is not permitted for {role}")
    if tool in WRITE:
        check_write(role, event.get("tool_input"), environ)


def main() -> int:
    raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    try:
        decide(raw, dict(os.environ))
    except Denied as exc:
        print(f"SignPort subagent guard: denied: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
