#!/bin/sh
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SPDX-License-Identifier: Apache-2.0
#
# Fail-closed wrapper for subagent-guard.py (PreToolUse, every tool).
#
# Main-session calls carry neither "agent_type" nor "agent_id" (Claude Code hook
# contract), so an input containing neither key is allowed here without
# python3; this keeps the orchestrator working if python3 is unavailable. A key
# name can only appear unescaped as "agent_type" when it is a JSON key or an
# exact string value; both cases go to the Python guard.
#
# Claude Code treats any hook exit status other than 2 as a non-blocking error,
# so every outcome for a subagent other than an explicit allow (0) becomes 2: a
# missing python3, a missing guard file, an interpreter crash or a signal.
input=$(cat) || { echo "SignPort subagent guard: denied: cannot read hook input" >&2; exit 2; }
case "$input" in
  *'"agent_type"'* | *'"agent_id"'*) ;;
  *) exit 0 ;;
esac
dir=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) || {
  echo "SignPort subagent guard: denied: cannot locate guard directory" >&2
  exit 2
}
if ! command -v python3 >/dev/null 2>&1; then
  echo "SignPort subagent guard: denied: python3 is unavailable" >&2
  exit 2
fi
if [ ! -f "$dir/subagent-guard.py" ]; then
  echo "SignPort subagent guard: denied: guard script is missing" >&2
  exit 2
fi
printf '%s' "$input" | python3 -I "$dir/subagent-guard.py"
status=$?
if [ "$status" -eq 0 ]; then
  exit 0
fi
exit 2
