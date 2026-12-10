#!/bin/sh
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SPDX-License-Identifier: Apache-2.0
#
# Fail-closed wrapper for subagent-guard.py (PreToolUse, every tool).
#
# The wrapper does not inspect the hook input: identity is decided only by the
# Python guard after it parses the whole JSON envelope. If the guard cannot
# run (python3 missing, guard file missing, interpreter crash or signal), the
# tool call is blocked for every caller, including the main session, because
# the caller cannot be identified without parsing. Claude Code treats any hook
# exit status other than 2 as non-blocking, so every outcome other than an
# explicit allow (0) is mapped to 2. Recovery: docs/agent-workflow.md §4.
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
python3 -I "$dir/subagent-guard.py"
status=$?
if [ "$status" -eq 0 ]; then
  exit 0
fi
exit 2
