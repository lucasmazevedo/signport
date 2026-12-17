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
# the caller cannot be identified without parsing. A Python 3 interpreter is found as python3, python or `py -3`, and only if it
# really runs (the Windows Store alias does not). Claude Code treats any hook
# exit status other than 2 as non-blocking, so every outcome other than an
# explicit allow (0) is mapped to 2. Recovery: docs/agent-workflow.md §4.
dir=$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) || {
  echo "SignPort subagent guard: denied: cannot locate guard directory" >&2
  exit 2
}
# Interpreter discovery. POSIX hosts have python3. Windows (Git Bash) usually has `python` or the `py` launcher instead, and the
# Microsoft Store alias named python3 exists on PATH but only prints an install hint. A candidate therefore counts only if it
# really runs Python 3; the first that does is used, and when none does the call is still denied. Discovery never relaxes the
# guard itself: the same guard script decides identity and permission whichever interpreter runs it.
is_python3() {
  "$@" -I -c 'import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1
}
if command -v python3 >/dev/null 2>&1 && is_python3 python3; then
  set -- python3
elif command -v python >/dev/null 2>&1 && is_python3 python; then
  set -- python
elif command -v py >/dev/null 2>&1 && is_python3 py -3; then
  set -- py -3
else
  echo "SignPort subagent guard: denied: python3 is unavailable" >&2
  exit 2
fi
if [ ! -f "$dir/subagent-guard.py" ]; then
  echo "SignPort subagent guard: denied: guard script is missing" >&2
  exit 2
fi
"$@" -I "$dir/subagent-guard.py"
status=$?
if [ "$status" -eq 0 ]; then
  exit 0
fi
exit 2
