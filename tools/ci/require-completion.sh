#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# `require-completion.sh LINE COMMAND [ARGS...]` runs COMMAND, shows its output, and succeeds only when COMMAND exits
# 0 AND its standard output contains LINE as a whole line. A command that exits 0 without having run its checks (for
# example because an entrypoint test did not match) is therefore a failure. The exit status is never taken from a
# pipeline. This guards against a silent no-op; it does not authenticate anything and verifies no provenance.
set -euo pipefail
[[ $# -ge 2 && -n "$1" ]] || { echo "usage: require-completion.sh LINE COMMAND [ARGS...]" >&2; exit 2; }
expected=$1
shift
out=$(mktemp)
trap 'rm -f "$out"' EXIT
status=0
"$@" >"$out" || status=$?
cat "$out"
if [[ "$status" -ne 0 ]]; then
  echo "require-completion: the command failed with status $status" >&2
  exit "$status"
fi
grep -Fxq -- "$expected" "$out" || { echo "require-completion: the command exited 0 without the expected completion line" >&2; exit 1; }
