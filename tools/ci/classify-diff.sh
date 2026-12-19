#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Quick CI scope classification for a commit range: `classify-diff.sh BASE HEAD` prints exactly four job outputs
# (desktop, integration, extension, hubweb), each `true` or `false`.
# Fails closed and prints nothing on: an unresolvable ref, a failed diff, a path that is empty or contains a line
# break (it could not be classified safely), a failed classifier, or output that is not exactly the four expected
# lines. A valid empty change list is a success with four `false` values; a failure is a non-zero exit.
# Renames are listed as a deletion plus an addition so the old path is classified too, and paths are read
# NUL-delimited and unquoted, so a non-ASCII or unusual name cannot dodge the anchored expressions.
set -euo pipefail
[[ $# -eq 2 ]] || { echo "usage: classify-diff.sh BASE HEAD" >&2; exit 2; }
here=$(dirname "${BASH_SOURCE[0]}")
git rev-parse --verify --quiet "$1^{commit}" >/dev/null || { echo "Unresolvable base ref" >&2; exit 1; }
git rev-parse --verify --quiet "$2^{commit}" >/dev/null || { echo "Unresolvable head ref" >&2; exit 1; }
list=$(mktemp)
trap 'rm -f "$list"' EXIT
git -c core.quotePath=false diff --no-renames --name-only -z "$1" "$2" >"$list"
if [[ -s "$list" && "$(tail -c 1 "$list" | od -An -tx1 | tr -d ' \n')" != 00 ]]; then
  echo "Change list is not NUL-terminated" >&2
  exit 1
fi
paths=""
while IFS= read -r -d '' path; do
  [[ -n "$path" && "$path" != *$'\n'* && "$path" != *$'\r'* ]] || { echo "Ambiguous path in the change list" >&2; exit 1; }
  paths+="$path"$'\n'
done <"$list"
classified=$(printf '%s' "$paths" | bash "$here/classify-changes.sh")
expected=$'desktop=\nintegration=\nextension=\nhubweb='
count=0
while IFS= read -r line; do
  count=$((count + 1))
  name=$(sed -n "${count}p" <<<"$expected")
  [[ "$line" == "${name}true" || "$line" == "${name}false" ]] || { echo "Unexpected classifier output" >&2; exit 1; }
done <<<"$classified"
[[ "$count" -eq 4 ]] || { echo "Unexpected classifier output" >&2; exit 1; }
printf '%s\n' "$classified"
