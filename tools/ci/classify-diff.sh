#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Quick CI scope classification for a commit range: `classify-diff.sh BASE HEAD` prints job outputs.
# Fails closed: an unresolvable ref, a failed diff, a failed classifier or output that is not a known
# job flag all exit non-zero and print nothing, so the scope job cannot go green with missing outputs.
set -euo pipefail
[[ $# -eq 2 ]] || { echo "usage: classify-diff.sh BASE HEAD" >&2; exit 2; }
here=$(dirname "${BASH_SOURCE[0]}")
git rev-parse --verify --quiet "$1^{commit}" >/dev/null || { echo "Unresolvable base ref" >&2; exit 1; }
git rev-parse --verify --quiet "$2^{commit}" >/dev/null || { echo "Unresolvable head ref" >&2; exit 1; }
changed=$(git diff --name-only "$1" "$2")
classified=$(bash "$here/classify-changes.sh" <<<"$changed")
while IFS= read -r line; do
  [[ -z "$line" || "$line" =~ ^(desktop|integration|extension)=true$ ]] || { echo "Unexpected classifier output" >&2; exit 1; }
done <<<"$classified"
[[ -z "$classified" ]] || printf '%s\n' "$classified"
