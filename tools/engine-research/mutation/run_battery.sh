#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Run one targeted mutation battery in an ISOLATED git worktree (never the working tree).
# Usage: tools/engine-research/mutation/run_battery.sh <battery> [mutation ids...]
#   battery: e3e4 | e5a | e5b | e5c | e6a | e6b | e6r | e7b1 | e7b2 | e7b2r | e7c | e9 | e10
# The worktree is created from HEAD and synchronised with the current apps/engine working copy
# (uncommitted changes included), outside the repository, under ${MUT_ROOT:-/tmp/signport-mut}.
set -euo pipefail
battery=$1; shift
repo=$(git rev-parse --show-toplevel)
root=${MUT_ROOT:-/tmp/signport-mut}
wt=$root/wt-$battery
mkdir -p "$root"
[ -d "$wt" ] || git -C "$repo" worktree add --detach -q "$wt" HEAD
rsync -a --delete --exclude .venv --exclude .git "$repo/apps/engine/" "$wt/apps/engine/"
# the Engine's contract tests read the P0 contracts: keep them in step with the working copy too
rsync -a --delete --exclude node_modules "$repo/packages/protocol/" "$wt/packages/protocol/"
(cd "$wt/apps/engine" && uv sync --locked --offline -q)
MUT_ENGINE="$wt/apps/engine" MUT_BACKUP="$root/src-backup-$battery" \
  python3 "$repo/tools/engine-research/mutation/mutate_$battery.py" "$@" | tee "$root/mut_$battery.log"
echo "detected $(grep -c DETECTED "$root/mut_$battery.log")/$(grep -cE 'DETECTED|SURVIVED' "$root/mut_$battery.log")"
# Remove afterwards with: git worktree remove "$wt" (never --force with unsaved changes)
