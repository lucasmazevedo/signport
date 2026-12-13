#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Fails unless every package in the project package folder is pinned: by a packages.lock.json or, for
# the packages the SDK pulls implicitly, by version and hash in eng/implicit-packages.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${NUGET_PACKAGES:?source eng/env.sh first}"

locked=$(find src tests -name packages.lock.json -exec cat {} + \
  | jq -r '.dependencies[] | to_entries[] | select(.value.type != "Project") | "\(.key | ascii_downcase) \(.value.resolved)"' \
  | tr -d '\r' | sort -u)
failed=0
for directory in "$NUGET_PACKAGES"/*/*/; do
  version=$(basename "$directory")
  id=$(basename "$(dirname "$directory")")
  if grep -qxF "$id $version" <<<"$locked"; then continue; fi
  hash=$(tr -d '\r\n' < "$directory$id.$version.nupkg.sha512")
  if grep -qxF "$id $version $hash" <(tr -d '\r' < eng/implicit-packages.txt); then continue; fi
  echo "check-packages: not pinned: $id $version $hash" >&2
  failed=1
done
exit $failed
