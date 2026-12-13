#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Negative controls of plan P2 §3.1. Each tampered input must make the step fail for the stated reason;
# the untampered copy must restore, so the failures are attributable. Works on copies only.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${DOTNET_ROOT:?source eng/env.sh first}"
desktop=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

expect_failure() { # name pattern command...
  local name=$1 pattern=$2 output
  shift 2
  if output=$("$@" 2>&1); then echo "control '$name': expected a failure, got success" >&2; exit 1; fi
  if ! grep -q "$pattern" <<<"$output"; then
    echo "control '$name': failed without '$pattern':" >&2; echo "$output" >&2; exit 1
  fi
  echo "control '$name': failed as required ($pattern)"
}

# 1. An SDK archive whose SHA-512 differs from the pin is never extracted.
mkdir "$work/archive"
for file in linux-x64.tar.gz osx-arm64.tar.gz win-x64.zip; do echo tampered > "$work/archive/dotnet-sdk-10.0.116-$file"; done
expect_failure 'wrong SDK hash' 'SHA-512 mismatch' bash ../../tools/ci/install-dotnet.sh "$work/sdk" "$work/archive"
[[ ! -e "$work/sdk" ]] || { echo "control 'wrong SDK hash': something was extracted" >&2; exit 1; }

# Copies of the restore inputs; global.json is left out so the copy uses the SDK on PATH.
make_copy() {
  local copy=$work/$1
  mkdir -p "$copy"
  tar -C "$desktop" --exclude=.dotnet --exclude=.nuget --exclude=.dotnet-home --exclude=bin --exclude=obj \
    --exclude=global.json -cf - . | tar -C "$copy" -xf -
  echo "$copy"
}

restore() { # directory
  ( cd "$1" && NUGET_PACKAGES="$1/.packages" NUGET_HTTP_CACHE_PATH="$1/.http-cache" \
      DOTNET_NUGET_SIGNATURE_VERIFICATION=true "$DOTNET_ROOT/dotnet" restore tests/SignPort.Core.Tests --locked-mode --no-cache )
}

clean=$(make_copy clean)
restore "$clean" >/dev/null || { echo "positive control: the untampered copy did not restore" >&2; exit 1; }
echo "positive control: untampered copy restores"

# 2. A lock file whose content hash was changed.
lock=$(make_copy lock)
file=$lock/tests/SignPort.Core.Tests/packages.lock.json
jq '(.dependencies["net10.0"]["xunit.v3.assert"].contentHash) = ("A" * 86 + "==")' "$file" > "$file.new"
mv "$file.new" "$file"
expect_failure 'modified lock file' 'NU1403' restore "$lock"

# 3. A repository signing certificate that is not trusted. Whether NuGet enforces this on the current
#    platform is exactly what this control observes (open item O-5).
signer=$(make_copy signer)
sed -E 's/fingerprint="[0-9a-f]{64}"/fingerprint="0000000000000000000000000000000000000000000000000000000000000000"/' \
  "$signer/nuget.config" > "$signer/nuget.config.new"
mv "$signer/nuget.config.new" "$signer/nuget.config"
expect_failure 'untrusted signer' 'NU3034' restore "$signer"
