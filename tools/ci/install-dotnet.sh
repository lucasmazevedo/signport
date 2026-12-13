#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Installs the pinned .NET SDK into a project directory (P2-D2, plan P2 §3.1). Nothing is installed
# system-wide. Fails closed: the archive is not extracted unless its SHA-512 equals the pin below,
# which was taken from the official release metadata
# (https://builds.dotnet.microsoft.com/dotnet/release-metadata/10.0/releases.json).
# On Windows, dotnet.exe must also carry a valid Microsoft Authenticode signature before it runs.
#
# Usage: install-dotnet.sh DEST_DIR [SOURCE_DIR]
#   DEST_DIR    empty or missing directory that receives the SDK (normally apps/desktop/.dotnet).
#   SOURCE_DIR  optional directory holding the already downloaded archive (upstream file name). It
#               is verified exactly like a download; used for offline and negative tests.
set -euo pipefail
umask 022

readonly SDK_VERSION='10.0.116'
readonly RUNTIME_VERSION='10.0.16'
readonly BASE_URL="https://builds.dotnet.microsoft.com/dotnet/Sdk/${SDK_VERSION}"

die() { printf 'install-dotnet: %s\n' "$*" >&2; exit 1; }
log() { printf 'install-dotnet: %s\n' "$*" >&2; }

[[ $# -ge 1 && $# -le 2 ]] || die "usage: install-dotnet.sh DEST_DIR [SOURCE_DIR]"
dest=$1
src=${2:-}

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    rid=linux-x64 ext=tar.gz
    sha512=8b338a75393d4e3d1b0fbd9030dacfe6a4c6701c923f9734b92e8716bd44ca95dcf8c0e9278a4950b4295d51d2d1ce09009e9fbfdc5cbb3236f1e2a76b8f4e12 ;;
  Darwin-arm64)
    rid=osx-arm64 ext=tar.gz
    sha512=8f6a01049c7c03bc63c9f879493526974d0de5a40f55f2fbba00189bdeab2d8390a022a2756a744570e31056f81ae848f06e6217e7eba85c46c7a3dc255acbc4 ;;
  MINGW*-x86_64|MSYS*-x86_64)
    rid=win-x64 ext=zip
    sha512=30f0bcc16d8652bf324d8012a868decf11a1f43da9992568d6d9b362ddc65c3b1bd3ed5f91756d94c85078ee49103ee6f7054fe90c9d961cb6c2e3c5ee8e3fdf ;;
  *) die "no pinned SDK for this platform" ;;
esac
readonly archive="dotnet-sdk-${SDK_VERSION}-${rid}.${ext}"

if [[ -e "$dest" ]] && [[ -n "$(ls -A "$dest")" ]]; then die "destination is not empty: $dest"; fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [[ -n "$src" ]]; then
  cp -- "$src/$archive" "$work/$archive" || die "missing source file: $archive"
else
  curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
    --tlsv1.2 --retry 3 --output "$work/$archive" "$BASE_URL/$archive" || die "download failed"
fi

if command -v sha512sum >/dev/null; then actual=$(sha512sum -- "$work/$archive" | cut -d' ' -f1)
else actual=$(shasum -a 512 -- "$work/$archive" | cut -d' ' -f1); fi
[[ "$actual" == "$sha512" ]] || die "SHA-512 mismatch for $archive: expected $sha512, got $actual"
log "SHA-512 verified before extraction"

mkdir -p "$dest"
if [[ "$ext" == zip ]]; then
  # bsdtar shipped with Windows reads zip archives; Git Bash does not always carry unzip.
  "$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -xf "$(cygpath -w "$work/$archive")" -C "$(cygpath -w "$dest")"
  exe="$dest/dotnet.exe"
  signer=$(DOTNET_EXE="$(cygpath -w "$exe")" powershell.exe -NoProfile -NonInteractive -Command \
    '$s = Get-AuthenticodeSignature -LiteralPath $env:DOTNET_EXE; "$($s.Status)|$($s.SignerCertificate.Subject)"' | tr -d '\r')
  [[ "$signer" == 'Valid|'*'O=Microsoft Corporation'* ]] || die "dotnet.exe signature is not a valid Microsoft one: $signer"
  log "Authenticode: $signer"
else
  tar --extract --gzip --file "$work/$archive" --directory "$dest" --no-same-owner
  exe="$dest/dotnet"
fi

export DOTNET_MULTILEVEL_LOOKUP=0 DOTNET_CLI_TELEMETRY_OPTOUT=1
[[ "$("$exe" --list-sdks | cut -d' ' -f1 | tr -d '\r')" == "$SDK_VERSION" ]] || die "unexpected SDK in $dest"
runtimes=$("$exe" --list-runtimes | tr -d '\r')
grep -q "^Microsoft.NETCore.App $RUNTIME_VERSION " <<<"$runtimes" || die "runtime $RUNTIME_VERSION missing"
if [[ "$rid" == win-x64 ]]; then
  grep -q "^Microsoft.WindowsDesktop.App $RUNTIME_VERSION " <<<"$runtimes" || die "desktop runtime $RUNTIME_VERSION missing"
fi

printf 'source=%s\nversion=%s\nruntime=%s\nplatform=%s\nsha512_expected=%s\nsha512_actual=%s\n' \
  "$BASE_URL/$archive" "$SDK_VERSION" "$RUNTIME_VERSION" "$rid" "$sha512" "$actual" | tee "$dest/PROVENANCE.txt"
