#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Installs the official Node.js distribution after authenticating it (decision D-R08).
# Fails closed: nothing is extracted or executed unless every check below passes.
#
#   1. The release-signing public key is fetched from nodejs/release-keys at a pinned commit
#      (a channel separate from nodejs.org) and must match a pinned SHA-256.
#   2. The key's primary fingerprint must equal the pinned fingerprint, which is listed as a
#      Node.js releaser in the nodejs/node README.
#   3. SHASUMS256.txt must carry a valid detached signature made by that key, verified in an
#      isolated, empty GnuPG home (no ambient keyring, no keyserver).
#   4. The signed manifest must list exactly one SHA-256 for the archive, equal to the pin.
#   5. The archive's SHA-256 must equal the pin before it is extracted.
#   6. The extracted `node --version` must equal the pinned version.
#
# Usage: install-node.sh DEST_DIR [SOURCE_DIR]
#   DEST_DIR    empty or missing directory that receives the extracted distribution.
#   SOURCE_DIR  optional directory holding already downloaded files (same names as upstream:
#               the key file, SHASUMS256.txt, SHASUMS256.txt.sig and the archive). They are
#               verified exactly like downloaded files; used for offline and negative tests.
# Prints the verified bin directory on stdout. In GitHub Actions it is also prepended to PATH.
# Provenance and evidence: docs/release-gates.md ("Build-tool provenance matrix").
set -euo pipefail
umask 077

readonly NODE_VERSION='22.19.0'
readonly NODE_ARCHIVE="node-v${NODE_VERSION}-linux-x64.tar.gz"
readonly NODE_ARCHIVE_SHA256='d36e56998220085782c0ca965f9d51b7726335aed2f5fc7321c6c0ad233aa96d'
readonly NODE_DIST_URL="https://nodejs.org/dist/v${NODE_VERSION}"
# Antoine du Hamel, Node.js releaser (nodejs/node README, "Release keys"); signed v22.19.0.
readonly SIGNER_FPR='5BE8A3F6C8A5C01D106C0AD820B1A390B168D356'
readonly KEY_FILE="${SIGNER_FPR}.asc"
readonly KEY_URL="https://raw.githubusercontent.com/nodejs/release-keys/481637f813e912c4aa3622d7964ab426c97b8e8d/keys/${KEY_FILE}"
readonly KEY_SHA256='5115095e2f8010c75da052ecb1cfb3af630e084f0f8daa93a863557b01b0f90a'

die() { printf 'install-node: %s\n' "$*" >&2; exit 1; }
log() { printf 'install-node: %s\n' "$*" >&2; }

[[ $# -ge 1 && $# -le 2 ]] || die "usage: install-node.sh DEST_DIR [SOURCE_DIR]"
dest=$1
src=${2:-}
[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || die "only Linux x86_64 is pinned"
if [[ -e "$dest" ]] && [[ -n "$(ls -A "$dest")" ]]; then die "destination is not empty: $dest"; fi
for tool in gpg sha256sum tar; do command -v "$tool" >/dev/null || die "missing tool: $tool"; done
[[ -n "$src" ]] || command -v curl >/dev/null || die "missing tool: curl"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"

fetch() { # fetch NAME URL: copy from SOURCE_DIR or download over HTTPS only.
  if [[ -n "$src" ]]; then
    cp -- "$src/$1" "$work/$1" || die "missing source file: $1"
  else
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
      --tlsv1.2 --retry 3 --output "$work/$1" "$2" || die "download failed: $2"
  fi
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# 1-2. Pinned public key, authenticated by content hash and fingerprint.
fetch "$KEY_FILE" "$KEY_URL"
[[ "$(sha256_of "$work/$KEY_FILE")" == "$KEY_SHA256" ]] || die "signing key SHA-256 mismatch"
gpg --batch --quiet --no-autostart --import "$work/$KEY_FILE" 2>/dev/null || die "key import failed"
primary_fprs=$(gpg --batch --no-autostart --with-colons --fingerprint 2>/dev/null \
  | awk -F: '$1=="pub"{want=1; next} $1=="fpr" && want {print $10; want=0}')
[[ "$primary_fprs" == "$SIGNER_FPR" ]] || die "keyring does not hold exactly the pinned key"

# 3. Detached signature over the exact manifest, by the pinned key only.
fetch SHASUMS256.txt "$NODE_DIST_URL/SHASUMS256.txt"
fetch SHASUMS256.txt.sig "$NODE_DIST_URL/SHASUMS256.txt.sig"
status=$(gpg --batch --no-autostart --status-fd 1 --verify \
  "$work/SHASUMS256.txt.sig" "$work/SHASUMS256.txt" 2>/dev/null) || die "manifest signature verification failed"
grep -q '^\[GNUPG:\] GOODSIG ' <<<"$status" || die "manifest signature is not good"
# VALIDSIG field 12 (1-based, after the [GNUPG:] tag) is the primary key fingerprint.
validsig_primary=$(awk '$2=="VALIDSIG"{print $12}' <<<"$status")
[[ "$validsig_primary" == "$SIGNER_FPR" ]] || die "manifest not signed by the pinned key"
log "manifest signature good, primary key $validsig_primary"

# 4. Exactly one entry for the archive, equal to the pin.
mapfile -t entries < <(grep -E "^[0-9a-f]{64}  ${NODE_ARCHIVE//./\\.}\$" "$work/SHASUMS256.txt" || true)
[[ ${#entries[@]} -eq 1 ]] || die "signed manifest has ${#entries[@]} entries for $NODE_ARCHIVE"
[[ "${entries[0]%% *}" == "$NODE_ARCHIVE_SHA256" ]] || die "signed manifest SHA-256 differs from the pin"

# 5. Archive digest before extraction.
fetch "$NODE_ARCHIVE" "$NODE_DIST_URL/$NODE_ARCHIVE"
[[ "$(sha256_of "$work/$NODE_ARCHIVE")" == "$NODE_ARCHIVE_SHA256" ]] || die "archive SHA-256 mismatch"
log "archive SHA-256 verified: $NODE_ARCHIVE_SHA256"

# 6. Extract only now, then check the runtime itself.
mkdir -p "$dest"
tar --extract --gzip --file "$work/$NODE_ARCHIVE" --directory "$dest" \
  --strip-components 1 --no-same-owner --no-same-permissions
bin=$(cd "$dest/bin" && pwd -P)
actual=$("$bin/node" --version)
[[ "$actual" == "v$NODE_VERSION" ]] || die "node reports $actual, expected v$NODE_VERSION"
log "installed $actual at $bin"

if [[ -n "${GITHUB_PATH:-}" ]]; then printf '%s\n' "$bin" >>"$GITHUB_PATH"; fi
printf '%s\n' "$bin"
