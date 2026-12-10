#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Obtains Composer 2.11.4 and authenticates it before anything executes it (plan §21, A0S-REV-05, M-A05).
# Fails closed.
#
#   1. composer.phar must have the pinned SHA-256.
#   2. The attestation verifier is the GitHub CLI 2.106.1 binary whose SHA-256 was established beforehand
#      through GitHub's signed APT repository (signing key 7F38BBB59D064DBCB3D84D725612B36462313325), so a
#      freshly downloaded tool is never the authority on itself. The release archive is checked against its
#      own pin before extraction, then the extracted binary against the authenticated one.
#   3. The release attestation must bind the phar to composer/composer, its release workflow, the tag and the
#      commit, in both identity forms (signer workflow and exact certificate identity). A deliberately wrong
#      commit must be rejected, so that a verifier that accepts everything cannot pass.
#
# Usage: verify-composer.sh DEST_DIR
#   DEST_DIR receives composer.phar (verified). GITHUB_TOKEN, if set, is used only to fetch the public
#   attestation bundle from the GitHub API (rate limits); the verifier runs without it.
set -euo pipefail
umask 077

readonly COMPOSER_VERSION='2.11.4'
readonly COMPOSER_SHA256='564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de'
readonly COMMIT='d55fa03e49a8196d671e0a2ad8358b642ae85f2e'
readonly GH_VERSION='2.106.1'
readonly GH_ARCHIVE="gh_${GH_VERSION}_linux_amd64.tar.gz"
readonly GH_ARCHIVE_SHA256='1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d'
readonly GH_BINARY_SHA256='d7c84653fee9e492ca7da25ba8619635e9d7b6d6d7ce3f1f0e0dea67bb61675c'
readonly REPOSITORY='composer/composer'
readonly WORKFLOW='.github/workflows/release.yml'
readonly REF="refs/tags/${COMPOSER_VERSION}"
readonly SAN="https://github.com/${REPOSITORY}/${WORKFLOW}@${REF}"

die() { printf 'verify-composer: %s\n' "$*" >&2; exit 1; }
log() { printf 'verify-composer: %s\n' "$*" >&2; }
fetch() { curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location --max-time 300 --retry 3 -o "$2" "$1"; }

[[ $# -eq 1 ]] || die 'usage: verify-composer.sh DEST_DIR'
dest=$1
mkdir -p "$dest"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fetch "https://getcomposer.org/download/${COMPOSER_VERSION}/composer.phar" "$work/composer.phar"
echo "${COMPOSER_SHA256}  $work/composer.phar" | sha256sum --check --quiet || die 'composer.phar SHA-256 mismatch'
log "composer.phar SHA-256 verified"

fetch "https://github.com/cli/cli/releases/download/v${GH_VERSION}/${GH_ARCHIVE}" "$work/$GH_ARCHIVE"
echo "${GH_ARCHIVE_SHA256}  $work/$GH_ARCHIVE" | sha256sum --check --quiet || die 'gh archive SHA-256 mismatch'
tar -xzf "$work/$GH_ARCHIVE" -C "$work" "gh_${GH_VERSION}_linux_amd64/bin/gh"
gh="$work/gh_${GH_VERSION}_linux_amd64/bin/gh"
echo "${GH_BINARY_SHA256}  $gh" | sha256sum --check --quiet || die 'gh binary is not the authenticated one'
log "verifier gh ${GH_VERSION} matches the authenticated binary"

headers=(-H 'Accept: application/vnd.github+json')
# The token goes through a private file, never through curl's argument list.
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
    printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN" >"$work/auth"
    headers+=(-H "@$work/auth")
fi
curl --proto '=https' --tlsv1.2 --fail --silent --show-error --max-time 120 --retry 3 "${headers[@]}" \
    -o "$work/attestations.json" "https://api.github.com/repos/${REPOSITORY}/attestations/sha256:${COMPOSER_SHA256}"
python3 -I -c '
import json, sys
bundles = [a["bundle"] for a in json.load(open(sys.argv[1]))["attestations"]]
assert bundles, "no attestation bundle"
open(sys.argv[2], "w").write("".join(json.dumps(b, separators=(",", ":")) + "\n" for b in bundles))
' "$work/attestations.json" "$work/bundle.jsonl"

mkdir -p "$work/home"
verify() { # commit, identity flag, identity value
    env -i HOME="$work/home" PATH=/usr/bin:/bin GH_PROMPT_DISABLED=1 GH_NO_UPDATE_NOTIFIER=1 \
        "$gh" attestation verify "$work/composer.phar" --bundle="$work/bundle.jsonl" --repo="$REPOSITORY" \
        "$2=$3" --signer-digest="$1" --source-digest="$1" --source-ref="$REF" \
        --cert-oidc-issuer=https://token.actions.githubusercontent.com \
        --predicate-type=https://slsa.dev/provenance/v1 --deny-self-hosted-runners >/dev/null
}
verify "$COMMIT" --signer-workflow "${REPOSITORY}/${WORKFLOW}@${REF}" || die 'attestation verification failed (workflow form)'
verify "$COMMIT" --cert-identity "$SAN" || die 'attestation verification failed (certificate identity form)'
if verify '0000000000000000000000000000000000000000' --cert-identity "$SAN" 2>/dev/null; then
    die 'negative control passed: the verifier accepted a wrong commit'
fi
log 'release attestation verified (both identity forms; negative control rejected)'

install -m 0444 "$work/composer.phar" "$dest/composer.phar"
