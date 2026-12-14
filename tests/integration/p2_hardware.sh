#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Plan P2 D7: the development Hub and Engine of the integration run, for a hardware workstation that reaches
# them as https://localhost:8443 (WSL2 on the same machine, or an SSH tunnel). Same steps as the CI job
# "integration"; development only, synthetic documents only. Needs Linux x86_64 with Docker Engine (not
# Docker Desktop: the Hub container uses the host network), uv, curl and openssl.
#
# Usage: p2_hardware.sh [--reuse-vendor] [--diagnose] EXCHANGE_DIR [OFFICIAL_BASIS_DIR]
#   --reuse-vendor      keep apps/hub/vendor from an earlier run. It is checked against both reviewed
#                       manifests and the lock file before use; a tree that differs is refused, never changed.
#   --diagnose          no campaign: takes EXCHANGE_DIR/certificate.json as far as an authorization, revokes
#                       it and prints which stage refused it, in fixed words. Signs nothing, needs no workstation
#                       and writes nothing into EXCHANGE_DIR. Stop a running campaign first (same ports).
#   EXCHANGE_DIR        outside the repository; the workstation reads and writes files there.
#   OFFICIAL_BASIS_DIR  a directory provisioned with tools/engine-research/interop/signport_interop.py
#                       (init --online-revocation, provision). Without it the policy is synthetic.
#
# Composer downloads are kept in ${XDG_CACHE_HOME:-~/.cache}/signport/composer. Nothing in that directory is
# trusted: the installed tree is compared with the reviewed manifests whatever its source. No credential
# reaches the container, so none is cached.
set -euo pipefail

usage="usage: p2_hardware.sh [--reuse-vendor] [--diagnose] EXCHANGE_DIR [OFFICIAL_BASIS_DIR]"
vendor_mode=
if [[ "${1:-}" == --reuse-vendor ]]; then vendor_mode=--reuse-verified-vendor; shift; fi
mode=campaign
if [[ "${1:-}" == --diagnose ]]; then mode=diagnose; shift; fi
[[ $# -ge 1 && $# -le 2 && "$1" != -* ]] || { echo "$usage" >&2; exit 64; }
root=$(cd "$(dirname "$0")/../.." && pwd)
exchange=$(mkdir -p "$1" && cd "$1" && pwd)
case "$exchange/" in "$root"/*) echo "the exchange directory must be outside the repository" >&2; exit 64 ;; esac
cd "$root"

# Before anything is downloaded or built: say which of the two the operator means.
if [[ -z "$vendor_mode" && ( -e apps/hub/vendor || -L apps/hub/vendor ) ]]; then
  echo "apps/hub/vendor exists. Run again with --reuse-vendor to have it verified and used," >&2
  echo "or remove it yourself for a clean installation." >&2
  exit 1
fi
if [[ -n "$vendor_mode" && ! -d apps/hub/vendor ]]; then
  echo "there is no apps/hub/vendor to reuse; run without --reuse-vendor" >&2
  exit 1
fi
cache="${XDG_CACHE_HOME:-$HOME/.cache}/signport/composer"
(umask 077 && mkdir -p "$cache")
cache=$(cd "$cache" && pwd -P)
case "$cache/" in "$root"/*) echo "the Composer cache must be outside the repository" >&2; exit 64 ;; esac
[[ -O "$cache" ]] || { echo "the Composer cache belongs to another user" >&2; exit 1; }
chmod 700 "$cache"

work=$(mktemp -d)
pg="signport-hardware-pg-$$"
cleanup() {
  docker rm -f "$pg" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

export PHP_IMAGE=signport-hub-runtime:hardware
postgres=postgres@sha256:32f5fdbf4d27ebe0d4552313126a593400f40b21bff207e43617b2305838bce3

bash tools/ci/verify-composer.sh "$work/composer"
docker build --platform linux/amd64 -t "$PHP_IMAGE" apps/hub/docker
docker run --rm --cap-drop ALL --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  -v "$root:/repo" -v "$work/composer:/phar:ro" -v "$cache:/composer-cache" -w /repo/apps/hub \
  -e HOME=/tmp -e COMPOSER_HOME=/tmp/composer-home -e COMPOSER_CACHE_DIR=/composer-cache \
  -e COMPOSER_PHAR=/phar/composer.phar \
  "$PHP_IMAGE" sh tools/install-dependencies.sh ${vendor_mode:+"$vendor_mode"}
(cd apps/engine && uv python install && uv sync --locked)

password=$(openssl rand -hex 16)
docker run -d --name "$pg" -p 127.0.0.1:5432:5432 --tmpfs /var/lib/postgresql \
  -e POSTGRES_USER=signport_hub -e POSTGRES_DB=signport_hub -e POSTGRES_PASSWORD="$password" "$postgres" >/dev/null
for attempt in $(seq 1 60); do
  docker exec "$pg" pg_isready -h 127.0.0.1 -U signport_hub -q && break
  [[ $attempt -lt 60 ]] || { docker logs "$pg"; exit 1; }
  sleep 1
done

# The key of the throwaway authority is never written; the server key stays in the deleted work directory.
uv run --locked --project apps/engine python tests/integration/p2_signing.py pki "$work/run"
DB_PORT=5432 DB_USERNAME=signport_hub DB_DATABASE=signport_hub DB_PASSWORD="$password" SIGNPORT_PHP_IMAGE="$PHP_IMAGE" \
  uv run --locked --project apps/engine python tests/integration/p2_signing.py "$mode" "$work/run" "$exchange" ${2:+"$2"}
