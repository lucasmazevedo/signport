#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Plan P2 D7: the development Hub and Engine of the integration run, for a hardware workstation that reaches
# them as https://localhost:8443 (WSL2 on the same machine, or an SSH tunnel). Same steps as the CI job
# "integration"; development only, synthetic documents only. Needs Linux x86_64 with Docker Engine (not
# Docker Desktop: the Hub container uses the host network), uv, curl and openssl.
#
# Usage: p2_hardware.sh EXCHANGE_DIR [OFFICIAL_BASIS_DIR]
#   EXCHANGE_DIR        outside the repository; the workstation reads and writes files there.
#   OFFICIAL_BASIS_DIR  a directory provisioned with tools/engine-research/interop/signport_interop.py
#                       (init --online-revocation, provision). Without it the policy is synthetic.
set -euo pipefail

[[ $# -ge 1 && $# -le 2 ]] || { echo "usage: p2_hardware.sh EXCHANGE_DIR [OFFICIAL_BASIS_DIR]" >&2; exit 64; }
root=$(cd "$(dirname "$0")/../.." && pwd)
exchange=$(mkdir -p "$1" && cd "$1" && pwd)
case "$exchange/" in "$root"/*) echo "the exchange directory must be outside the repository" >&2; exit 64 ;; esac
cd "$root"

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
  -v "$root:/repo" -v "$work/composer:/phar:ro" -w /repo/apps/hub \
  -e HOME=/tmp -e COMPOSER_HOME=/tmp/composer-home -e COMPOSER_PHAR=/phar/composer.phar \
  "$PHP_IMAGE" sh tools/install-dependencies.sh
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
  uv run --locked --project apps/engine python tests/integration/p2_signing.py campaign "$work/run" "$exchange" ${2:+"$2"}
