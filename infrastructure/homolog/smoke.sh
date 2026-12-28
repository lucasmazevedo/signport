#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Starts the composition on a disposable machine, with generated secrets, and checks it. Never on the server.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ ${CI:-} == true ]] || { echo 'for a disposable CI runner only' >&2; exit 1; }
IMAGE_TAG=$(git -C "$here" rev-parse HEAD); SIGNPORT_ETC=$(mktemp -d)
set -a; . "$here/bases.env"; set +a
export IMAGE_TAG SIGNPORT_ETC
umask 077
password=$(openssl rand -hex 24)
printf 'POSTGRES_USER=signport_hub\nPOSTGRES_DB=signport_hub\nPOSTGRES_PASSWORD=%s\n' "$password" > "$SIGNPORT_ETC/db.env"
sed -e "s|@DB_PASSWORD@|$password|" -e "s|@APP_KEY@|base64:$(openssl rand -base64 32)|" -e 's|@APP_HOST@|app.homolog.test|' \
  -e 's|@CONSOLE_HOST@|console.homolog.test|' "$here/hub.env.template" > "$SIGNPORT_ETC/hub.env"
network() { docker network create "${@:2}" "signport-homolog_$1" > /dev/null; }
network edge --subnet 172.30.10.0/24
network engine --internal --subnet 172.30.40.0/24
network mail --internal --subnet 172.30.50.0/24
network maildesk --subnet 172.30.60.0/24
for v in pgdata hubkeys artifacts signed enginestate; do docker volume create "signport-homolog_$v" > /dev/null; done
dc() { docker compose -f "$here/compose.yaml" "$@"; }
trap 'status=$?; [[ $status == 0 ]] || { dc ps -a; dc logs --tail 40 hub web engine db; }; exit $status' EXIT
dc config -q
out=$(mktemp -d); chmod 777 "$out"
dc run --rm --no-deps -v "$out:/out" engine /venv/bin/python /src/tools/lab/lab_pki.py init --state /signport/engine-state --hub-env /out/token.env
sudo cat "$out/token.env" >> "$SIGNPORT_ETC/hub.env"
dc up -d --wait db
# The reviewed runtime check, except for what differs on purpose: patch version, Debian inventory, no unzip.
runtime=$(dc run --rm --no-deps hub php tools/check-runtime.php 2>&1 || true)
grep -q '^ok   module set' <<< "$runtime" || { echo "$runtime"; exit 1; }
unexpected=$(grep '^FAIL ' <<< "$runtime" | grep -vE '^FAIL (php version|openssl version|unzip present|debian package inventory):' || true)
[[ -z $unexpected ]] || { echo "$unexpected"; exit 1; }
keys() { dc run --rm --no-deps hub sh -c 'cd /signport && find keyring sealing hmac passphrase -type f -exec sha256sum {} + | sort'; }
dc run --rm hub sh /usr/local/bin/signport-init
before=$(keys)
dc run --rm hub sh /usr/local/bin/signport-init      # an update must not fail or rotate keys
[[ -n $before && $(keys) == "$before" ]] || { echo 'a second initialization changed the keys'; exit 1; }
dc up -d --wait --wait-timeout 180
get() { curl -s -o "${3:-/dev/null}" -w '%{http_code}' -H "Host: $1" -H 'X-Forwarded-Proto: https' "http://127.0.0.1:8080$2"; }
expect() { local code; code=$(get "$2" "$3" "${4:-}"); [[ $code == "$1" ]] || { echo "$2$3: $code instead of $1"; exit 1; }; }
page=$(mktemp)
expect 200 app.homolog.test /entrar "$page"
expect 200 console.homolog.test /entrar
expect 404 outro.test /entrar
asset=$(grep -oE '/build/assets/[A-Za-z0-9_.-]+\.js' "$page" | head -1)
[[ -n $asset ]] || { echo 'the page names no script'; exit 1; }
expect 200 app.homolog.test "$asset"
large=$(head -c 100000 /dev/zero | curl -s -o /dev/null -w '%{http_code}' -H 'Host: app.homolog.test' --data-binary @- http://127.0.0.1:8080/entrar)
[[ $large == 413 ]] || { echo "a large body outside the upload routes: $large"; exit 1; }
published=$(docker ps --filter label=com.docker.compose.project=signport-homolog --format '{{.Ports}}' | tr ',' '\n' | grep -e '->' | tr -d ' ' | sort -u)
[[ $published == $'127.0.0.1:8025->8025/tcp\n127.0.0.1:8080->8080/tcp' ]] || { echo "unexpected published ports: $published"; exit 1; }
# What the Engine reaches: itself (the control that the probe works), and neither the internet nor PHP-FPM.
reaches() { dc exec -T engine /venv/bin/python -c 'import socket, sys; s = socket.socket(); s.settimeout(5); print(s.connect_ex((socket.gethostbyname(sys.argv[1]), int(sys.argv[2]))))' "$1" "$2"; }
[[ $(reaches 172.30.40.10 8080) == 0 ]] || { echo 'the probe does not work'; exit 1; }
code=$(reaches 1.1.1.1 443); [[ $code =~ ^[1-9][0-9]*$ ]] || { echo 'the Engine reaches the internet'; exit 1; }
code=$(reaches hub 9000); [[ $code =~ ^[1-9][0-9]*$ ]] || { echo 'the Engine reaches PHP-FPM'; exit 1; }
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
echo 'Smoke test passed.'
