#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Starts the composition on a disposable machine, with generated secrets, and checks it. Never on the server.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ ${CI:-} == true ]] || { echo 'for a disposable CI runner only' >&2; exit 1; }
IMAGE_TAG=$(git -C "$here" rev-parse HEAD); SIGNPORT_ETC=${SIGNPORT_ETC:-$(mktemp -d)}
set -a; . "$here/bases.env"; set +a
export IMAGE_TAG SIGNPORT_ETC
umask 077
printf 'IMAGE_TAG=%s\n' "$IMAGE_TAG" > "$SIGNPORT_ETC/release.env"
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
trap 'status=$?; [[ $status == 0 ]] || { dc ps -a; dc logs --tail 40 hub web engine db mail; }; exit $status' EXIT
dc config -q
out=$(mktemp -d); chmod 777 "$out"
dc run --rm --no-deps -v "$out:/out" engine /venv/bin/python /src/tools/lab/lab_pki.py init --state /signport/engine-state --hub-env /out/token.env
sudo cat "$out/token.env" >> "$SIGNPORT_ETC/hub.env"
safe=$(mktemp -d)
age-keygen -o "$safe/key" 2> /dev/null
BACKUP_AGE_RECIPIENT=$(age-keygen -y "$safe/key"); export BACKUP_AGE_RECIPIENT
"$here/issuer.sh" seal "$safe/issuer.age"
if "$here/issuer.sh" check 2> /dev/null; then echo 'the check does not see the issuing key'; exit 1; fi
if openssl genpkey -algorithm RSA 2> /dev/null | openssl pkey -pubout | "$here/issuer.sh" remove 2> /dev/null; then echo 'removed without proof'; exit 1; fi
age -d -i "$safe/key" "$safe/issuer.age" | openssl pkey -pubout | "$here/issuer.sh" remove
dc up -d --wait db
# The reviewed runtime check, except for what differs on purpose: Debian inventory, no unzip.
runtime=$(dc run --rm --no-deps hub php tools/check-runtime.php 2>&1 || true)
grep -q '^ok   module set' <<< "$runtime" || { echo "$runtime"; exit 1; }
unexpected=$(grep '^FAIL ' <<< "$runtime" | grep -vE '^FAIL (unzip present|debian package inventory):' || true)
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
# The running Engine cannot issue a certificate; the sealed key still can.
"$here/issuer.sh" check
openssl req -new -newkey rsa:2048 -nodes -keyout "$safe/signer.key" -subj /CN=request -out "$safe/signer.csr" 2> /dev/null
age -d -i "$safe/key" "$safe/issuer.age" | "$here/issuer.sh" issue "$safe/signer.csr" "$safe/signer.cer"
dc exec -T engine cat /signport/engine-state/intermediate.pem > "$safe/intermediate.pem"
openssl x509 -inform DER -in "$safe/signer.cer" -out "$safe/signer.pem"
openssl verify -partial_chain -trusted "$safe/intermediate.pem" "$safe/signer.pem"
# Staging, and what it refuses: authorizations of a signature, and any change around it.
for action in issue replay consume revoke start_attempt; do
  if refused=$(dc exec -T hub php artisan signport:gate:check "$action" 2>&1); then echo "staging allows $action"; exit 1; fi
  grep -q 'staging mode' <<< "$refused" || { echo "$action refused for another reason: $refused"; exit 1; }
done
for change in APP_DEBUG=true APP_ENV=local SIGNPORT_OPERATING_MODE=development SIGNPORT_REGISTRATION=open SIGNPORT_STAGING_ORIGINS= SIGNPORT_LAB_FINALIZATION=true; do
  if refused=$(dc run --rm --no-deps -T -e "$change" hub php artisan signport:secrets:rotate hmac 2>&1); then echo "staging opens with $change"; exit 1; fi
  grep -q staging <<< "$refused" || { echo "refused for another reason with $change: $refused"; exit 1; }
done
docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'
# Not killed under a small load (the peak below counts cache, so it may touch the limit): pages through PHP-FPM, and documents read by the Engine at the same time.
seq 400 | xargs -P 12 -I{} curl -s -o /dev/null -w '%{http_code}\n' -H 'Host: app.homolog.test' -H 'X-Forwarded-Proto: https' http://127.0.0.1:8080/entrar | sort | uniq -c | tee "$page.load" &
dc exec -T engine /venv/bin/python - <<'EOF'
import concurrent.futures, hashlib, json, pathlib, sys, time, urllib.request, uuid
sys.path[:0] = ["/src/apps/engine/src", "/src/apps/engine/tests"]
from support.pdfs import synthetic_pdf
token, pdf = json.loads(pathlib.Path("/signport/engine-state/instance.json").read_text())["token"], synthetic_pdf()
def call(path, body=None):
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json", "Idempotency-Key": uuid.uuid4().hex}
    data = None if body is None else json.dumps(body).encode()
    return json.load(urllib.request.urlopen(urllib.request.Request("http://172.30.40.10:8080" + path, data, headers), timeout=130))
def one(_):
    ref = f"originals/{uuid.uuid4()}/{uuid.uuid4()}.pdf"
    path = pathlib.Path("/signport/storage", ref); path.parent.mkdir(parents=True); path.write_bytes(pdf)
    started, found = time.time(), call("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": hashlib.sha256(pdf).hexdigest()})
    while (report := call("/v1/pdf/validations/" + found["validation_id"]))["status"] not in ("completed", "failed"): time.sleep(0.2)
    return report["status"], time.time() - started
with concurrent.futures.ThreadPoolExecutor(3) as pool: done = list(pool.map(one, range(24)))
assert all(status == "completed" for status, _ in done), done
print(f"Engine: 24 documents, 3 at a time, slowest {max(t for _, t in done):.1f} s")
EOF
wait $!
[[ $(awk '{print $1, $2}' "$page.load") == '400 200' ]] || { echo 'pages failed under load'; exit 1; }
for service in db hub worker web engine; do
  [[ $(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "signport-homolog-$service-1") == 'false 0' ]] || { echo "$service was killed or restarted"; exit 1; }
  echo "peak $service $(( $(dc exec -T $service cat /sys/fs/cgroup/memory.peak) / 1048576 )) MiB of $(( $(docker inspect -f '{{.HostConfig.Memory}}' "signport-homolog-$service-1") / 1048576 ))"
done
# The whole way back: an encrypted backup, everything destroyed, and the same installation again.
sql() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -Atqc "$0"' "$1"; }
[[ $(sql 'select environment from installation') == staging ]] || { echo 'the installation is not a staging one'; exit 1; }
sql "create table restore_probe as select 'kept' as value"
dc exec -T hub sh -c 'echo kept > /signport/storage/restore-probe; head -c 300000 /dev/urandom > /signport/storage/restore-probe.bin'
dc exec -T hub sh -c 'echo kept > /signport/signed/restore-probe'
# The Engine starts healthy on an empty volume, with another PKI and token: its state is compared, not its health.
engine_state() { dc exec -T engine sha256sum /signport/engine-state/instance.json; }
# A message goes from the Hub to the test mailbox, which only this machine can read.
dc exec -T hub php -r '$s = stream_socket_client("tcp://mail:1025"); foreach (["", "HELO hub\r\n", "MAIL FROM:<a@signport.test>\r\n", "RCPT TO:<b@signport.test>\r\n", "DATA\r\n", "Subject: smoke\r\n\r\nsmoke\r\n.\r\n"] as $line) { fwrite($s, $line); if (! preg_match("/^[23]/", (string) fgets($s))) { exit(1); } }' \
  || { echo 'the test mailbox refused a message'; exit 1; }
curl -sf http://127.0.0.1:8025/api/v1/messages | jq -e '.messages[] | select(.Subject == "smoke")' > /dev/null || { echo 'the message is not in the test mailbox'; exit 1; }
engine_before=$(engine_state)
installation=$(dc exec -T hub php artisan signport:installation:show --no-ansi)
[[ -n $installation ]]
# No container reaches a directory of the server, where the copies are kept.
[[ -z $(docker ps -aq --filter label=com.docker.compose.project=signport-homolog | xargs docker inspect -f '{{range .Mounts}}{{if ne .Type "volume"}}{{.Source}} {{end}}{{end}}' | tr -d ' \n') ]] || { echo 'a container mounts a directory of the host'; exit 1; }
running() { [[ $(dc ps --services --status running | sort | tr '\n' ' ') == 'db engine hub mail web worker ' ]] || { echo "$1: not every service is running"; exit 1; }; }
mkdir -p "$safe/kept" "$safe/other"
# A dump that does not give the same database back is no backup.
cp "$here"/* "$safe/other/"; echo 'select random();' >> "$safe/other/fingerprint.sql"
refused=$("$safe/other/backup.sh" "$safe/kept" 2>&1) && { echo 'a backup that does not restore was kept'; exit 1; }
grep -q 'does not restore to the same database' <<< "$refused" || { echo "refused for another reason: $refused"; exit 1; }
[[ -z $(find "$safe/kept" -name 'signport-*' -o -name 'work.*') && -z $(docker ps -aq --filter name=signport-backup-check) ]] || { echo 'a refused backup left something'; exit 1; }
running 'after a refused backup'
file=$("$here/backup.sh" "$safe")
running 'after a backup'
"$here/keep.sh" add "$safe/kept" daily "$file"
file=$(find "$safe/kept/daily" -name '*.tar.age')
"$here/keep.sh" check "$safe/kept"
if tar -tf "$file" > /dev/null 2>&1; then echo 'the backup is not encrypted'; exit 1; fi
age -d -i "$safe/key" -o "$safe/backup.tar" "$file"
refused=$("$here/restore.sh" "$safe/backup.tar" 2>&1) && { echo 'a restore overwrote existing data'; exit 1; }
grep -q 'has data; nothing was changed' <<< "$refused" || { echo "refused for another reason: $refused"; exit 1; }
# A new version that migrates the database and then has to go: an older one does not know the new schema, so the way
# back is the backup taken before it.
docker build -q -t signport-hub:next - > /dev/null <<EOF
FROM signport-hub:$IMAGE_TAG
USER root
RUN printf '<?php return new class extends Illuminate\\\\Database\\\\Migrations\\\\Migration { public function up(): void { Illuminate\\\\Support\\\\Facades\\\\DB::statement("create table next_version (id int)"); } };' > database/migrations/2099_01_01_000000_next_version.php
USER www-data
EOF
for name in web engine mail; do docker tag "signport-$name:$IMAGE_TAG" "signport-$name:next"; done
(export IMAGE_TAG=next; dc run --rm hub sh /usr/local/bin/signport-init; dc up -d --wait --wait-timeout 180)
sql 'drop table restore_probe'
[[ $(sql "select to_regclass('next_version')") == next_version ]] || { echo 'the new version did not migrate'; exit 1; }
dc down -v > /dev/null 2>&1
for v in pgdata hubkeys artifacts signed enginestate; do docker volume rm "signport-homolog_$v" > /dev/null; docker volume create "signport-homolog_$v" > /dev/null; done
rm "$SIGNPORT_ETC"/*.env
started=$SECONDS
"$here/restore.sh" "$safe/backup.tar"
[[ $(sql 'select value from restore_probe') == kept && $(dc exec -T hub cat /signport/storage/restore-probe /signport/signed/restore-probe) == $'kept\nkept' ]] || { echo 'data is missing after the restore'; exit 1; }
[[ $(keys) == "$before" && $(dc exec -T hub php artisan signport:installation:show --no-ansi) == "$installation" ]] || { echo 'another installation came back'; exit 1; }
[[ $(sql "select to_regclass('next_version') is null") == t && $(docker inspect -f '{{.Config.Image}}' signport-homolog-hub-1) == "signport-hub:$IMAGE_TAG" ]] || { echo 'the previous version did not come back'; exit 1; }
[[ -n $engine_before && $(engine_state) == "$engine_before" ]] || { echo 'the Engine came back with another state'; exit 1; }
expect 200 app.homolog.test /entrar
docker images --format '{{.Repository}} {{.Size}}' | grep '^signport-'
echo "Restored in $((SECONDS - started)) s; encrypted backup of $(stat -c %s "$file") bytes."
echo 'Smoke test passed.'
