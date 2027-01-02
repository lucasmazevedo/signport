#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# release.sh on a real Docker, after transport-test.sh: a change of version that is refused, that fails and that is killed
# in the middle. Whatever happens, the services are up or one command brings them back, with the same data. On a
# disposable machine, whose temporary files go with it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ ${CI:-} == true ]] || { echo 'for a disposable CI runner only' >&2; exit 1; }
: "${SIGNPORT_ETC:?the configuration smoke.sh left}"
fail() { echo "FAILED: $*" >&2; exit 1; }
reserve=${BACKUP_RESERVE_BYTES:-}
RELEASE_ROOT=$(mktemp -d); export RELEASE_ROOT RELEASE_WAIT=180
copies=$(mktemp -d)
safe=$(mktemp -d); age-keygen -o "$safe/key" 2> /dev/null
BACKUP_AGE_RECIPIENT=$(age-keygen -y "$safe/key"); export BACKUP_AGE_RECIPIENT
new=$(git -C "$here" rev-parse HEAD)
old=$(git -C "$here" rev-parse -q --verify 'HEAD^2' || git -C "$here" rev-parse 'HEAD^')
broken=$(printf 'b%.0s' {1..40}) lost=$(printf 'c%.0s' {1..40}) unsafe=$(printf 'd%.0s' {1..40}) migrating=$(printf 'f%.0s' {1..40})
third=$(printf 'a%.0s' {1..40}) slow=$(printf '9%.0s' {1..40})
printf '#!/usr/bin/env bash\nset -euo pipefail\n[[ -n ${BACKUP_CHECK_ONLY:-} || ! -e %q/no-backup ]] || exit 1\n%q/app/backup.sh %q > /dev/null\n' "$copies" "$RELEASE_ROOT" "$copies" > "$copies/backup"
chmod +x "$copies/backup"; export RELEASE_BACKUP=$copies/backup
version() { mkdir -p "$RELEASE_ROOT/versions/$1"; cp -R "$here" "$RELEASE_ROOT/versions/$1/app"; }
images() { local name; for name in hub web engine mail; do docker tag "signport-$name:$new" "signport-$name:$1"; done; }
version "$old"; version "$new"; version "$broken"; version "$unsafe"; version "$migrating"; version "$third"; version "$slow"
images "$broken"; images "$lost"; images "$unsafe"; images "$migrating"; images "$third"; images "$slow"
# Two that never answer, one of them after changing the database, and one whose composition would leave the staging mode.
sed -i "s/' 404 '.*retries: 5.*/' 999 '\"], interval: 2s, retries: 2 }/" "$RELEASE_ROOT/versions/$broken/app/compose.yaml"
grep -q "' 999 '" "$RELEASE_ROOT/versions/$broken/app/compose.yaml" || fail 'the broken version is not broken'
cp "$RELEASE_ROOT/versions/$broken/app/compose.yaml" "$RELEASE_ROOT/versions/$migrating/app/compose.yaml"
cp "$RELEASE_ROOT/versions/$broken/app/compose.yaml" "$RELEASE_ROOT/versions/$third/app/compose.yaml"
mkdir "$safe/image"
cat > "$safe/image/2099_01_01_000000_release_test.php" << 'PHP'
<?php
return new class extends Illuminate\Database\Migrations\Migration {
    public function up(): void { Illuminate\Support\Facades\DB::statement("update release_probe set value = 'changed'"); }
};
PHP
printf 'FROM signport-hub:%s\nCOPY --chmod=644 *.php /app/apps/hub/database/migrations/\n' "$new" > "$safe/image/Dockerfile"
docker build -q -t "signport-hub:$migrating" "$safe/image" > /dev/null
docker tag "signport-hub:$migrating" "signport-hub:$third"      # a second attempt, that knows what the first one changed
sed -i "s/statement(.*/statement('select pg_sleep(30)'); Illuminate\\\\Support\\\\Facades\\\\DB::statement(\"update release_probe set value = 'changed'\"); }/" "$safe/image/2099_01_01_000000_release_test.php"
grep -q 'pg_sleep(30).*changed' "$safe/image/2099_01_01_000000_release_test.php" || fail 'the slow migration is not slow'
docker build -q -t "signport-hub:$slow" "$safe/image" > /dev/null
sed -i 's/^SIGNPORT_OPERATING_MODE=staging$/SIGNPORT_OPERATING_MODE=development/' "$RELEASE_ROOT/versions/$unsafe/app/hub.env.template"

release() { "$here/release.sh" "$@"; }
dc() { IMAGE_TAG=$old docker compose -f "$here/compose.yaml" "$@"; }
set -a; . "$here/bases.env"; set +a
sql() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -Atqc "$0"' "$1"; }
runs() {   # COMMIT AFTER: all of them run, of that version, and the page and the data are there
  local service image
  for service in hub:hub worker:hub web:web engine:engine; do
    image=$(docker inspect -f '{{.State.Status}} {{.Config.Image}}' "signport-homolog-${service%%:*}-1" 2>&1 || true)
    [[ $image == "running signport-${service#*:}:$1" ]] || fail "$2: ${service%%:*} is $image"
  done
  [[ $(curl -s --retry 10 --retry-delay 1 --retry-all-errors -o /dev/null -w '%{http_code}' -H 'Host: app.homolog.test' -H 'X-Forwarded-Proto: https' http://127.0.0.1:8080/entrar) == 200 ]] || fail "$2: no page"
  [[ $(sql 'select value from release_probe') == kept ]] || fail "$2: the data is not there"
  grep -qx "IMAGE_TAG=$1" "$SIGNPORT_ETC/release.env" || fail "$2: another version is recorded"
  [[ ! -e $SIGNPORT_ETC/attempt && ! -e $SIGNPORT_ETC/changing ]] || fail "$2: still marked as unfinished"
  echo "ok: $2"
}
started() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' signport-homolog-{db,hub,worker,web,engine}-1; }
refused() {   # REASON WHAT COMMIT: and nothing stopped, not even for a moment
  local said before; before=$(started)
  if said=$(release up "$3" 2>&1); then fail "$2: accepted"; fi
  grep -q "$1" <<< "$said" || fail "$2, for another reason: $said"
  [[ $before == "$(started)" ]] || fail "$2: a service was stopped"
  runs "$old" "$2 is refused, and no service stopped"
}

printf 'IMAGE_TAG=%s\n' "$old" > "$SIGNPORT_ETC/release.env"
release up "$old" > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'the first version does not start'; }
sql "create table release_probe as select 'kept' as value"
runs "$old" 'the first version runs'

refused 'load the package of' 'a version without its composition' "$lost"
refused 'not in staging mode' 'a version that is not a staging one' "$unsafe"
refused 'are not here' 'a version without images' "$(printf 'e%.0s' {1..40})"

export BACKUP_RESERVE_BYTES=900000000000000
refused 'nothing was stopped' 'a change without space for its backup' "$new"
unset BACKUP_RESERVE_BYTES; [[ -z ${reserve:-} ]] || export BACKUP_RESERVE_BYTES=$reserve

touch "$copies/no-backup"
if release up "$new" > /dev/null 2>&1; then fail 'changed without a backup'; fi
rm "$copies/no-backup"; runs "$old" 'without a backup the current version comes back by itself'

if release up "$broken" > "$copies/log" 2>&1; then fail 'a version that does not start was accepted'; fi
[[ $(cat "$SIGNPORT_ETC/attempt") == "$broken" ]] || { tail -20 "$copies/log"; fail 'the failed change is not recorded'; }
release rollback > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back from a version that does not start'; }
runs "$old" 'from a version that does not start, one command goes back'

# Killed, as by a power loss, at three moments: while the backup runs, right after it, and while the new one starts.
cut() {   # CONDITION COMMAND...
  local pid i
  setsid "${@:2}" > /dev/null 2>&1 & pid=$!
  for (( i = 0; i < 1200; i++ )); do
    if eval "$1"; then break; fi
    kill -0 "$pid" 2> /dev/null || fail 'the change ended before it could be cut off'
    sleep 0.1
  done
  (( i < 1200 )) || fail 'the moment never came'
  kill -9 -- "-$pid"; wait "$pid" 2> /dev/null || true
  while kill -0 -- "-$pid" 2> /dev/null; do sleep 0.1; done
}
plaintext() { find "$copies" -mindepth 1 \( -name 'work.*' -o -name '*.part' -o -name '.stopped' \); }
checking="[[ -n \$(docker ps -q --filter name=signport-backup-check) ]]"
cut "$checking" "$here/release.sh" up "$new"
[[ -n $(plaintext) ]] || fail 'the backup was not cut off in the middle'
[[ $(stat -c %a "$copies"/work.*) == 700 && -z $(find "$copies"/work.* -type f -perm /077) ]] || fail 'others can read the plaintext of a backup that was cut off'
release rollback > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back from a backup that was cut off'; }
[[ -z $(docker ps -aq --filter name=signport-backup-) ]] || fail 'the database of the check, in the clear, stays after a cut'
runs "$old" 'cut off during the backup, one command brings the services back'
# The same cut, and no space when it is tried again: refused, but nobody is left without services, nor without a copy.
cut "$checking" "$here/release.sh" up "$new"
[[ -e $SIGNPORT_ETC/changing && ! -e $SIGNPORT_ETC/attempt ]] || fail 'not cut off during the backup'
made=$(sha256sum "$copies"/signport-*.age)
if said=$(BACKUP_RESERVE_BYTES=900000000000000 "$here/release.sh" up "$new" 2>&1); then fail 'changed without space for the backup'; fi
grep -q 'no space for a backup' <<< "$said" || fail "refused for another reason: $said"
[[ $(sha256sum "$copies"/signport-*.age) == "$made" && -z $(plaintext) ]] || fail 'a copy changed, or plaintext stays'
runs "$old" 'without space after a cut, the services come back and every copy is still there'
# The daily backup, cut off while the services are stopped for it: the next one starts them again.
cut "[[ -s $copies/.stopped && -s \$(echo $copies/work.*/database.dump) ]]" "$here/backup.sh" "$copies"
"$here/backup.sh" "$copies" > /dev/null
[[ -z $(plaintext) && -z $(docker ps -aq --filter name=signport-backup-check) ]] || fail 'the plaintext of a backup that was cut off stays'
runs "$old" 'after a daily backup that was cut off, the next one starts the services and removes the plaintext'

touch "$SIGNPORT_ETC/.hub.env.swp"; before=$(started)
if said=$("$here/backup.sh" "$copies" 2>&1); then fail 'a backup that no restore would take'; fi
rm "$SIGNPORT_ETC/.hub.env.swp"
grep -q 'only plain files' <<< "$said" && [[ $before == "$(started)" ]] || fail "refused for another reason, or after a service stopped: $said"
echo 'ok: a file that a restore would refuse stops the backup before the services'

cut "[[ -e $SIGNPORT_ETC/attempt ]]" "$here/release.sh" up "$new"
release recover > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back from a change that was cut off'; }
runs "$old" 'cut off after the backup, it goes back by the command of the boot'
dc stop hub worker web engine > /dev/null 2>&1
release recover > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'services left stopped are not started'; }
runs "$old" 'services left stopped come back by the same command'
# The script dies and its migration goes on inside Docker: it may not commit under the version that came back.
sleeping="[[ \$(sql \"select count(*) from pg_stat_activity where query like '%pg_sleep(30)%' and pid <> pg_backend_pid()\") == 1 ]]"
cut "$sleeping" "$here/release.sh" up "$slow"
[[ -n $(docker ps -q --filter label=com.docker.compose.oneoff=True) ]] || fail 'the migration died with its script: nothing was proven'
release recover > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back from a migration that was cut off'; }
sleep 35
[[ $(sql "select count(*) from migrations where migration like '2099%'") == 0 && -z $(docker ps -q --filter label=com.docker.compose.oneoff=True) ]] || fail 'a migration whose script was killed was applied'
runs "$old" 'a migration cut off in the middle leaves nothing behind'

cut "docker ps --format '{{.Names}} {{.Image}}' | grep -q 'hub-1 signport-hub:$new'" "$here/release.sh" up "$new"
release up "$new" > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'a change that was cut off does not go on'; }
runs "$new" 'cut off while starting, the same change goes on'
grep -qx "PREVIOUS_TAG=$old" "$SIGNPORT_ETC/release.env" || fail 'the previous version was forgotten'
release rollback > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back'; }
runs "$old" 'and the previous version is one command away'

# A new version that changed the database: the old one may not open it, and the backup made before the change is the way.
# First one that does not start, then one that did.
back() {   # CURRENT VERSION, AFTER
  local said last file stamp
  [[ $(sql 'select value from release_probe') == changed ]] || { tail -20 "$copies/log"; fail 'the version did not change the database'; }
  if said=$(release rollback 2>&1); then fail 'the old version opened a database it does not know'; fi
  grep -q "release.sh empty $1, then" <<< "$said" || fail "the way back is not said: $said"
  # The one the message names: not always the newest.
  stamp=$(cat "$SIGNPORT_ETC/backed-up-$old")
  grep -q "named up to $stamp" <<< "$said" || fail "the backup is not named: $said"
  for file in "$copies"/signport-*.age; do [[ $(basename "$file") > "signport-$stamp.tar.age" ]] || last=$file; done
  age -d -i "$safe/key" -o "$safe/backup.tar" "$last"
  if said=$(release restore "$safe/backup.tar" 2>&1); then fail 'restored over existing data'; fi
  grep -q 'has data; nothing was changed' <<< "$said" || fail "the restore was refused for another reason: $said"
  [[ -e $safe/backup.tar && ! -e $RELEASE_ROOT/restoring ]] || fail 'a refused restore left the wrong files'
  for word in "$unsafe" unfinished; do
    if said=$(release empty "$word" 2>&1); then fail "erased with $word"; fi
    grep -qE 'say the commit|nothing was erased' <<< "$said" || fail "not erased for another reason: $said"
  done
  release empty "$1" > "$copies/log" 2>&1 && release empty "$1" >> "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'the data is not erased, or not twice'; }
  # A boot at this moment does not fill the volumes again.
  if said=$(release recover 2>&1); then fail 'started on erased data'; fi
  grep -q 'did not begin after the data was erased' <<< "$said" || fail "not started for another reason: $said"
  # Cut off in the middle, with the files there and the database still empty: no version starts on it, and no backup is made.
  cut "[[ -n \$(docker ps -q --filter name=signport-homolog-db-1) ]]" "$here/release.sh" restore "$safe/backup.tar"
  for command in "up $old" rollback recover; do
    # shellcheck disable=SC2086 # a command and its argument
    if said=$(release $command 2>&1); then fail "$command on a restore that did not finish"; fi
    grep -q 'a restore did not finish' <<< "$said" || fail "$command refused for another reason: $said"
    [[ ! -e $RELEASE_ROOT/restoring ]] || fail "$command leaves the plaintext of the restore that was cut off"
  done
  if said=$("$here/backup.sh" "$copies" 2>&1); then fail 'a backup of a restore that did not finish'; fi
  grep -q 'restore-unfinished: finish it' <<< "$said" || fail "the backup was refused for another reason: $said"
  release empty "$(sed -n 's/^IMAGE_TAG=//p' "$SIGNPORT_ETC/release.env")" > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'a restore that was cut off is not erased'; }
  [[ -e $safe/backup.tar && ! -e $RELEASE_ROOT/restoring ]] || fail 'the restore that was cut off left the wrong files'
  release restore "$safe/backup.tar" >> "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back by the backup'; }
  runs "$old" "from $2 that changed the database, the backup made before it goes back"
  [[ ! -e $safe/backup.tar && ! -e $RELEASE_ROOT/restoring ]] || fail 'the restore left plaintext'
}
if release up "$migrating" > "$copies/log" 2>&1; then fail 'a version that migrates and does not start was accepted'; fi
# Another attempt over it, that fails too: the backup is still the one from before the first, and no other is made meanwhile.
made=$(ls "$copies"/signport-*.age)
if release up "$third" > "$copies/log" 2>&1; then fail 'the second attempt was accepted'; fi
[[ $(cat "$SIGNPORT_ETC/attempt") == "$third" ]] || { tail -20 "$copies/log"; fail 'the second attempt did not get to start'; }
if said=$("$here/backup.sh" "$copies" 2>&1); then fail 'a backup in the middle of a change'; fi
grep -q 'attempt: finish it' <<< "$said" || fail "the backup was refused for another reason: $said"
[[ $(ls "$copies"/signport-*.age) == "$made" ]] || fail 'a changed database was kept as a backup of the current version'
echo 'ok: a second attempt does not take the place of the backup made before the first'
# Files that only look like a backup: a second spelling of a name, and a copy made in the middle of a change.
mkdir "$safe/forged" "$safe/config"
age -d -i "$safe/key" "$(ls -t "$copies"/signport-*.age | head -1)" | tar -C "$safe/forged" -xf -
cp "$safe/forged/config.tar" "$safe/config.tar"
echo "IMAGE_TAG=\$(touch $safe/ran)" > "$safe/config/release.env"; echo "$old" > "$safe/config/attempt"
for member in release.env ./attempt; do
  why='not a file of'; [[ $member == release.env ]] || why='made in the middle'
  cp "$safe/config.tar" "$safe/forged/config.tar"; tar -C "$safe/config" -rf "$safe/forged/config.tar" "$member"
  tar -C "$safe/forged" -cf "$safe/forged.tar" .
  if said=$(release restore "$safe/forged.tar" 2>&1); then fail "restored with another $member"; fi
  grep -q "refused: $why" <<< "$said" || fail "refused for another reason: $said"
done
[[ ! -e $safe/ran ]] || fail 'a file inside a backup ran as root'
rm -r "${safe:?}/forged" "${safe:?}/config" "$safe/forged.tar" "$safe/config.tar"; echo 'ok: what only looks like a backup is refused'
back "$old" 'a version that does not start and'
cp "$here/compose.yaml" "$RELEASE_ROOT/versions/$migrating/app/compose.yaml"
release up "$migrating" > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'the version that migrates does not start'; }
grep -qx "IMAGE_TAG=$migrating" "$SIGNPORT_ETC/release.env" || fail 'the version that migrated is not the current one'
# Another change over it fails and goes back. Its backup is of the version in between, and not the way to the old one.
if release up "$third" > "$copies/log" 2>&1; then fail 'the change after it was accepted'; fi
[[ -e $SIGNPORT_ETC/backed-up-$migrating ]] || { tail -20 "$copies/log"; fail 'the version in between has no backup'; }
release rollback > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'no way back to the version in between'; }
back "$migrating" 'a version that runs and'

# The first start of a server: no data, no secret, no version. As root, as there.
release empty "$old" > /dev/null 2>&1
rm "$SIGNPORT_ETC/hub.env" "$SIGNPORT_ETC/db.env" "$SIGNPORT_ETC/release.env" "$SIGNPORT_ETC/restore-unfinished"
first() { sudo env RELEASE_ROOT="$RELEASE_ROOT" RELEASE_WAIT="$RELEASE_WAIT" SIGNPORT_ETC="$SIGNPORT_ETC" BACKUP_AGE_RECIPIENT="$BACKUP_AGE_RECIPIENT" \
  APP_HOST=app.homolog.test CONSOLE_HOST=console.homolog.test "$here/release.sh" "$@"; }
# Cut off while the synthetic PKI is made: nobody used it, so it is erased and starts again.
sudo env RELEASE_ROOT="$RELEASE_ROOT" SIGNPORT_ETC="$SIGNPORT_ETC" BACKUP_AGE_RECIPIENT="$BACKUP_AGE_RECIPIENT" APP_HOST=app.homolog.test CONSOLE_HOST=console.homolog.test \
  setsid bash -c 'echo $$ > "$1"; exec "$2" up "$3"' sh "$safe/pid" "$here/release.sh" "$old" > /dev/null 2>&1 &
for (( i = 0; i < 600; i++ )); do [[ -z $(docker ps -q --filter label=com.docker.compose.oneoff=True) ]] || break; sleep 0.1; done
sudo kill -9 -- "-$(sudo cat "$safe/pid")"; wait $! 2> /dev/null || true
for (( i = 0; i < 600; i++ )); do [[ -n $(docker ps -q --filter label=com.docker.compose.oneoff=True) ]] || break; sleep 0.1; done
sudo test ! -e "$SIGNPORT_ETC/release.env" || fail 'the first start was not cut off'
if said=$(first up "$old" 2>&1); then fail 'a first start went on over a PKI that was cut off'; fi
grep -q 'release.sh empty unfinished' <<< "$said" || fail "the way out is not said: $said"
first empty unfinished > "$copies/log" 2>&1 || { tail -20 "$copies/log"; fail 'a first start that was cut off is not erased'; }
[[ -z $(sudo find "$RELEASE_ROOT" -maxdepth 1 -name 'token.*') ]] || fail 'the token of a first start that was cut off stays'
started=$SECONDS
first up "$old" > "$copies/log" 2>&1 || { tail -30 "$copies/log"; fail 'the first start of a server'; }
echo "first start: $((SECONDS - started)) s"
sudo chown -R "$(id -u):$(id -g)" "$SIGNPORT_ETC"
[[ -z $(find "$SIGNPORT_ETC" -type f -name '*.env' -perm /077) ]] || fail 'others can read the secrets of a first start'
sql "create table release_probe as select 'kept' as value"
runs "$old" 'the first start of a server'
sql 'drop table release_probe'
echo 'Release test passed.'
