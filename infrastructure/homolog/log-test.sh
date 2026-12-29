#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Nothing of the data may be written in the clear outside the working directory of a backup or a restore. A synthetic
# marker goes into every volume, the database and the configuration, and is then looked for in the logs of Docker, in the
# journal and in what the scripts print. The first case is the defect this test exists for: it has to be found.
# After release-test.sh, on a disposable machine: it destroys the volumes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ ${CI:-} == true ]] || { echo 'for a disposable CI runner only' >&2; exit 1; }
: "${SIGNPORT_ETC:?the configuration smoke.sh left}"
set -a; . "$here/bases.env"; . "$SIGNPORT_ETC/release.env"; set +a
fail() { echo "FAILED: $*" >&2; exit 1; }
dc() { docker compose -f "$here/compose.yaml" "$@"; }
sql() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -Atq'; }
umask 077
top=$(mktemp -d); mkdir "$top/bin" "$top/out" "$top/copies" "$top/leaky" "$top/wrong"
age-keygen -o "$top/key" 2> /dev/null; BACKUP_AGE_RECIPIENT=$(age-keygen -y "$top/key"); export BACKUP_AGE_RECIPIENT
marker=SIGNPORT-SYNTHETIC-MARKER-$(openssl rand -hex 16); printf '%s\n' "$marker" > "$top/marker"
began=$(date '+%F %T'); root=$(docker info -f '{{.DockerRootDir}}')
[[ $(docker info -f '{{.LoggingDriver}}') == json-file ]] || fail 'this machine keeps its logs in another place'
# The scripts call this docker: their containers stay, with their logs, and what was asked for is written down.
real=$(command -v docker)
cat > "$top/bin/docker" << SHIM
#!/usr/bin/env bash
if [[ \$1 == run ]]; then
  echo "\$*" >> "$top/runs"; shift; kept=(run --label signport.log-test)
  while (( \$# )); do
    case \$1 in
      --rm) ;;
      --name) if [[ \$2 == signport-backup-check-* ]]; then kept+=(--name "\$2"); fi; shift ;;
      *) kept+=("\$1") ;;
    esac
    shift
  done
  set -- "\${kept[@]}"
fi
exec "$real" "\$@"
SHIM
chmod +x "$top/bin/docker"
watched() { PATH=$top/bin:$PATH "$@"; }
# Many times, because a log cuts a stream into pieces. By standard input: the arguments of a command are logged too.
many() { yes "$marker" | head -n 2000 || true; }
many | dc exec -T hub sh -c 'cat > /signport/log-probe'
many | dc exec -T hub sh -c 'cat > /signport/storage/log-probe'
many | dc exec -T hub sh -c 'cat > /signport/signed/log-probe'
many | dc exec -T engine sh -c 'cat > /signport/engine-state/log-probe'
many > "$SIGNPORT_ETC/log-probe"
sql <<< "create table log_probe as select '$marker' as value from generate_series(1, 2000)"
# MARKERS: never the content, only where it is. What cannot be read is an error, not an absence.
places() {
  local found status
  for _ in 1 2 3 4 5; do      # the files of a running container may change under it
    status=0; found=$(sudo grep -rlFf "$1" "$root/containers" "$top/out") || status=$?
    (( status > 1 )) || break; sleep 1
  done
  (( status <= 1 )) || return 2
  # Into a file: a reader that stops at the first match would break the pipe, and the match would be lost.
  sudo journalctl --sync && sudo journalctl --since "$began" -o cat --no-pager > "$top/journal" || return 2
  status=0; grep -qFf "$1" "$top/journal" || status=$?
  (( status <= 1 )) || return 2
  [[ $status == 1 ]] || found+=' the journal'
  printf '%s' "$found"
}
search() { places "$top/marker" || fail 'the logs could not be read'; }
clean() {   # AFTER
  local found; found=$(search) || exit 1
  [[ -z $found ]] || fail "$1: the content is in $found"
  [[ -s $top/runs ]] || fail "$1: its containers were not seen"
  # A compressed copy would not show the marker: no container of a backup may have a log at all.
  [[ -z $(grep -vF -- '--log-driver none' "$top/runs" || true) ]] || fail "$1: a container ran with a log"
  [[ -z $(find "$top" -mindepth 1 \( -type d \( -name 'work.??????' -o -name 'restore.??????' \) -o -name '*.part' -o -name .stopped \)) ]] || fail "$1: plaintext was left"
  echo "ok: $1, no content in a log and none left open"
}
forget() { docker ps -aq --filter label=signport.log-test | xargs -r docker rm -fv > /dev/null; : > "$top/runs"; }
started() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' signport-homolog-{db,hub,worker,web,engine}-1; }

cp "$here"/* "$top/leaky/"; sed -i 's/ --log-driver none//' "$top/leaky/backup.sh"
if grep -q -- '--log-driver' "$top/leaky/backup.sh"; then fail 'the defect was not put back'; fi
watched "$top/leaky/backup.sh" "$top/copies" > "$top/out/leaky" 2>&1 || { tail -20 "$top/out/leaky"; fail 'the backup with the defect'; }
found=$(search) || exit 1
grep -q "$root/containers" <<< "$found" || fail 'the known defect is not seen: this test proves nothing'
echo 'ok: with a log, the content is found in it'
forget; found=$(search) || exit 1; [[ -z $found ]] || fail 'the marker is somewhere before the test'
printf 'SIGNPORT-SYNTHETIC-CONTROL-%s\n' "$(openssl rand -hex 16)" > "$top/control"; logger < "$top/control"
found=$(places "$top/control") || fail 'the logs could not be read'
[[ $found == *'the journal' ]] || fail 'a line in the journal is not seen'
echo 'ok: and a line of the journal too'

file=$(watched "$here/backup.sh" "$top/copies" 2> "$top/out/backup") || { tail -20 "$top/out/backup"; fail 'no backup'; }
if grep -qFf "$top/marker" "$file"; then fail 'the backup is not encrypted'; fi
clean 'a backup'; forget

cp "$here"/* "$top/wrong/"; echo 'select random();' >> "$top/wrong/fingerprint.sql"
if watched "$top/wrong/backup.sh" "$top/copies" > "$top/out/wrong" 2>&1; then fail 'a dump that does not give the same database was kept'; fi
grep -q 'does not restore to the same database' "$top/out/wrong" || fail 'refused for another reason'
clean 'a backup that fails'; forget

before=$(started); kept=$(ls -l "$top/copies")
if BACKUP_RESERVE_BYTES=900000000000000 watched "$here/backup.sh" "$top/copies" > "$top/out/space" 2>&1; then fail 'a backup without space for it'; fi
grep -q 'no space for a backup' "$top/out/space" || fail 'refused for another reason than the space'
[[ $before == "$(started)" && $kept == "$(ls -l "$top/copies")" ]] || fail 'without space, a service stopped or a copy changed'
clean 'without space, refused before anything stops and with every copy there'; forget

age -d -i "$top/key" -o "$top/backup.tar" "$file"
dc down -v > /dev/null 2>&1
for v in pgdata hubkeys artifacts signed enginestate; do docker volume rm "signport-homolog_$v" > /dev/null; docker volume create "signport-homolog_$v" > /dev/null; done
rm "$SIGNPORT_ETC/hub.env" "$SIGNPORT_ETC/db.env" "$SIGNPORT_ETC/release.env" "$SIGNPORT_ETC/log-probe"
watched "$here/restore.sh" "$top/backup.tar" > "$top/out/restore" 2>&1 || { tail -20 "$top/out/restore"; fail 'the backup does not come back'; }
for path in hub:/signport/log-probe hub:/signport/storage/log-probe hub:/signport/signed/log-probe engine:/signport/engine-state/log-probe; do
  [[ $(dc exec -T "${path%%:*}" grep -cFf - "${path#*:}" < "$top/marker") == 2000 ]] || fail "${path#*:} did not come back"
done
[[ $(sql <<< 'select count(*) from log_probe') == 2000 && $(grep -cFf "$top/marker" "$SIGNPORT_ETC/log-probe") == 2000 ]] || fail 'the database or the configuration did not come back'
clean 'a restore'; forget
dc exec -T hub rm /signport/log-probe /signport/storage/log-probe /signport/signed/log-probe
dc exec -T engine rm /signport/engine-state/log-probe
sql <<< 'drop table log_probe'; rm "$SIGNPORT_ETC/log-probe"
rm -r "${top:?}"
echo 'Log test passed.'
