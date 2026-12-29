#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# How long a backup and a whole restore take with a volume like the one expected in the homologation: 2,000 documents of
# 500 kB and a database of a million rows. After release-test.sh, on a disposable machine: it destroys the volumes, and
# its temporary files go with the machine.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ ${CI:-} == true ]] || { echo 'for a disposable CI runner only' >&2; exit 1; }
: "${SIGNPORT_ETC:?the configuration smoke.sh left}"
set -a; . "$here/bases.env"; . "$SIGNPORT_ETC/release.env"; set +a
dc() { docker compose -f "$here/compose.yaml" "$@"; }
sql() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -Atqc "$0"' "$1"; }
umask 077
# What the machine spends in each phase, once a second: processor, memory and disk.
watch_phase() {
  while :; do echo "$(awk '/^cpu /{print $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat) $(awk '/MemTotal/{t=$2} /MemAvailable/{a=$2} END{print t-a}' /proc/meminfo) $(df --output=used -k /var/lib/docker | tail -1) $(df --output=used -k "$safe" | tail -1)"; sleep 1; done > "$safe/$1.use" & watcher=$!
}
spent() {   # PHASE
  kill "$watcher"; wait "$watcher" 2> /dev/null || true
  awk -v phase="$1" -v cores="$(nproc)" 'NR==1{b=$1; t=$2; m0=$3; d0=$4+$5} {if($3>m)m=$3; if($4+$5>d)d=$4+$5; e=$1; f=$2}
    END{printf "%s: %.0f%% of %d processors, memory up to %d MiB (%d before), disk up to %d MiB more\n", phase, (f>t)?100*(e-b)/(f-t):0, cores, m/1024, m0/1024, (d-d0)/1024/same}' same="$([[ $(df --output=source /var/lib/docker | tail -1) == "$(df --output=source "$safe" | tail -1)" ]] && echo 2 || echo 1)" "$safe/$1.use"
}
safe=$(mktemp -d)
age-keygen -o "$safe/key" 2> /dev/null; BACKUP_AGE_RECIPIENT=$(age-keygen -y "$safe/key"); export BACKUP_AGE_RECIPIENT
# Random content, as encrypted documents are: it does not compress.
dc exec -T hub sh -c 'mkdir -p /signport/storage/volume && cd /signport/storage/volume && head -c 1000000000 /dev/urandom | split -b 500000 -a 4 -d - document-'
sql "create table volume_probe as select n, md5(n::text) as value, now() - n * interval '1 second' as at from generate_series(1, 1000000) n"
sql 'create unique index volume_probe_n on volume_probe (n)'
echo "volume: $(dc exec -T hub sh -c 'ls /signport/storage/volume | wc -l') documents, database of $(sql 'select pg_size_pretty(pg_database_size(current_database()))')"
watch_phase backup; SECONDS=0; file=$("$here/backup.sh" "$safe")
backup=$SECONDS; spent backup > "$safe/spent"; cat "$safe/spent"; size=$(stat -c %s "$file")
# The open parts, the encrypted file and the database of the check: about two and a half times. More is a copy nobody asked for.
extra=$(sed -n 's/.*disk up to \([0-9]*\) MiB more$/\1/p' "$safe/spent"); (( extra * 1048576 < 3 * size )) || { echo 'the backup writes more than it should'; exit 1; }
watch_phase restore; SECONDS=0; age -d -i "$safe/key" -o "$safe/backup.tar" "$file"
dc down -v > /dev/null 2>&1
for v in pgdata hubkeys artifacts signed enginestate; do docker volume rm "signport-homolog_$v" > /dev/null; docker volume create "signport-homolog_$v" > /dev/null; done
rm "$SIGNPORT_ETC/hub.env" "$SIGNPORT_ETC/db.env" "$SIGNPORT_ETC/release.env"
"$here/restore.sh" "$safe/backup.tar"
restore=$SECONDS; spent restore
[[ $(dc exec -T hub sh -c 'ls /signport/storage/volume | wc -l') -eq 2000 ]] || { echo 'documents are missing'; exit 1; }
[[ $(sql 'select count(*) from volume_probe') == 1000000 ]] || { echo 'rows are missing'; exit 1; }
echo "backup: $backup s, $size bytes; restore, from the encrypted copy to every service up: $restore s"
(( restore < 7200 )) || { echo 'above the two hours of the objective'; exit 1; }
# The directories the two scripts work in, not the measurements above (restore.use).
left=$(find "$safe" -type d \( -name 'work.??????' -o -name 'restore.??????' \)); [[ -z $left ]] || { echo "plaintext was left: $left"; exit 1; }
echo 'Volume test passed.'
