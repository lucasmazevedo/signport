#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# backup.sh DIR: database, volumes and configuration in one file encrypted to BACKUP_AGE_RECIPIENT (an age public
# key). The private key never belongs on this machine, so the content is proven before it is encrypted: the dump is
# restored in a disposable database and compared. Prints the file; keep.sh puts it among the kept ones.
# Refuses, before any service stops, when the disk would not hold it with BACKUP_RESERVE_BYTES (default 5 GB) to spare;
# BACKUP_CHECK_ONLY=1 ends there.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
target=${1:?directory of the encrypted file}
: "${BACKUP_AGE_RECIPIENT:?age public key}"
export SIGNPORT_ETC=${SIGNPORT_ETC:-/etc/signport}
set -a; . "$here/bases.env"; . "$SIGNPORT_ETC/release.env"; set +a
# Then the version recorded here may not be the one of the data.
for mark in restore-unfinished attempt; do [[ ! -e $SIGNPORT_ETC/$mark ]] || { echo "$mark: finish it before a backup; nothing was stopped" >&2; exit 1; }; done
# release.sh restores only plain files with plain names: anything else here would give a backup that is refused when it is needed.
odd=$(LC_ALL=C find "$SIGNPORT_ETC" -mindepth 1 \( ! -type f -o ! -name '[A-Za-z0-9]*' -o -name '*[!A-Za-z0-9._-]*' \))
[[ -z $odd ]] || { printf 'only plain files belong in the configuration; nothing was stopped:\n%s\n' "$odd" >&2; exit 1; }
dc() { docker compose -f "$here/compose.yaml" "$@"; }
fingerprint() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -qAt' < "$here/fingerprint.sql"; }
# Without a log: Docker would write what they print, keys included, a second time and in the clear.
read_volumes() {
  docker run --rm --name "signport-backup-read-$$" --network none --log-driver none -v signport-homolog_hubkeys:/v/hubkeys:ro -v signport-homolog_artifacts:/v/artifacts:ro \
    -v signport-homolog_signed:/v/signed:ro -v signport-homolog_enginestate:/v/enginestate:ro "$POSTGRES_IMAGE" "$@"
}
gone() {   # What a cut left: with -v, because the database of the check has everything in the clear
  local ids
  for _ in $(seq 1 30); do
    ids=$(docker ps -aq --filter 'name=^/?signport-backup-(read|check)-'); [[ -n $ids ]] || return 0
    # shellcheck disable=SC2086 # one that is already going away is not an error
    docker rm -fv $ids > /dev/null 2>&1 || sleep 1
  done
  echo 'containers of an earlier run stay' >&2; return 1
}
umask 077
exec 9> "$target/.backup.lock"; flock -n 9 || { echo "another backup is running" >&2; exit 1; }
# A run cut off by a power loss leaves plaintext behind, in files and in its disposable database; under the lock, nothing
# here is in use.
find "${target:?}" -maxdepth 1 -type d -name 'work.??????' -exec rm -r {} +
gone
work=$(mktemp -d "$target/work.XXXXXX")
file=$target/signport-$(date -u +%Y%m%dT%H%M%SZ).tar.age
# The writers stop so that the parts agree with each other, and those that were running come back even if something fails.
# The list is on disk until they are back: after a power loss, the next run still knows it.
stopped=$target/.stopped
for _ in $(seq 1 60); do ! dc exec -T db pg_isready -q -U signport_hub -d signport_hub 2> /dev/null || break; sleep 1; done
running=$(dc ps --services --status running --status restarting)
# Who stopped them on purpose, before a change of version, starts them too: SERVICES_STAY=1.
if [[ -n ${SERVICES_STAY:-} ]]; then running='' ; rm -f "$stopped"; fi
running=$({ echo "$running"; cat "$stopped" 2> /dev/null || true; } | grep -xE 'hub|worker|engine' | sort -u || true)
finish() {
  local status=$?
  [[ -z ${probe:-} ]] || docker rm -fv "$probe" > /dev/null 2>&1 || true
  rm -rf "$work" "$file.part"
  resume || { echo 'the services did not come back' >&2; status=1; }
  exit "$status"
}
resume() {
  # shellcheck disable=SC2086 # service names
  [[ -z $running ]] || { dc start $running > /dev/null 2>&1 && rm -f "$stopped" && running=; }
}
trap finish EXIT
[[ -z $running ]] || echo "$running" > "$stopped"
# At the most: the open parts and the encrypted file; then that file beside the two copies of it that keep.sh makes (daily
# and weekly). And the database four times: its dump, open and encrypted, and the one of the check with its log. The kept
# copies already count as used, and none is removed to make room.
reserve=${BACKUP_RESERVE_BYTES:-5000000000}
[[ $reserve =~ ^[0-9]+$ ]] || { echo 'BACKUP_RESERVE_BYTES: bytes' >&2; exit 1; }
# A file that goes away while the services still write is not an error; no number is.
files=$(read_volumes sh -c 'du -sk /v 2> /dev/null || true' | cut -f1)
rows=$(dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -Atqc "select pg_database_size(current_database())"')
[[ $files =~ ^[0-9]+$ && $rows =~ ^[0-9]+$ ]] || { echo 'the size of the data is not known; nothing was stopped' >&2; exit 1; }
need=$((3 * files * 1024 + 4 * rows + reserve)); free=$(df --output=avail -B1 "$target" | tail -1)
(( free >= need )) || { echo "no space for a backup: $((free / 1000000)) MB free, $((need / 1000000)) MB needed; nothing was stopped or removed" >&2; exit 1; }
# The database of the check may be on another disk.
disk=$(docker info -f '{{.DockerRootDir}}'); [[ -d $disk ]] || disk=$target
if [[ $(df --output=source "$disk" | tail -1) != "$(df --output=source "$target" | tail -1)" ]]; then
  free=$(df --output=avail -B1 "$disk" | tail -1)
  (( free >= 2 * rows + reserve )) || { echo 'no space for a backup on the disk of Docker; nothing was stopped or removed' >&2; exit 1; }
fi
[[ -z ${BACKUP_CHECK_ONLY:-} ]] || exit 0
since=$SECONDS
dc stop hub worker engine > /dev/null 2>&1
dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec pg_dump -U signport_hub -Fc signport_hub' > "$work/database.dump"
fingerprint > "$work/database.txt"
[[ -s $work/database.txt ]] || { echo "the database has no table" >&2; exit 1; }
for volume in hubkeys artifacts signed enginestate; do
  read_volumes tar -C "/v/$volume" --numeric-owner -cf - . > "$work/$volume.tar"
done
tar -C "$SIGNPORT_ETC" -cf "$work/config.tar" .
resume
echo "stopped for $((SECONDS - since)) s" >&2
for volume in hubkeys artifacts signed enginestate; do tar -tf "$work/$volume.tar" > /dev/null; done
# Its own volume, no network, no port, and gone at the end.
probe=signport-backup-check-$$
docker run -d --name "$probe" --network none --memory 1g --cpus 1 --log-driver none -e POSTGRES_USER=signport_hub -e POSTGRES_DB=signport_hub \
  -e POSTGRES_HOST_AUTH_METHOD=trust "$POSTGRES_IMAGE" postgres -c listen_addresses= > /dev/null
for _ in $(seq 1 60); do
  # Process 1 is the server only after the initialization, which runs a temporary one.
  ! docker exec "$probe" sh -c 'grep -qx postgres /proc/1/comm && pg_isready -q -U signport_hub -d signport_hub' || break
  sleep 1
done
docker exec -i "$probe" pg_restore -U signport_hub -d signport_hub --exit-on-error < "$work/database.dump"
docker exec -i "$probe" psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -qAt < "$here/fingerprint.sql" > "$work/checked.txt"
cmp "$work/database.txt" "$work/checked.txt" >&2 || { echo 'the dump does not restore to the same database; nothing was kept' >&2; exit 1; }
rm "$work/checked.txt"
tar -C "$work" -cf - . | age -r "$BACKUP_AGE_RECIPIENT" -o "$file.part"
sync "$file.part"; mv "$file.part" "$file"
echo "$file"
