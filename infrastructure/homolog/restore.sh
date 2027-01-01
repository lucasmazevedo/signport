#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# restore.sh FILE: brings back a backup already decrypted (age -d -i KEY signport-....tar.age > FILE), into EMPTY
# volumes. It refuses to overwrite: removing what exists is a separate decision.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
file=${1:?decrypted backup}
export SIGNPORT_ETC=${SIGNPORT_ETC:-/etc/signport}
umask 077
work=$(mktemp -d "$(dirname "$file")/restore.XXXXXX"); trap 'rm -rf "$work"' EXIT
tar -C "$work" -xf "$file"
set -a; . "$here/bases.env"; set +a
mkdir "$work/config"; tar -C "$work/config" -xf "$work/config.tar"
# Another key or password would leave the restored data unreadable. Before the volumes: whoever is about to erase them learns
# it while the data is still there.
for name in hub.env db.env; do
  [[ ! -e $SIGNPORT_ETC/$name ]] || cmp -s "$work/config/$name" "$SIGNPORT_ETC/$name" || { echo "$SIGNPORT_ETC/$name is not the one of the backup; nothing was changed" >&2; exit 1; }
done
for volume in pgdata hubkeys artifacts signed enginestate; do
  docker volume inspect "signport-homolog_$volume" > /dev/null
  left=$(docker run --rm --network none --log-driver none -v "signport-homolog_$volume:/v:ro" "$POSTGRES_IMAGE" ls -A /v)
  [[ -z $left ]] || { echo "the volume signport-homolog_$volume has data; nothing was changed" >&2; exit 1; }
done
# From here until everything was compared, no version may start on this data (release.sh).
: > "$SIGNPORT_ETC/restore-unfinished"
# The version is the one of the backup: with the volumes empty, no other has anything here. It goes last, whole, and what is
# about a change of version does not come back.
put() { cp -p "$work/config/$1" "$SIGNPORT_ETC/$1.new"; mv "$SIGNPORT_ETC/$1.new" "$SIGNPORT_ETC/$1"; }
for path in "$work"/config/*; do
  name=$(basename "$path")
  case $name in attempt | changing | backed-up* | release.env) ;; *) [[ -e $SIGNPORT_ETC/$name ]] || put "$name" ;; esac
done
put release.env
[[ -z ${RELEASE_ROOT:-} ]] || ln -sfn "$here" "$RELEASE_ROOT/app"
set -a; . "$SIGNPORT_ETC/release.env"; set +a
dc() { docker compose -f "$here/compose.yaml" "$@"; }
fingerprint() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -qAt' < "$here/fingerprint.sql"; }
for volume in hubkeys artifacts signed enginestate; do
  docker run --rm --name "signport-restore-$$" --network none --log-driver none -i -v "signport-homolog_$volume:/v" "$POSTGRES_IMAGE" tar -C /v --numeric-owner -xpf - < "$work/$volume.tar"
done
dc up -d --wait db
dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec pg_restore -U signport_hub -d signport_hub --exit-on-error' < "$work/database.dump"
# Before anything can write: every file and every row, against the backup.
for volume in hubkeys artifacts signed enginestate; do
  docker run --rm --name "signport-restore-$$" --network none --log-driver none -i -v "signport-homolog_$volume:/v:ro" "$POSTGRES_IMAGE" tar -C /v --numeric-owner -df - < "$work/$volume.tar" ||
    { echo "the volume $volume differs from the backup; the services were not started" >&2; exit 1; }
done
fingerprint > "$work/restored.txt"
cmp "$work/database.txt" "$work/restored.txt" || { echo 'the database differs from the backup; the services were not started' >&2; exit 1; }
echo "Verified: $(grep -vc '^sequence' "$work/restored.txt") tables, $(cat "$work"/{hubkeys,artifacts,signed,enginestate}.tar | tar -itf - | grep -vc '/$') files."
# The change of version that this restore undoes is over.
rm -f "$SIGNPORT_ETC/attempt" "$SIGNPORT_ETC/changing"
rm "$SIGNPORT_ETC/restore-unfinished"
dc up -d --wait --wait-timeout 180
echo 'Restored.'
