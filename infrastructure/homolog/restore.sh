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
for volume in pgdata hubkeys artifacts signed enginestate; do
  docker volume inspect "signport-homolog_$volume" > /dev/null
  left=$(docker run --rm --network none -v "signport-homolog_$volume:/v:ro" "$POSTGRES_IMAGE" ls -A /v)
  [[ -z $left ]] || { echo "the volume signport-homolog_$volume has data; nothing was changed" >&2; exit 1; }
done
present=$(cd "$SIGNPORT_ETC" && ls hub.env db.env release.env 2> /dev/null || true)
if [[ -n $present ]]; then
  # Another key or password would leave the restored data unreadable; another version, a database it does not know.
  mkdir "$work/config"; tar -C "$work/config" -xf "$work/config.tar"
  for name in hub.env db.env release.env; do
    cmp -s "$work/config/$name" "$SIGNPORT_ETC/$name" || { echo "$SIGNPORT_ETC/$name is not the one of the backup; nothing was changed" >&2; exit 1; }
  done
else
  tar -C "$SIGNPORT_ETC" --skip-old-files -xf "$work/config.tar"
fi
set -a; . "$SIGNPORT_ETC/release.env"; set +a
dc() { docker compose -f "$here/compose.yaml" "$@"; }
fingerprint() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -qAt' < "$here/fingerprint.sql"; }
for volume in hubkeys artifacts signed enginestate; do
  docker run --rm --network none -i -v "signport-homolog_$volume:/v" "$POSTGRES_IMAGE" tar -C /v --numeric-owner -xpf - < "$work/$volume.tar"
done
dc up -d --wait db
dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec pg_restore -U signport_hub -d signport_hub --exit-on-error' < "$work/database.dump"
# Before anything can write: every file and every row, against the backup.
for volume in hubkeys artifacts signed enginestate; do
  docker run --rm --network none -i -v "signport-homolog_$volume:/v:ro" "$POSTGRES_IMAGE" tar -C /v --numeric-owner -df - < "$work/$volume.tar" ||
    { echo "the volume $volume differs from the backup; the services were not started" >&2; exit 1; }
done
fingerprint > "$work/restored.txt"
cmp "$work/database.txt" "$work/restored.txt" || { echo 'the database differs from the backup; the services were not started' >&2; exit 1; }
echo "Verified: $(grep -vc '^sequence' "$work/restored.txt") tables, $(cat "$work"/{hubkeys,artifacts,signed,enginestate}.tar | tar -itf - | grep -vc '/$') files."
dc up -d --wait --wait-timeout 180
echo 'Restored.'
