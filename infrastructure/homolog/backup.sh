#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# backup.sh DIR: database, volumes and configuration in one file encrypted to BACKUP_AGE_RECIPIENT (an age public
# key). The private key never belongs on this machine. Prints the file; sending it elsewhere is the caller's part.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
target=${1:?directory of the encrypted file}
: "${BACKUP_AGE_RECIPIENT:?age public key}"
export SIGNPORT_ETC=${SIGNPORT_ETC:-/etc/signport}
set -a; . "$here/bases.env"; . "$SIGNPORT_ETC/release.env"; set +a
dc() { docker compose -f "$here/compose.yaml" "$@"; }
fingerprint() { dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -qAt' < "$here/fingerprint.sql"; }
umask 077
exec 9> "$target/.backup.lock"; flock -n 9 || { echo "another backup is running" >&2; exit 1; }
# A run cut off by a power loss leaves plaintext behind; under the lock, nothing here is in use.
rm -rf "$target"/work.??????
work=$(mktemp -d "$target/work.XXXXXX")
file=$target/signport-$(date -u +%Y%m%dT%H%M%SZ).tar.age
# The writers stop so that the parts agree with each other, and those that were running come back even if something fails.
running=$(dc ps --services --status running | grep -xE 'hub|worker|engine' || true)
finish() {
  local status=$?
  rm -rf "$work" "$file.part"
  # shellcheck disable=SC2086 # service names
  [[ -z $running ]] || dc start $running > /dev/null 2>&1 || { echo 'the services did not come back' >&2; status=1; }
  exit "$status"
}
trap finish EXIT
dc stop hub worker engine > /dev/null 2>&1
dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec pg_dump -U signport_hub -Fc signport_hub' > "$work/database.dump"
fingerprint > "$work/database.txt"
[[ -s $work/database.txt ]] || { echo "the database has no table" >&2; exit 1; }
for volume in hubkeys artifacts signed enginestate; do
  docker run --rm --network none -v "signport-homolog_$volume:/v:ro" "$POSTGRES_IMAGE" tar -C /v --numeric-owner -cf - . > "$work/$volume.tar"
done
tar -C "$SIGNPORT_ETC" -cf "$work/config.tar" .
tar -C "$work" -cf - . | age -r "$BACKUP_AGE_RECIPIENT" -o "$file.part"
mv "$file.part" "$file"
echo "$file"
