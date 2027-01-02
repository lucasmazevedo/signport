#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Which version runs on the server, and how it changes. Whoever calls it holds the only lock.
#   release.sh load DIR COMMIT SUM   imports a package of package.sh and keeps the composition of that commit
#   release.sh up COMMIT             the first start, or a change of version: everything that may refuse comes before
#                                    any service stops, and a backup comes before the new version
#   release.sh rollback              from a change that failed, to the current version; otherwise to the previous one
#   release.sh restore FILE          a decrypted backup into empty volumes, with the composition of the version that made
#                                    it. FILE is plaintext: it is removed once it is restored.
#   release.sh recover               after a boot or a cut: finishes going back, or starts what was left stopped
#   release.sh empty COMMIT          ERASES the data of the installation, for a restore. COMMIT is the current version;
#                                    "unfinished" is a first start that never ended, and only that
#   release.sh gate                  the configuration really is the staging mode of ADR-0026
# RELEASE_ROOT has versions/COMMIT/app and the link app; RELEASE_BACKUP is the command that backs up before a new version.
set -euo pipefail
root=${RELEASE_ROOT:?directory of the versions}
etc=${SIGNPORT_ETC:-/etc/signport}; export SIGNPORT_ETC=$etc
app=$root/app versions=$root/versions
wait=${RELEASE_WAIT:-300}
die() { echo "$*" >&2; exit 1; }
[[ ! -r $app/bases.env ]] || { set -a; . "$app/bases.env"; set +a; }
[[ ! -r $etc/release.env ]] || { set -a; . "$etc/release.env"; set +a; }
dc() { docker compose -f "$app/compose.yaml" "$@"; }
start() { dc up -d --wait --wait-timeout "$wait"; }
complete() { [[ $1 =~ ^[0-9a-f]{40}$ ]] || die 'a version is a whole commit SHA'; }

gone() {   # What a cut left: with -v, because the database of the check has everything in the clear
  local ids
  for _ in $(seq 1 30); do
    ids=$(docker ps -aq --filter 'name=^/?signport-backup-(read|check)-' --filter 'name=^/?signport-restore-'); [[ -n $ids ]] || return 0
    # shellcheck disable=SC2086 # one that is already going away is not an error
    docker rm -fv $ids > /dev/null 2>&1 || sleep 1
  done
  echo 'containers of an earlier run stay' >&2; return 1
}
# Plaintext of a run that was killed: a restore, or the token of a first start.
tidy() { rm -rf "${root:?}/restoring" "${root:?}"/token.??????; }
# A container belongs to Docker, not to the script that asked for it: a migration whose script was killed would still commit.
settle() {
  gone
  docker ps -aq --filter label=com.docker.compose.project=signport-homolog --filter label=com.docker.compose.oneoff=True | xargs -r docker rm -f > /dev/null
  tidy
}
whole() { tidy; [[ ! -e $etc/restore-unfinished ]] || die 'refused: a restore did not finish, or did not begin after the data was erased. release.sh empty COMMIT, then release.sh restore FILE'; }

copy='' staging=''
finish() {
  local status=$?
  [[ -z $copy ]] || rm -r "${copy:?}"
  [[ -z $staging ]] || rm -r "${staging:?}"
  if [[ -n ${1:-} ]]; then
    rm -r "${1:?}"
    [[ $status == 0 ]] || echo 'not restored; the decrypted file you gave is still there, in clear' >&2
  fi
  exit "$status"
}
load() {
  local from=${1:?directory} sha=${2:?commit} sums=${3:?SHA-256 of SHA256SUMS} name
  complete "$sha"; [[ $sums =~ ^[0-9a-f]{64}$ ]] || die 'the whole SHA-256'
  [[ ! -e $versions/$sha ]] || die "version $sha is already here"
  trap finish EXIT
  # A copy only root can change: the source belongs to another user, who could change it after the check.
  copy=$(mktemp -d)
  for name in SHA256SUMS app.tar.gz images.tar.gz layers.txt manifest.txt; do
    [[ -f $from/$name && ! -L $from/$name ]] || die "refused: $name is missing"
    cp "$from/$name" "$copy/"
  done
  [[ $(sha256sum < "$copy/SHA256SUMS" | cut -d' ' -f1) == "$sums" ]] || die 'refused: not the package that was verified'
  ( cd "$copy" && sha256sum --quiet -c SHA256SUMS ) > /dev/null 2>&1 || die 'refused: the package is damaged'
  mkdir "$copy/app"; tar -C "$copy/app" --no-same-owner -xzf "$copy/app.tar.gz"
  # Everything but the name is ready before the images come in.
  mkdir -p "$versions"; chmod 700 "$versions"
  staging=$(mktemp -d "$versions/new.XXXXXX")
  cp -R "$copy/app/infrastructure/homolog" "$staging/app"; cp "$copy/manifest.txt" "$staging/"
  bash "$copy/app/infrastructure/homolog/package.sh" load "$copy" "$sha" "$sums"
  mv "$staging" "$versions/$sha"; staging=''
}

# The composition and the scripts are those of the version that runs, never of another one.
choose() {
  [[ -r $versions/$1/app/compose.yaml ]] || die "load the package of $1 first"
  ln -sfn "$versions/$1/app" "$app"
  set -a; . "$app/bases.env"; set +a
}

# Made on the server, never printed, never written over.
secrets() {
  umask 077
  if [[ ! -e $etc/db.env ]]; then
    printf 'POSTGRES_USER=signport_hub\nPOSTGRES_DB=signport_hub\nPOSTGRES_PASSWORD=%s\n' "$(openssl rand -hex 24)" > "$etc/db.env.new"
    mv "$etc/db.env.new" "$etc/db.env"
  fi
  if [[ ! -e $etc/hub.env ]]; then
    local password; password=$(sed -n 's/^POSTGRES_PASSWORD=//p' "$etc/db.env")
    sed -e "s|@DB_PASSWORD@|$password|" -e "s|@APP_KEY@|base64:$(openssl rand -base64 32)|" \
      -e "s|@APP_HOST@|${APP_HOST:?}|" -e "s|@CONSOLE_HOST@|${CONSOLE_HOST:?}|" "$app/hub.env.template" > "$etc/hub.env.new"
    mv "$etc/hub.env.new" "$etc/hub.env"
  fi
}

# ADR-0026: on a server only staging, and never development, with or without a list of addresses.
staging_text() {   # exactly one assignment of each name, with that value
  local name
  for name in SIGNPORT_OPERATING_MODE APP_ENV; do
    [[ $(grep -cE "^[[:space:]]*(export[[:space:]]+)?${name}[[:space:]]*=" <<< "$1") == 1 ]] && grep -qx "$name=staging" <<< "$1" || return 1
  done
}
gate() {   # [DIRECTORY COMMIT]: of a version that is not chosen yet
  local app=${1:-$app} IMAGE_TAG=${2:-${IMAGE_TAG:-none}}
  staging_text "$(cat "$app/hub.env.template")" || die 'refused: the template of the commit is not in staging mode (ADR-0026)'
  [[ -e $etc/hub.env ]] || return 0
  staging_text "$(cat "$etc/hub.env")" || die "refused: $etc/hub.env is not in staging mode (ADR-0026)"
  # What the containers really receive, wherever it comes from. Nothing is printed.
  ( set -a; . "$app/bases.env"; export IMAGE_TAG; dc config --format json ) | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
ok = all(services[s]["environment"].get(k) == "staging" for s in ("hub", "worker") for k in ("SIGNPORT_OPERATING_MODE", "APP_ENV"))
sys.exit(not ok)' || die 'refused: the composition does not end in staging mode (ADR-0026)'
}

# A version that does not know the applied migrations may not open the database: the way back is the backup.
knows_schema() {
  local applied known unknown
  dc up -d --wait db > /dev/null
  applied=$(dc exec -T db sh -c 'PGPASSWORD=$POSTGRES_PASSWORD exec psql -U signport_hub -d signport_hub -v ON_ERROR_STOP=1 -Atqc "select migration from migrations"')
  known=$(docker run --rm --network none --entrypoint ls "signport-hub:$1" database/migrations | sed 's/\.php$//')
  [[ -n $applied && -n $known ]] || die 'the migrations could not be compared'
  unknown=$(comm -23 <(sort <<< "$applied") <(sort <<< "$known"))
  [[ -z $unknown ]] || die "refused: version $1 does not know migrations that were applied. The way back is the newest backup of $1 (named up to $(cat "$etc/backed-up-$1" 2> /dev/null || echo 'its time')). release.sh restore FILE first: it must refuse only because there is data. Then release.sh empty ${IMAGE_TAG:-COMMIT}, then release.sh restore FILE again"
}

initialize() {
  secrets
  # The synthetic PKI and the Engine's token, once. The token goes straight to hub.env.
  if ! grep -q '^ENGINE_SERVICE_TOKEN=' "$etc/hub.env"; then
    local tmp; tmp=$(mktemp -d "$root/token.XXXXXX"); chown 33:33 "$tmp"
    dc run --rm --no-deps -v "$tmp:/out" engine /venv/bin/python /src/tools/lab/lab_pki.py init --state /signport/engine-state --hub-env /out/token.env ||
      { rm -r "${tmp:?}"; die 'the synthetic PKI was not made. If an earlier first start was cut off: release.sh empty unfinished, then up again'; }
    cat "$tmp/token.env" >> "$etc/hub.env"; rm -r "${tmp:?}"
  fi
  # The issuing key is sealed for the maintainer. The original leaves only with the proof that the copy opens (issuer.sh).
  [[ -e $etc/issuer.age ]] || bash "$app/issuer.sh" seal "$etc/issuer.age"
}

up() {
  local tag=${1:?commit} current=${IMAGE_TAG:-} status=0
  complete "$tag"
  # Everything that may refuse comes before any service stops.
  docker image inspect "signport-hub:$tag" "signport-web:$tag" "signport-engine:$tag" "signport-mail:$tag" > /dev/null || die "the images of $tag are not here"
  [[ -r $versions/$tag/app/compose.yaml ]] || die "load the package of $tag first"
  whole
  gate "$versions/$tag/app" "$tag"
  settle
  if [[ -n $current ]]; then
    choose "$current"      # a change that failed may have left another composition chosen
    knows_schema "$tag"
    [[ $current == "$tag" || -n ${RELEASE_BACKUP:-} ]] || die 'no backup command: the version does not change'
    if [[ ! -e $etc/attempt && $current != "$tag" ]]; then
      # What an earlier cut left stopped starts again: nobody has to know that it was cut.
      BACKUP_CHECK_ONLY=1 $RELEASE_BACKUP || { [[ ! -e $etc/changing ]] || { start; rm -f "$etc/changing"; }; die 'the backup before the change would not be made: nothing was stopped, and what an earlier cut had stopped runs again'; }
    fi
    # Nobody writes between the backup and the migration: the backup starts nothing that was already stopped.
    # From here to the end, the way back is the current version, also when it stops halfway.
    : > "$etc/changing"
    dc stop web hub worker engine
    # A change that did not end already has the backup made before it, whichever version is tried next; another one now
    # would keep a database that may be migrated under the name of the current version.
    if [[ ! -e $etc/attempt && $current != "$tag" ]]; then
      SERVICES_STAY=1 $RELEASE_BACKUP || status=$?
      [[ $status == 0 || $status == 3 ]] || { start; rm -f "$etc/changing"; die 'without a backup the version does not change; the current one is back'; }
      date -u +%Y%m%dT%H%M%SZ > "$etc/backed-up-$current"
    fi
  fi
  echo "$tag" > "$etc/attempt"; sync "$etc/attempt"      # on disk before the migration can be
  choose "$tag"
  export IMAGE_TAG=$tag
  [[ -n $current ]] || initialize      # every step that was done is skipped
  gate
  dc run --rm hub sh /usr/local/bin/signport-init
  start
  # Only now is it the current one: a change that failed does not erase where to go back to.
  if [[ $current != "$tag" ]]; then
    ( umask 077; printf 'PREVIOUS_TAG=%s\nIMAGE_TAG=%s\n' "$current" "$tag" > "$etc/release.env.new" )
    mv "$etc/release.env.new" "$etc/release.env"
  fi
  rm -f "$etc/attempt" "$etc/changing"
}

rollback() {
  local target
  if [[ -e $etc/attempt || -e $etc/changing ]]; then target=${IMAGE_TAG:-}; else target=${PREVIOUS_TAG:-}; fi
  [[ -n $target ]] || die 'there is no previous version'
  up "$target"
}

# After a boot, by itself. What it may not do alone, "up" refuses: then a person goes back by the backup.
recover() {
  [[ -n ${IMAGE_TAG:-} ]] || die 'no version is installed'
  whole
  if [[ -e $etc/attempt || -e $etc/changing ]]; then up "$IMAGE_TAG"; else choose "$IMAGE_TAG"; settle; gate; start; fi
}

empty() {
  local volume
  if [[ ${1:-} == unfinished ]]; then
    # Nobody ever used it: the version is recorded only after it starts.
    [[ -z ${IMAGE_TAG:-} && ! -e $etc/release.env && -e $etc/attempt ]] || die 'there is no first start that was cut off; nothing was erased'
    tidy
    docker ps -aq --filter label=com.docker.compose.project=signport-homolog | xargs -r docker rm -f > /dev/null
  else
    [[ -n ${IMAGE_TAG:-} && ${1:-} == "$IMAGE_TAG" ]] || die 'to erase the data, say the commit of the current version'
    settle
    choose "$IMAGE_TAG"
    dc down
    # Until a restore ends, a boot may not start on empty volumes: it would fill them.
    : > "$etc/restore-unfinished"
  fi
  # It may be repeated: one that is already gone is not an error.
  for volume in pgdata hubkeys artifacts signed enginestate; do
    docker volume rm -f "signport-homolog_$volume" > /dev/null; docker volume create "signport-homolog_$volume" > /dev/null
  done
  # Last, so that a cut may be repeated. The secrets and the sealed key were of the data that is gone.
  [[ $1 != unfinished ]] || rm -f "$etc/hub.env" "$etc/db.env" "$etc/issuer.age" "$etc/attempt"
}

# One plain name each, once: with two spellings of a name, what is checked is not what is extracted.
plain() {
  local names; names=$(tar -tf "$1") || return 1
  [[ -z $(grep -vxE '\./([A-Za-z0-9][A-Za-z0-9._-]*)?' <<< "$names" || true) && -z $(sort <<< "$names" | uniq -d) ]] &&
    [[ -z $(tar -tvf "$1" | grep -v '^[-d]' || true) ]]
}

restore() {
  local given=${1:?decrypted backup} tag file release names
  [[ -f $given && ! -L $given ]] || die 'the backup is not a file'
  # A copy only root can change is what is checked and restored. What a restore that was cut off left goes first.
  [[ ! -e $root/restoring ]] || rm -r "${root:?}/restoring"
  mkdir -m 700 "$root/restoring"
  trap 'finish "$root/restoring"' EXIT
  file=$root/restoring/backup.tar; ( umask 077; cp "$given" "$file" )
  tar -xOf "$file" ./config.tar > "$root/restoring/config.tar"
  plain "$file" && plain "$root/restoring/config.tar" || die 'refused: not a file of backup.sh'
  names=$(tar -tf "$root/restoring/config.tar")
  if grep -qx './attempt' <<< "$names"; then die 'refused: made in the middle of a change of version, with a database that may not be of its version'; fi
  staging_text "$(tar -xOf "$root/restoring/config.tar" ./hub.env)" || die 'refused: not the backup of an installation in staging mode'
  release=$(tar -xOf "$root/restoring/config.tar" ./release.env)
  rm "$root/restoring/config.tar"
  # It is read as shell from now on: nothing but the two names.
  [[ -n $release && -z $(grep -vxE '(IMAGE|PREVIOUS)_TAG=([0-9a-f]{40})?' <<< "$release" || true) ]] || die 'refused: release.env of the backup has something else'
  tag=$(sed -n 's/^IMAGE_TAG=//p' <<< "$release")
  complete "$tag"
  [[ -r $versions/$tag/app/restore.sh ]] || die "load the package of the version of the backup first: $tag"
  gate "$versions/$tag/app" "$tag"
  bash "$versions/$tag/app/restore.sh" "$file"
  choose "$tag"
  rm -f "$etc/attempt" "$etc/changing" "$given"
}

case ${1:-} in
  load) load "${2:-}" "${3:-}" "${4:-}" ;;
  up) up "${2:-}" ;;
  rollback) rollback ;;
  restore) restore "${2:-}" ;;
  recover) recover ;;
  empty) empty "${2:-}" ;;
  gate) gate ;;
  *) sed -n '5,15p' "$0" >&2; exit 1 ;;
esac
