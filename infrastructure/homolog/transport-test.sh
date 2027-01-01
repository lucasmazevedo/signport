#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The whole way of package.sh on a real Docker: packed, encrypted, every image removed, imported, run; altered packages
# refused; a new version and back. After smoke.sh, with its composition running, on a disposable machine.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
[[ ${CI:-} == true ]] || { echo 'for a disposable CI runner only' >&2; exit 1; }
top=$(mktemp -d); trap 'rm -rf "$top"' EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
dc() { docker compose -f "$here/compose.yaml" "$@"; }
set -a; . "$here/bases.env"; set +a
: "${SIGNPORT_ETC:?the configuration smoke.sh left}"
new=$(git -C "$here" rev-parse HEAD)
# On a pull request HEAD merges it into main, where this directory may not be yet: the other parent has it.
old=$(git -C "$here" rev-parse -q --verify 'HEAD^2' || git -C "$here" rev-parse 'HEAD^')
git -C "$here" cat-file -e "$old:infrastructure/homolog/compose.yaml" 2> /dev/null || fail "$old has no composition to go back to"
export IMAGE_TAG=$new
page() { [[ $(curl -s -o /dev/null -w '%{http_code}' -H 'Host: app.homolog.test' -H 'X-Forwarded-Proto: https' http://127.0.0.1:8080/entrar) == 200 ]] || fail "no page under $1"; }
runs() {   # COMMIT: what each container really runs, and the page
  local service image
  for service in hub:hub worker:hub web:web engine:engine; do
    image=$(docker inspect -f '{{.Config.Image}} {{index .Config.Labels "test.version"}}' "signport-homolog-${service%%:*}-1")
    [[ $image == "signport-${service#*:}:$1 $1" ]] || fail "${service%%:*} runs $image instead of $1"
  done
  page "$1"
}
up() { IMAGE_TAG=$1 dc up -d --wait --wait-timeout 180 > /dev/null 2>&1 || fail "$1 does not start"; runs "$1"; }

age-keygen -o "$top/key" 2> /dev/null
IMAGE_AGE_RECIPIENT=$(age-keygen -y "$top/key"); export IMAGE_AGE_RECIPIENT
dc stop > /dev/null 2>&1; dc rm -f > /dev/null 2>&1
# Two versions with the same program, told apart by a label and a file; the packages are of real commits.
for sha in "$old" "$new"; do
  for name in hub web engine; do
    printf 'FROM signport-%s:%s\nLABEL test.version=%s\nCOPY version /version\n' "$name" "$new" "$sha" > "$top/Dockerfile"
    mkdir -p "$top/context"; echo "$sha" > "$top/context/version"
    docker build -q -t "signport-$name:$sha" -f "$top/Dockerfile" "$top/context" > /dev/null
  done
done
for sha in "$old" "$new"; do
  "$here/package.sh" pack "$sha" "$top/$sha.age"
  [[ $(head -c 21 "$top/$sha.age") == age-encryption.org/v1 ]] || fail 'the package is not encrypted'
  mkdir "$top/$sha"; age -d -i "$top/key" "$top/$sha.age" | tar -C "$top/$sha" -xf -
done
echo "packages: $(stat -c %s "$top/$old.age") and $(stat -c %s "$top/$new.age") bytes"
# This Docker forgets everything: images, cache and the two published ones.
docker image ls --format '{{.Repository}}:{{.Tag}}' | grep '^signport-' | xargs docker image rm -f > /dev/null
docker image rm -f "$POSTGRES_IMAGE" "$MAIL_IMAGE" > /dev/null
docker builder prune -af > /dev/null; docker image prune -f > /dev/null
# Untagged ones too: a layer left here could stand in for one that the package lacks.
none() { ! docker image ls -a --format '{{.Repository}}:{{.Tag}}' | grep -E '^signport-|^<none>:<none>$' >&2 || fail "images are here after: $1"; }
none 'the removal'
sum() { sha256sum "$1/SHA256SUMS" | cut -d' ' -f1; }
load() { "$here/package.sh" load "$1" "$2" "${3:-$(sum "$1")}"; }
refused() {   # REASON what DIR COMMIT [SUM]
  local said
  if said=$(load "${@:3}" 2>&1); then fail "$2 was imported"; fi
  grep -q "refused: $1" <<< "$said" || fail "$2, refused for another reason: $said"
  none "$2"; echo "ok: $2 is refused, and nothing is imported"
}
copy() { rm -rf "$top/bad"; cp -r "$top/$old" "$top/bad"; }
resum() { ( cd "$top/bad" && sha256sum app.tar.gz images.tar.gz layers.txt manifest.txt > SHA256SUMS ); }

if age-keygen 2> /dev/null | age -d -i - "$top/$old.age" > /dev/null 2>&1; then fail 'another key opens the package'; fi
cp "$top/$old.age" "$top/altered.age"
printf '\x00' | dd of="$top/altered.age" bs=1 seek=100000 conv=notrunc 2> /dev/null
cmp -s "$top/$old.age" "$top/altered.age" && printf '\x01' | dd of="$top/altered.age" bs=1 seek=100000 conv=notrunc 2> /dev/null
if age -d -i "$top/key" "$top/altered.age" > /dev/null 2>&1; then fail 'an altered package decrypts'; fi
echo 'ok: another key and an altered file do not decrypt'
copy; printf x >> "$top/bad/images.tar.gz"
refused 'the package is damaged' 'an altered image' "$top/bad" "$old"
copy; printf x >> "$top/bad/images.tar.gz"; resum
refused 'not the package' 'an altered image with its own sums' "$top/bad" "$old" "$(sum "$top/$old")"
refused 'the package of another commit' 'the package of another commit' "$top/$old" "$new"
copy; rm "$top/bad/layers.txt"
refused 'layers.txt is missing' 'an incomplete package' "$top/bad" "$old"
copy; cp "$top/$new/images.tar.gz" "$top/bad/"; resum
refused 'other images' 'a package with the images of another version' "$top/bad" "$old"
copy; cp "$top/$new/layers.txt" "$top/bad/"; resum
refused 'the imported images are not' 'a package that describes other images' "$top/bad" "$old"

# On the server the same goes through release.sh, which keeps the composition of the commit beside its images.
stage() { RELEASE_ROOT=$top/root "$here/release.sh" load "$1" "$2" "$(sum "$1")"; }
copy; printf x >> "$top/bad/images.tar.gz"
if stage "$top/bad" "$old" > /dev/null 2>&1 || [[ -n $(ls -A "$top/root/versions" 2> /dev/null) ]]; then fail 'a damaged package became a version'; fi
stage "$top/$old" "$old"
[[ $(ls -A "$top/root/versions") == "$old" ]] && cmp "$top/root/versions/$old/app/compose.yaml" <(git -C "$here" show "$old:infrastructure/homolog/compose.yaml") || fail 'the composition of the commit was not kept'
up "$old"; echo 'ok: the imported version runs'
if load "$top/$old" "$old" > /dev/null 2>&1; then fail 'a version was imported over itself'; fi
copy; rm -rf "$top/bad"; cp -r "$top/$new" "$top/bad"; printf x >> "$top/bad/images.tar.gz"
if load "$top/bad" "$new" > /dev/null 2>&1; then fail 'an altered new version was imported'; fi
runs "$old"; echo 'ok: a refused new version leaves the running one alone'
stage "$top/$new" "$new"
up "$new"; echo 'ok: the new version runs'
up "$old"; echo 'ok: and back to the previous one, with the same data'
echo 'Transport test passed.'
