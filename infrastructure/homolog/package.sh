#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The images of one commit from the machine that built them to the server, without a registry.
#   package.sh pack COMMIT FILE     the package, encrypted to IMAGE_AGE_RECIPIENT; nothing in clear is left
#   package.sh load DIR COMMIT SUM  on the server: imports the decrypted package in DIR. SUM is the SHA-256 of its
#                                   SHA256SUMS, from whoever verified the provenance. Nothing is imported before
#                                   everything matches, and images that are not the ones described do not stay.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
die() { echo "$*" >&2; exit 1; }
names='hub web engine'
parts=$'app.tar.gz\nimages.tar.gz\nlayers.txt\nmanifest.txt'
layers() { local name; for name in $names; do docker image inspect "signport-$name:$1" --format "signport-$name:$1 {{.Os}}/{{.Architecture}} {{json .RootFS.Layers}}"; done; }
umask 077
work= part= importing=
finish() {
  local status=$? name
  rm -rf ${work:+"$work"} ${part:+"$part"}
  # Half an import would make the next try answer "already here".
  if [[ -n $importing ]]; then for name in $names; do docker image rm "signport-$name:$importing" > /dev/null 2>&1 || true; done; fi
  exit "$status"
}
trap finish EXIT
pack() {
  local sha=${1:?commit} file=${2:?encrypted file}
  [[ ${IMAGE_AGE_RECIPIENT:-} == age1* ]] || die 'IMAGE_AGE_RECIPIENT is not an age public key'
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || die 'the whole commit SHA'
  . "$here/bases.env"
  work=$(mktemp -d); part=$file.part
  docker save "signport-hub:$sha" "signport-web:$sha" "signport-engine:$sha" | gzip > "$work/images.tar.gz"
  git -C "$(git -C "$here" rev-parse --show-toplevel)" archive "$sha" infrastructure/homolog | gzip -n > "$work/app.tar.gz"
  layers "$sha" > "$work/layers.txt"
  # The two that are used as published travel as digests: no registry can answer with something else.
  { echo "commit $sha"; echo "run ${GITHUB_RUN_ID:-none}"; echo "postgres $POSTGRES_IMAGE"; echo "mail $MAIL_IMAGE"; } > "$work/manifest.txt"
  # shellcheck disable=SC2086 # one name per word
  ( cd "$work" && sha256sum $parts > SHA256SUMS )
  tar -C "$work" -cf - . | age -r "$IMAGE_AGE_RECIPIENT" -o "$part"
  mv "$part" "$file"
}
load() {
  local from=${1:?directory} sha=${2:?commit} sum=${3:?SHA-256 of SHA256SUMS} name found
  [[ $sha =~ ^[0-9a-f]{40}$ && $sum =~ ^[0-9a-f]{64}$ ]] || die 'the whole commit and SHA-256'
  # A private copy: the source belongs to another user, who could change it after the check.
  work=$(mktemp -d)
  for name in SHA256SUMS $parts; do
    [[ -f $from/$name && ! -L $from/$name ]] || die "refused: $name is missing"
    cp "$from/$name" "$work/"
  done
  [[ $(sha256sum < "$work/SHA256SUMS" | cut -d' ' -f1) == "$sum" ]] || die 'refused: not the package that was verified'
  [[ $(awk '{print $2}' "$work/SHA256SUMS") == "$parts" ]] || die 'refused: unexpected list of files'
  ( cd "$work" && sha256sum --quiet -c SHA256SUMS ) > /dev/null 2>&1 || die 'refused: the package is damaged'
  grep -qx "commit $sha" "$work/manifest.txt" || die 'refused: the package of another commit'
  # What the archive would bring, before it brings it: these three names and no other.
  found=$(gunzip -c "$work/images.tar.gz" | tar -xOf - manifest.json | python3 -c 'import json, sys; print("\n".join(sorted(tag for image in json.load(sys.stdin) for tag in image["RepoTags"] or ["untagged"])))')
  [[ $found == "$(for name in $names; do echo "signport-$name:$sha"; done | LC_ALL=C sort)" ]] || die 'refused: other images in the package'
  for name in $names; do
    ! docker image inspect "signport-$name:$sha" > /dev/null 2>&1 || die "refused: signport-$name:$sha is already here"
  done
  # What needs the network comes first.
  docker pull -q "$(sed -n 's/^postgres //p' "$work/manifest.txt")" > /dev/null
  docker pull -q "$(sed -n 's/^mail //p' "$work/manifest.txt")" > /dev/null
  importing=$sha
  gunzip -c "$work/images.tar.gz" | docker load > /dev/null
  layers "$sha" | cmp -s - "$work/layers.txt" || die 'refused: the imported images are not the ones described; they were removed'
  importing=
  echo "imported: $sha"
}
case ${1:-} in
  pack) pack "${2:-}" "${3:-}" ;;
  load) load "${2:-}" "${3:-}" "${4:-}" ;;
  *) sed -n '4,9p' "$0" >&2; exit 1 ;;
esac
