#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# The local copies of backup.sh: which are kept, whether they are still whole, and how much disk they take.
#   keep.sh add DIR daily|version FILE   moves FILE in, then rotates: 7 daily, 4 weekly, 3 taken before a new version
#   keep.sh check DIR                    reads every copy again and compares it with its SHA-256
# KEEP_LIMIT_BYTES (default 20 GB) bounds the whole directory. An old copy goes only after the new one was read back
# whole; the newest whole copy of all is never removed, and the newest one from before a new version goes last; a damaged
# one is reported, not counted and not removed.
# Exit 3: the copy is kept, but something needs a person. FILE is already encrypted: nothing here can read it.
set -euo pipefail
command=${1:-} dir=${2:?directory}
limit=${KEEP_LIMIT_BYTES:-20000000000}
umask 077
exec 9> "$dir/.keep.lock"; flock -n 9 || { echo 'another rotation is running' >&2; exit 1; }
attention=0
warn() { echo "ATTENTION: $*" >&2; attention=3; }
size() { du -sb "$dir" | cut -f1; }
whole() { ( cd "$(dirname "$1")" && sha256sum --quiet -c "$(basename "$1").sha256" ) > /dev/null 2>&1; }
# The names begin with the UTC time, so that the last one is the newest.
copies() { find "$dir/$1" -maxdepth 1 -type f -name 'signport-*.tar.age' 2> /dev/null | LC_ALL=C sort; }
place() {   # FILE CLASS
  local target; target=$dir/$2/$(basename "$1")
  mkdir -p "$dir/$2"
  [[ ! -e $target ]] || { echo "$target exists" >&2; exit 1; }
  cp "$1" "$target.part"; cp "$1.sha256" "$target.sha256"; sync "$target.part" "$target.sha256"
  mv "$target.part" "$target"; sync "$dir/$2"
  whole "$target" || { rm -f "$target" "$target.sha256"; echo "$target was not written whole; nothing was removed" >&2; exit 1; }
}
# Whole copies of a class, the oldest first; the damaged ones are named once.
sound() { local file; while IFS= read -r file; do [[ -z $file ]] || ! whole "$file" || echo "$file"; done < <(copies "$1"); }
check() {
  local class file
  for class in daily weekly version; do
    while IFS= read -r file; do [[ -z $file ]] || whole "$file" || warn "damaged: $file"; done < <(copies "$class")
  done
}
drop() { rm -f "$1" "$1.sha256"; echo "removed: ${1#"$dir"/}"; }
rotate() {   # CLASS COUNT
  local kept=() i
  while IFS= read -r file; do kept+=("$file"); done < <(sound "$1")
  for (( i = 0; i < ${#kept[@]} - $2; i++ )); do [[ ${kept[i]} == "$new" ]] || drop "${kept[i]}"; done
}
case $command in
  add)
    class=${3:?daily or version} file=${4:?encrypted backup}
    [[ $class == daily || $class == version ]] || { echo 'daily or version' >&2; exit 1; }
    [[ $(basename "$file") =~ ^signport-[0-9]{8}T[0-9]{6}Z\.tar\.age$ ]] || { echo 'not a name of backup.sh' >&2; exit 1; }
    [[ $(head -c 21 "$file") == age-encryption.org/v1 ]] || { echo 'not encrypted: refused' >&2; exit 1; }
    ( cd "$(dirname "$file")" && sha256sum "$(basename "$file")" > "$(basename "$file").sha256" )
    find "$dir" -mindepth 2 -name '*.part' -delete      # of a run cut off; the lock says none is in use
    place "$file" "$class"
    new=$dir/$class/$(basename "$file")
    week=$(date -u +%G%V)
    # The first of the ISO week, whichever day that is: a Sunday without a backup must not lose the week.
    if [[ $class == daily && ! -e $dir/weekly/.$week ]]; then
      place "$file" weekly
      find "$dir/weekly" -maxdepth 1 -name '.??????' -delete; touch "$dir/weekly/.$week"
    fi
    rm -f "$file" "$file.sha256"
    rotate daily 7; rotate weekly 4; rotate version 3
    # Above the limit, the oldest goes first, and the one just made never.
    if (( $(size) > limit )); then
      # The only way back to the previous version, perhaps.
      before=$(sound version | tail -1)
      warn "above the limit of $limit bytes: fewer copies are kept"
      while IFS= read -r old; do
        (( $(size) > limit )) || break
        [[ -z $old || $old == "$new" ]] || drop "$old"
      done < <(for class in version daily weekly; do sound "$class"; done | { grep -vxF "$before" || true; } | awk -F/ '{print $NF "\t" $0}' | LC_ALL=C sort | cut -f2-; echo "$before")
      (( $(size) <= limit )) || warn 'one copy alone is above the limit'
    fi
    check
    echo "kept: ${new#"$dir"/}"
    ;;
  check) check; (( attention )) || echo 'every kept copy is whole' ;;
  *) sed -n '4,11p' "$0" >&2; exit 1 ;;
esac
exit "$attention"
