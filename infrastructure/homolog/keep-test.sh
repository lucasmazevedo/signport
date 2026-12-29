#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# keep.sh over files that only look like backups: rotation, damage, limit and refusals. Changes a temporary directory only.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
top=$(mktemp -d); trap 'rm -rf "$top"' EXIT
fail() { echo "FAILED: $*" >&2; exit 1; }
fake() { { echo age-encryption.org/v1; head -c "${2:-1000}" /dev/urandom; } > "$top/signport-$1.tar.age"; echo "$top/signport-$1.tar.age"; }
names() { find "$dir/$1" -name '*.tar.age' -exec basename {} \; | sort | sed 's/signport-\(........\).*/\1/' | tr '\n' ' '; }
is() { [[ $2 == "$3" ]] || fail "$1: '$2' instead of '$3'"; echo "ok: $1"; }
new() { dir=$(mktemp -d "$top/keep.XXXXXX"); }
status() { local code=0; "$@" > "$top/out" 2>&1 || code=$?; echo "$code"; }

new
for day in 01 02 03 04 05 06 07 08 09; do "$here/keep.sh" add "$dir" daily "$(fake 202701${day}T060000Z)" > /dev/null; done
is 'seven daily copies, the newest' "$(names daily)" '20270103 20270104 20270105 20270106 20270107 20270108 20270109 '
is 'one weekly copy a week, the first' "$(names weekly)" '20270101 '
for day in 10 11 12 13 14; do rm "$dir"/weekly/.??????; "$here/keep.sh" add "$dir" daily "$(fake 202701${day}T060000Z)" > /dev/null; done
is 'four weekly copies' "$(names weekly)" '20270111 20270112 20270113 20270114 '
before=$(names daily)
for hour in 01 02 03 04; do "$here/keep.sh" add "$dir" version "$(fake 20270115T${hour}0000Z)" > /dev/null; done
is 'copies before a new version do not push the daily ones out' "$(names daily)" "$before"
is 'and are three' "$(names version | wc -w | tr -d ' ')" 3
is 'nothing stays outside' "$(find "$top" -maxdepth 1 -name '*.age*')" ''
is 'whole copies pass' "$(status "$here/keep.sh" check "$dir")" 0

# Damage: named, not counted, not removed.
echo x >> "$dir/daily/signport-20270109T060000Z.tar.age"
is 'a damaged copy is noticed' "$(status "$here/keep.sh" check "$dir")" 3
grep -q 'damaged: .*20270109' "$top/out" || fail 'the damaged copy is not named'
is 'also while adding' "$(status "$here/keep.sh" add "$dir" daily "$(fake 20270116T060000Z)")" 3
is 'and does not take the place of a whole one' "$(names daily)" '20270108 20270109 20270110 20270111 20270112 20270113 20270114 20270116 '

# Refusals change nothing.
before=$(cd "$dir" && find . -type f | sort)
echo plain > "$top/signport-20270117T060000Z.tar.age"
is 'a file that is not encrypted is refused' "$(status "$here/keep.sh" add "$dir" daily "$top/signport-20270117T060000Z.tar.age")" 1
is 'another name is refused' "$(status "$here/keep.sh" add "$dir" daily "$top/out")" 1
is 'a missing file is refused' "$(status "$here/keep.sh" add "$dir" daily "$top/signport-20270118T060000Z.tar.age")" 1
is 'the same name twice is refused' "$(status "$here/keep.sh" add "$dir" daily "$(fake 20270116T060000Z)")" 1
is 'and nothing changed' "$(cd "$dir" && find . -type f | sort)" "$before"

# The limit: the oldest go, the new one stays even alone above it.
new
for day in 01 02 03 04; do "$here/keep.sh" add "$dir" daily "$(fake 202702${day}T060000Z 100000)" > /dev/null; done
is 'above the limit it asks for a person' "$(status env KEEP_LIMIT_BYTES=350000 "$here/keep.sh" add "$dir" daily "$(fake 20270205T060000Z 100000)")" 3
is 'the newest are kept' "$(names daily)" '20270203 20270204 20270205 '
is 'the size respects the limit' "$(( $(du -sb "$dir" | cut -f1) <= 350000 ))" 1
is 'one copy above the limit' "$(status env KEEP_LIMIT_BYTES=50000 "$here/keep.sh" add "$dir" daily "$(fake 20270206T060000Z 100000)")" 3
is 'is kept, alone' "$(names daily)$(names weekly)" '20270206 '
new
"$here/keep.sh" add "$dir" version "$(fake 20270131T060000Z 100000)" > /dev/null
for day in 01 02 03 04 05; do KEEP_LIMIT_BYTES=350000 "$here/keep.sh" add "$dir" daily "$(fake 202702${day}T060000Z 100000)" > /dev/null 2>&1 || (( $? == 3 )); done
is 'above the limit, the copy from before a version goes last' "$(names version)$(names daily)" '20270131 20270204 20270205 '
new
"$here/keep.sh" add "$dir" daily "$(fake 20270206T060000Z)" > /dev/null
is 'an older name, from a clock that went back, is not removed at once' "$(status "$here/keep.sh" add "$dir" daily "$(fake 20270101T060000Z)")" 0
is 'and stays' "$(names daily)" '20270101 20270206 '
