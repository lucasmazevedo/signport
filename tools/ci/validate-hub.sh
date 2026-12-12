#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo

set -euo pipefail

read -r -a tests <<< "${SIGNPORT_HUB_TESTS:?select Hub tests}"
if [[ ${#tests[@]} -eq 0 || "$SIGNPORT_HUB_TESTS" == *$'\n'* ]]; then
  echo "Select Hub test paths on one line" >&2
  exit 1
fi
for test in "${tests[@]}"; do
  if [[ ! "$test" =~ ^tests/([a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+(\.php)?$ || ! -e "$test" ]]; then
    printf 'Invalid Hub test path: %s\n' "$test" >&2
    exit 1
  fi
done
: "${SIGNPORT_MUTATE_MATCH:?select Hub mutations}"
export SIGNPORT_MUTATE_MATCH
php tools/mutate.php --plan

php artisan package:discover --ansi
vendor/bin/pint --test
vendor/bin/phpstan analyse --no-progress --memory-limit=1G
vendor/bin/pest --colors=always "${tests[@]}"
php tools/smoke.php
php tools/mutate.php
