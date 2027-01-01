#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Runs inside the hub image on the first start and on each update. Every first-time step has its own record, so an
# interrupted run continues and a later one neither fails nor rotates anything.
set -eu
cd /app/apps/hub
umask 027
chmod 750 /signport/storage
chmod 700 /signport/signed
for d in keyring recovery sealing hmac steps; do mkdir -p "/signport/$d"; chmod 700 "/signport/$d"; done
[ -f /signport/passphrase ] || (umask 077; php -r 'echo bin2hex(random_bytes(32));' > /signport/passphrase)
once() {
    [ -f "/signport/steps/$1" ] || { "$2"; : > "/signport/steps/$1"; }
}
identity() { php artisan signport:installation:show > /dev/null 2>&1 || php artisan signport:installation:init; }
sealing() { php artisan signport:secrets:rotate sealing; }
hmac() { php artisan signport:secrets:rotate hmac; }
key() {
    generated=$(php artisan signport:keys:generate --no-ansi)
    kid=$(printf '%s\n' "$generated" | awk '/^pending /{print $2}')
    [ -n "$kid" ] || { echo 'no key was generated' >&2; exit 1; }
    php artisan signport:keys:activate "$kid"
}
php artisan migrate --force
once identity identity
once sealing sealing
once hmac hmac
once key key
php artisan signport:readiness
