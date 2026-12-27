#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# D5-LAB: run once inside the hub container. Dependencies from the lockfile, then the installation.
set -eu
# The copy made by the "web" step, on a Linux volume (see compose.yaml).
cd /app/apps/hub
umask 027
mkdir -p /signport/storage /signport/signed
chmod 750 /signport/storage
for d in keyring recovery sealing hmac; do mkdir -p "/signport/$d"; chmod 700 "/signport/$d"; done
chmod 700 /signport/signed
[ -f /signport/passphrase ] || (umask 077; php -r 'echo bin2hex(random_bytes(32));' > /signport/passphrase)
if [ ! -f /opt/composer/composer.phar ]; then
    bash /src/tools/ci/verify-composer.sh /opt/composer
fi
reuse=''
[ -d vendor ] && reuse='--reuse-verified-vendor'
COMPOSER_PHAR=/opt/composer/composer.phar sh tools/install-dependencies.sh $reuse
php artisan migrate --force
php artisan signport:installation:init
php artisan signport:secrets:rotate sealing
php artisan signport:secrets:rotate hmac
kid=$(php artisan signport:keys:generate --no-ansi | awk '/^pending /{print $2}')
php artisan signport:keys:activate "$kid"
php artisan signport:readiness
