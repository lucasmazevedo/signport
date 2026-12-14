#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Staged dependency installation (plan §21, A0S-REV-05, A0S-REV-06 condition 15).
# Run inside the reviewed derived image, from apps/hub, with an authenticated Composer:
#   COMPOSER_PHAR=/path/composer.phar sh tools/install-dependencies.sh
# No third-party plugin or script runs before the installed sources match the reviewed manifest.
#
# Usage: install-dependencies.sh [--reuse-verified-vendor]
# Without the option vendor/ must not exist. With it nothing is downloaded into, written to or removed from
# vendor/: the existing tree must equal both reviewed manifests and the lock file, or the run fails.
set -eu

case "$#:${1:-}" in
    '0:') reuse=no ;;
    '1:--reuse-verified-vendor') reuse=yes ;;
    *) echo 'usage: install-dependencies.sh [--reuse-verified-vendor]' >&2; exit 64 ;;
esac

COMPOSER_SHA256='564e8ef1c09f08d3e3244b652e61379ee5153a8ea014debce0490ac9f81ec8de'
: "${COMPOSER_PHAR:?COMPOSER_PHAR must name the authenticated Composer 2.11.4 phar}"
echo "$COMPOSER_SHA256  $COMPOSER_PHAR" | sha256sum -c --quiet
composer() { php "$COMPOSER_PHAR" --no-interaction "$@"; }

if [ "$reuse" = yes ]; then
    if [ ! -d vendor ] || [ -L vendor ]; then
        echo 'install-dependencies: there is no vendor/ directory to reuse' >&2
        exit 1
    fi
    # Before anything reads the tree as code: sources and generated files together, nothing more or less.
    php tools/vendor-manifest.php verify vendor vendor-manifest.sources.txt vendor-manifest.generated.txt
    composer validate --strict --no-plugins --no-scripts
    php tools/check-installed.php composer.lock vendor/composer/installed.json
else
    if [ -e vendor ] || [ -L vendor ]; then
        echo 'install-dependencies: vendor/ already exists; refusing (see --reuse-verified-vendor)' >&2
        exit 1
    fi
    composer validate --strict --no-plugins --no-scripts
    composer install --prefer-dist --no-plugins --no-scripts --no-autoloader
    php tools/vendor-manifest.php verify vendor vendor-manifest.sources.txt
    composer dump-autoload --no-scripts
    php tools/vendor-manifest.php verify vendor vendor-manifest.sources.txt vendor-manifest.generated.txt
fi
composer check-platform-reqs --no-plugins --no-scripts
php tools/check-licenses.php composer.lock
composer audit --locked --no-plugins --no-scripts
