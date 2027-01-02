#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Builds the images of one commit:  build.sh <composer directory, from tools/ci/verify-composer.sh>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(git -C "$here" rev-parse --show-toplevel)
composer=$(cd "${1:?composer directory}" && pwd)
[[ -z $(git -C "$root" status --porcelain) ]] || { echo 'the working tree has changes' >&2; exit 1; }
sha=$(git -C "$root" rev-parse HEAD)
. "$here/bases.env"
context=$(mktemp -d); trap 'rm -rf "$context"' EXIT
git -C "$root" archive HEAD | tar -x -C "$context"      # only what the commit has
build() { docker build --platform linux/amd64 --label "org.opencontainers.image.revision=$sha" --label org.opencontainers.image.licenses=AGPL-3.0-or-later "$@" "$context"; }
hub() {
  build -f "$here/hub.Dockerfile" --target "$1" -t "signport-$1:$sha" --build-context "composer=$composer" \
    --build-arg "PHP_FPM_BASE=$PHP_FPM_BASE" --build-arg "NODE_BASE=$NODE_BASE" --build-arg "NGINX_BASE=$NGINX_BASE"
}
hub hub
hub web
hub toolchain      # what built the pages: scanned, never packaged
build -f "$here/engine.Dockerfile" -t "signport-engine:$sha" --build-arg "PYTHON_BASE=$PYTHON_BASE"
build -f "$here/mail.Dockerfile" -t "signport-mail:$sha" --build-arg "MAIL_BASE=$MAIL_BASE" --label org.opencontainers.image.licenses=MIT
