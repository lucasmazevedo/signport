#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# SoftHSM for the PKCS#11 tests (plan P2 D5), test infrastructure only: the Ubuntu archive package, verified
# by apt's signature checks, at the upstream version the tests were written against. Exports, through
# GITHUB_ENV, an isolated token directory and the module path, and makes SoftHSM mandatory for the tests.
set -euo pipefail

sudo apt-get update -qq
sudo apt-get install -y -qq --no-install-recommends softhsm2
version=$(dpkg-query -W -f='${Version}' softhsm2)
[[ "$version" == 2.6.1-* ]] || { echo "Unexpected softhsm2 version: $version" >&2; exit 1; }
module=$(readlink -f /usr/lib/softhsm/libsofthsm2.so)
printf 'softhsm2 %s\nmodule %s\n' "$version" "$module"
sha256sum "$module"

tokens="${RUNNER_TEMP:?}/softhsm/tokens"
mkdir -p "$tokens"
printf 'directories.tokendir = %s\nobjectstore.backend = file\n' "$tokens" > "$RUNNER_TEMP/softhsm/softhsm2.conf"
{
  echo "SOFTHSM2_CONF=$RUNNER_TEMP/softhsm/softhsm2.conf"
  echo "SIGNPORT_SOFTHSM_MODULE=$module"
  echo "SIGNPORT_REQUIRE_SOFTHSM=1"
} >> "${GITHUB_ENV:?}"
