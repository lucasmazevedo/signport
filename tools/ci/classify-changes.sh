#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Which Quick CI jobs a change needs. Reads changed paths on stdin, one per line, and prints job outputs.
set -euo pipefail
files=$(cat)
output() {
  if grep -qE "$2" <<<"$files"; then
    echo "$1=true"
  fi
}
output desktop '^(apps/desktop/|packages/protocol/|tools/ci/|\.github/workflows/)'
output integration '^(apps/(desktop|hub|engine)/|packages/protocol/|tests/integration/|tools/ci/|\.github/workflows/)'
# The extension reads the protocol schemas and the Desktop golden responses (plan P3 §10).
output extension '^(apps/extension/|packages/protocol/|apps/desktop/tests/golden/|tools/ci/|\.github/workflows/)'
