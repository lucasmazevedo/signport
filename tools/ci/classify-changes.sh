#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
# Which Quick CI jobs a change needs. Reads changed paths on stdin, one per line, and prints one explicit
# `name=true` or `name=false` line for each of desktop, integration, extension and hubweb, in that order.
# classify-diff.sh guarantees that no path contains a line break.
set -euo pipefail
files=$(cat)
output() {
  if grep -qE "$2" <<<"$files"; then
    echo "$1=true"
  else
    echo "$1=false"
  fi
}
# Desktop and integration: the expressions of the approved main (the workflow step before P3), unchanged.
output desktop '^(apps/desktop/|packages/protocol/|tools/ci/|\.github/workflows/)'
output integration '^(apps/(desktop|hub|engine)/|packages/protocol/|tests/integration/|tools/ci/|\.github/workflows/)'
# The extension reads the protocol schemas and the Desktop golden responses (plan P3 §10).
output extension '^(apps/extension/|packages/protocol/|apps/desktop/tests/golden/|tools/ci/|\.github/workflows/)'
# The Hub web surfaces (React, Inertia, Tailwind) build from apps/hub and nothing else; the Hub PHP job already runs on every change.
output hubweb '^(apps/hub/|tools/ci/|\.github/workflows/)'
