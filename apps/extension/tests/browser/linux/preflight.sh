#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# PROPOSAL ONLY. Not run by any workflow and not authorized to run. Runtime self-check for the future isolated
# browser job: it is started as the dedicated user, inside the loopback-only network namespace, by the trusted
# launcher, before `exec node tests/browser/run.mjs`. It never starts a browser.
#
# The logic lives in tools/ci/browser_runtime_prep.py (unit-tested). This file only runs it from the fixed, root-owned
# staging path. Its result is a CLAIM made from inside the boundary: the trusted supervisor repeats every property
# from outside (credentials, namespace identity, environment, descriptors, tree, sockets) and decides.
set -euo pipefail
exec /usr/bin/python3 -I /var/lib/signport-run/tools/ci/browser_runtime_prep.py preflight
