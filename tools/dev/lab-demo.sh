#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
#
# Laboratory demonstration (development only): a synthetic PDF is prepared, signed with a synthetic key, completed and
# validated by the REAL Engine under the laboratory profile, then verified independently with the OpenSSL CLI. The
# negative controls of the Engine run afterwards. Everything is synthetic and says "valid under the synthetic
# laboratory PKI", never ICP-Brasil conformity or legal validity.
#
#   tools/dev/lab-demo.sh [EVIDENCE_DIR]
#
# It needs no database, no Valet, no Mailpit and no fixed port: the Engine listens on a free loopback port and its state
# lives in a temporary directory removed at the end. It stops only the Engine it started. Requires the Hub's vendor
# directory, the Engine's Python environment (SIGNPORT_ENGINE_PYTHON, default apps/engine/.venv) and openssl.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${1:-$HOME/signport-lab-evidence/first-signed-pdf-$(date -u +%Y%m%dT%H%M%SZ)}"
python="${SIGNPORT_ENGINE_PYTHON:-$root/apps/engine/.venv/bin/python}"
[[ -x "$python" ]] || { echo "lab-demo: set SIGNPORT_ENGINE_PYTHON to the Engine's Python" >&2; exit 1; }
command -v openssl >/dev/null || { echo "lab-demo: openssl is required" >&2; exit 1; }
[[ -d "$root/apps/hub/vendor" ]] || { echo "lab-demo: run composer install in apps/hub" >&2; exit 1; }

umask 077
mkdir -p "$(dirname "$out")"
mkdir -m 700 "$out" 2>/dev/null || [[ -z "$(ls -A "$out" 2>/dev/null)" && ! -L "$out" ]] || { echo "lab-demo: $out already exists and is not empty" >&2; exit 1; }
export SIGNPORT_ENGINE_ROOT="$root/apps/engine" SIGNPORT_ENGINE_PYTHON="$python" SIGNPORT_LAB_EVIDENCE_DIR="$out"

echo "== 1. Real Engine: prepare, sign (synthetic key), complete, validate"
(cd "$root/apps/hub" && vendor/bin/pest tests/Integration/LabValidationTest.php) | sed 's/\x1b\[[0-9;]*m//g' | tee "$out/hub-run.txt" | tail -8

echo "== 2. Independent verification (OpenSSL CLI, no pyHanko)"
"$python" -I - "$root/apps/engine/tests" "$out" <<'PY' | tee "$out/openssl-verify.txt"
import sys, tempfile
from pathlib import Path

sys.path.insert(0, sys.argv[1])  # the Engine test helper that parses /ByteRange and calls openssl
from support.openssl import openssl_cms_verify

out = Path(sys.argv[2])
with tempfile.TemporaryDirectory() as work:
    done = openssl_cms_verify((out / "signed.pdf").read_bytes(), (out / "lab-root.pem").read_bytes(), Path(work))
print("openssl cms -verify exit code:", done.returncode)
print((done.stderr or done.stdout).strip())
sys.exit(done.returncode)
PY

echo "== 3. Negative controls (Engine, laboratory profile)"
(cd "$root/apps/engine" && PYTHONPATH=src "$python" -m pytest tests/integration/test_lab_profile.py -v -p no:cacheprovider) | sed 's/\x1b\[[0-9;]*m//g' | tee "$out/negative-controls.txt" | tail -4

cat > "$out/README.txt" <<TXT
SignPort laboratory demonstration (synthetic data only)
Repeat: tools/dev/lab-demo.sh
original.pdf, signed.pdf        synthetic PDF before and after the laboratory signature
validation-report.json          report of the real Engine (decision, dimensions, laboratory trust bundle version)
hashes.json                     SHA-256 and size of both files and the artifact reference
lab-root.pem                    the synthetic laboratory root (public; never an operational trust anchor)
openssl-verify.txt              independent CMS verification of the signed PDF
negative-controls.txt           cases that must never be valid
This shows validity under the synthetic laboratory PKI. It is not ICP-Brasil conformity or legal validity.
No private key, token or credential is stored here.
TXT
echo "Evidence: $out"
