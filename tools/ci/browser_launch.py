# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Trusted launcher of the browser campaign (plan P3, D1). It runs as the dedicated user INSIDE the boundary the supervisor
built (network, PID and mount namespaces, zero capabilities, NoNewPrivs) and does exactly this, nothing else:

1. write READY and block for ONE line on stdin; anything but GO (a denial, or end of file) exits with status 3;
2. run the runtime self-check and check that the staged inputs are readable and NOT writable for this identity, and write the
   result as a CLAIM (untrusted, never the verdict) to the claims file, created exclusively;
3. mode `preflight`: exit 0. mode `browser`: replace this process with the staged Node.js running the staged harness, so the
   process the supervisor inspected before GO is the one that runs the harness (same pid, same environment).

It never starts the browser itself and never downloads, installs or reads anything outside the staging tree. Standard
library only.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import browser_runtime_prep as rp  # noqa: E402

STAGING = rp.STAGING_ROOT
NODE = f"{STAGING}/node/bin/node"
HARNESS = f"{STAGING}/repo/apps/extension/tests/browser/run.mjs"
STAGED_INPUTS = (NODE, HARNESS, f"{STAGING}/repo/apps/extension/tests/host/host.mjs", f"{STAGING}/repo/apps/extension/tests/browser/approved-browser.json",
                 f"{STAGING}/repo/apps/extension/node_modules/playwright-core/package.json", f"{STAGING}/browser/chrome-linux64/chrome",
                 f"{STAGING}/repo/apps/extension/.output/evidence.json")
CLAIMS = "/var/lib/sp-run-tmp/claims.json"


def staged_inputs(paths=STAGED_INPUTS, access=os.access):
    """Every staged input is readable and none is writable for this identity (the executables are also executable)."""
    report = {}
    for path in paths:
        executable = path in (NODE, f"{STAGING}/browser/chrome-linux64/chrome")
        if not access(path, os.R_OK) or (executable and not access(path, os.X_OK)):
            raise rp.Refusal(f"a staged input is not readable or executable: {path}")
        if access(path, os.W_OK):
            raise rp.Refusal(f"a staged input is writable for the runtime identity: {path}")
        report[path] = "read-only"
    return report


def write_claim(claim, path=None):
    fd = os.open(path or CLAIMS, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(claim, handle, default=str)


def main(argv, environ=os.environ, execve=os.execve):
    mode = environ.get("SIGNPORT_LAUNCH_MODE", "")
    if mode not in ("preflight", "browser"):
        return 2
    sys.stdout.write("READY\n")
    sys.stdout.flush()
    if sys.stdin.readline() != "GO\n":
        return 3
    claim = {"mode": mode}
    try:
        claim["preflight"] = rp.preflight()
        claim["staged"] = staged_inputs()
    except rp.Refusal as error:
        claim["refused"] = str(error)[:200]
    except Exception as error:  # any failure of the self-check is still only a claim
        claim["error"] = type(error).__name__
    try:
        write_claim(claim)
    except OSError:
        return 4
    if "refused" in claim or "error" in claim:
        return 5
    if mode == "preflight":
        return 0
    # The supervisor chose to release this process after its own inspection; from here the harness runs in the same process.
    execve(NODE, [NODE, HARNESS], dict(environ))
    return 6  # unreachable unless execve is replaced


if __name__ == "__main__":
    sys.exit(main(sys.argv))
