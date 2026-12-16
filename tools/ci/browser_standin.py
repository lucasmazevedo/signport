# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""The HARMLESS stand-in process of the browser-free campaign (PROPOSAL, NOT WIRED). It opens no browser and nothing
else of consequence. Protocol with the supervisor, over stdin and stdout only:

1. write READY and flush, then block reading ONE line from stdin (the supervisor has a deadline for the READY);
2. if the line is not exactly GO (denied, or end of file) exit with status 3 WITHOUT doing anything else;
3. otherwise run the selected mode and exit.

Modes: `normal` runs the runtime self-check and writes its result as a claim; `forge` writes an always-successful
claim whatever the truth is (the supervisor must not believe it); `silent` never writes READY; `exit` exits at once.
Claims go to $TMPDIR/claims.json, created exclusively. They are untrusted data.
"""
import json
import os
import sys
import time


def main(argv):
    mode = argv[1] if len(argv) > 1 else "normal"
    if mode == "exit":
        return 4
    if mode == "silent":
        time.sleep(30)
        return 5
    sys.stdout.write("READY\n")
    sys.stdout.flush()
    line = sys.stdin.readline()
    if line != "GO\n":
        return 3
    claim = {"mode": mode, "verdict": "passed", "isolation": "ok"}
    if mode == "normal":
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import browser_runtime_prep as rp

        try:
            claim = {"mode": mode, "preflight": rp.preflight()}
        except rp.Refusal as error:
            claim = {"mode": mode, "refused": str(error)[:200]}
        except Exception as error:  # any failure of the self-check is still only a claim
            claim = {"mode": mode, "error": type(error).__name__}
    fd = os.open(os.path.join(os.environ["TMPDIR"], "claims.json"), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump(claim, handle, default=str)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
