# SPDX-License-Identifier: AGPL-3.0-or-later
"""E10-REV-06: mutation L02 (``RLIMIT_AS`` not applied) executed on Linux, where the kernel
enforces the limit. Development and CI validation tool; never part of the Engine.

1. Baseline: the regression test passes on the unmutated source.
2. Mutation: only the ``RLIMIT_AS`` application of ``api/worker.py`` is removed (exact anchor,
   must occur once).
3. The same test must fail with its own assertion (``DID NOT RAISE``: the 3 GiB allocation that
   the 2 GiB limit refuses now succeeds).
4. The original file is restored and its SHA-256 verified, whatever happened.
Prints the evidence (environment, source identity, command, results) and exits 0 only when the
mutant is detected for that reason.
"""

import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

ENGINE = Path(__file__).resolve().parents[3] / "apps" / "engine"
TARGET = ENGINE / "src" / "signport_engine" / "api" / "worker.py"
ANCHOR = "        resource.setrlimit(resource.RLIMIT_AS, (size, size))\n"
TEST = "tests/http/test_e10_isolation.py::test_address_space_limit_on_linux_or_production_refused_elsewhere"
COMMAND = [sys.executable, "-m", "pytest", "-q", "-rf", "-p", "no:cacheprovider", TEST]


def run() -> tuple[int, str]:
    env = dict(os.environ, SIGNPORT_REQUIRE_OPENSSL="1", SIGNPORT_REQUIRE_LEGACY_ENGINE="1")
    done = subprocess.run(COMMAND, cwd=ENGINE, env=env, capture_output=True, text=True, timeout=900)
    return done.returncode, done.stdout + done.stderr


def last(text: str, marker: str) -> str:
    lines = [line.strip() for line in text.splitlines() if marker in line]
    return lines[-1] if lines else ""


def main() -> int:
    if not sys.platform.startswith("linux"):
        sys.exit("L02 is only meaningful on Linux (the kernel enforces RLIMIT_AS)")
    original = TARGET.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    text = original.decode()
    if text.count(ANCHOR) != 1:
        sys.exit("L02 anchor does not apply exactly once: infrastructure failure")
    evidence: dict[str, object] = {
        "mutant": "L02 address-space limit omitted (RLIMIT_AS)",
        "platform": platform.platform(),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ENGINE, capture_output=True, text=True).stdout.strip(),
        "worker_sha256": digest,
        "command": " ".join(["python", *COMMAND[1:]]),
    }
    code, out = run()
    evidence["baseline"] = {"exit": code, "summary": last(out, "passed") or last(out, "failed")}
    if code != 0:
        print(json.dumps(evidence, indent=2))
        sys.exit("baseline is not green: the mutant cannot be judged")
    try:
        TARGET.write_text(text.replace(ANCHOR, "        pass  # L02: RLIMIT_AS not applied\n"))
        code, out = run()
    finally:
        TARGET.write_bytes(original)
    restored = hashlib.sha256(TARGET.read_bytes()).hexdigest() == digest
    reason = last(out, "DID NOT RAISE")
    evidence["mutated"] = {"exit": code, "summary": last(out, "failed") or last(out, "passed"), "assertion": reason}
    evidence["restored_identical"] = restored
    detected = code != 0 and bool(reason) and restored
    evidence["result"] = "DETECTED" if detected else "NOT DETECTED"
    print(json.dumps(evidence, indent=2))
    return 0 if detected else 1


if __name__ == "__main__":
    sys.exit(main())
