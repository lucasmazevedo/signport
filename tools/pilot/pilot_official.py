# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Can the Engine accept the official ICP-Brasil basis today? (ADR-0025)

    pilot_official.py WORKDIR

Downloads the artifacts pinned in docs/references/icp-brasil/sources.json, verifying each SHA-256, and provisions a
fresh Engine directory with the E8 harness, with online revocation. WORKDIR must be outside the repository. No
certificate of a person is involved, no clock is changed and no check is relaxed: it fails when the Engine would.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

FILES = {
    "roots": ("ICP-Brasilv5.crt", "ICP-Brasilv12.crt"),
    "lpa": "LPA_PAdES.der",
    "lpa-signature": "LPA_PAdES.p7s",
    "pa": "PA_PAdES_AD_RB_v1_3.der",
}


def fetch_lpa_signature(repository: Path, target: Path) -> None:
    """The LPA's CMS signature is pinned inside the LPA's entry, which the repository's downloader does not read."""
    manifest = json.loads(
        (repository / "docs" / "references" / "icp-brasil" / "sources.json").read_text("utf-8")
    )
    entry = next(e for e in manifest["sources"] if e.get("id") == "LPA-PAdES")
    pinned = next(v for v in entry.values() if isinstance(v, dict) and str(v.get("url", "")).endswith(".p7s"))
    with urllib.request.urlopen(
        pinned["url"], timeout=60
    ) as reply:  # fixed official address, integrity by hash
        data = reply.read()
    if hashlib.sha256(data).hexdigest() == pinned["sha256"]:
        (target / FILES["lpa-signature"]).write_bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("workdir", type=Path)
    parser.add_argument("--repository", type=Path, default=Path(__file__).resolve().parents[2])
    args = parser.parse_args()
    repository = args.repository.resolve()
    workdir = args.workdir.resolve()
    artifacts = workdir.with_name(workdir.name + "-artifacts")

    def run(script: str, *arguments: str) -> int:
        command = [sys.executable, str(repository / "tools" / "engine-research" / script), *arguments]
        return subprocess.run(command, check=False).returncode

    # Entries that are only research references may fail; the five needed here are checked one by one.
    run("fetch_official_artifacts.py", str(artifacts))
    fetch_lpa_signature(repository, artifacts)
    needed = [*FILES["roots"], FILES["lpa"], FILES["lpa-signature"], FILES["pa"]]
    missing = [name for name in needed if not (artifacts / name).is_file()]
    if missing:
        print(f"NOT PROVISIONED: not downloaded with the pinned SHA-256: {', '.join(missing)}")
        return 1
    harness = "interop/signport_interop.py"
    if run(harness, "init", str(workdir), "--online-revocation"):
        return 1
    return run(
        harness,
        "provision",
        str(workdir),
        "--roots",
        *(str(artifacts / name) for name in FILES["roots"]),
        "--lpa",
        str(artifacts / FILES["lpa"]),
        "--lpa-signature",
        str(artifacts / FILES["lpa-signature"]),
        "--pa",
        str(artifacts / FILES["pa"]),
    )


if __name__ == "__main__":
    sys.exit(main())
