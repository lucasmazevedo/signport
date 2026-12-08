# SPDX-License-Identifier: AGPL-3.0-or-later
"""Download the official ICP-Brasil artifacts listed in docs/references/icp-brasil/sources.json
and verify each one against the SHA-256 recorded there.

Development and research use only: the Engine never downloads anything (ADR-0015). Run it
manually, keep the target directory OUT of the repository (redistribution not verified, SPEC
§23 L08), and point SIGNPORT_ICP_ARTIFACTS at it for the spikes.

    python3 tools/engine-research/fetch_official_artifacts.py /path/outside/the/repo

Entries without a stable hash (gov.br HTML pages) are skipped. A hash mismatch is reported and
the file is kept with a ``.mismatch`` suffix for inspection; it never replaces a verified file.
"""

import hashlib
import json
import pathlib
import sys
import urllib.parse
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "docs" / "references" / "icp-brasil" / "sources.json"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    target = pathlib.Path(sys.argv[1]).resolve()
    if target == ROOT or ROOT in target.parents:
        print("refusing to download inside the repository")
        return 2
    target.mkdir(parents=True, exist_ok=True)
    sources = json.loads(MANIFEST.read_text())["sources"]
    failures = 0
    for entry in sources:
        url, digest = entry.get("url"), entry.get("sha256")
        if not url or not digest:
            continue
        name = pathlib.PurePosixPath(urllib.parse.urlparse(url).path).name or entry["id"]
        request = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - fixed official URLs
                data = response.read()
        except OSError as exc:
            print(f"FAIL  {entry['id']}: {exc}")
            failures += 1
            continue
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            (target / (name + ".mismatch")).write_bytes(data)
            print(f"DIFF  {entry['id']}: expected {digest}, got {actual} (content may have been republished)")
            failures += 1
            continue
        (target / name).write_bytes(data)
        print(f"OK    {entry['id']} -> {name}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
