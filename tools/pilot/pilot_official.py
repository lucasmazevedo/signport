# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Can the Engine accept the official ICP-Brasil basis today? (ADR-0025)

    pilot_official.py WORKDIR

Downloads the artifacts pinned in docs/references/icp-brasil/sources.json, verifying each SHA-256, and provisions a
fresh Engine directory with the E8 harness, with online revocation. WORKDIR must be outside the repository. No
certificate of a person is involved, no clock is changed and no check is relaxed: it fails when the Engine would.

The Engine never downloads what authenticates the LPA (ADR-0015): the operator provisions the intermediate
authority of its signer and the revocation lists of that path. They are not pinned, because the lists change every
few hours, and they are not trusted: the Engine accepts only a path to the pinned root, with both lists signed,
current and not revoking.
"""

import argparse
import datetime as dt
import hashlib
import http.client
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

from asn1crypto import cms, crl

FILES = {
    "roots": ("ICP-Brasilv5.crt", "ICP-Brasilv12.crt"),
    "lpa": "LPA_PAdES.der",
    "lpa-signature": "LPA_PAdES.p7s",
    "pa": "PA_PAdES_AD_RB_v1_3.der",
}
# As the certificate of the LPA's signer and the one of its authority name them.
SIGNER_AUTHORITY = "http://repositorio.serpro.gov.br/cadeias/acprv5.p7b"
SIGNER_CRLS = (
    "http://repositorio.serpro.gov.br/lcr/acprv5.crl",
    "http://acraiz.icpbrasil.gov.br/LCRacraizv5.crl",
)
MAX_BYTES = 1024 * 1024
# The Engine authenticates the LPA again when it prepares, completes and validates, with these same lists. One that
# ended in between would spend the only signature allowed and publish nothing: a session of one hour, and the rest.
LIST_LIFE = dt.timedelta(hours=2)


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


def fetch(url: str) -> bytes:
    # A fixed official address, over HTTP as the certificates name it; the Engine verifies the content.
    with urllib.request.urlopen(url, timeout=60) as reply:
        data = reply.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError(f"too large: {url}")
    return data


def fetch_signer_path(target: Path) -> tuple[list[str], list[str]]:
    """The signer's intermediate authority and the two revocation lists, as files for the harness."""
    chain, lists = [], []
    bag = cms.ContentInfo.load(fetch(SIGNER_AUTHORITY), strict=True)["content"]
    for choice in bag["certificates"]:
        certificate = choice.chosen
        if certificate.subject != certificate.issuer:  # the root is the pinned one, never this copy
            path = target / f"lpa-ca-{len(chain)}.der"
            path.write_bytes(certificate.dump())
            chain.append(str(path))
    for url in SIGNER_CRLS:
        path = target / f"lpa-crl-{len(lists)}.crl"
        data = fetch(url)
        until = crl.CertificateList.load(data, strict=True)["tbs_cert_list"]["next_update"].native
        print(f"revocation list {path.name}: until {until:%Y-%m-%dT%H:%M:%SZ}")
        if until - dt.datetime.now(dt.UTC) < LIST_LIFE:
            raise ValueError(f"{url} ends too soon for a session; try again after the next one is issued")
        path.write_bytes(data)
        lists.append(str(path))
    return chain, lists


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
    try:
        chain, lists = fetch_signer_path(artifacts)
    except (OSError, ValueError, TypeError, AttributeError, http.client.HTTPException) as error:
        print(
            f"NOT PROVISIONED: the path of the LPA's signer was not obtained: {type(error).__name__}: {error}"
        )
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
        "--lpa-chain",
        *chain,
        "--lpa-crl",
        *lists,
    )


if __name__ == "__main__":
    sys.exit(main())
