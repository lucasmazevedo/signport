# SPDX-License-Identifier: AGPL-3.0-or-later
"""Laboratory profile fixtures: a pinned directory of laboratory CRLs and the environment that selects it.
Synthetic material only; nothing here is an operational trust or evidence source."""

import hashlib
import json
from collections.abc import Mapping
from pathlib import Path

from support.engine import engine_env
from support.pki import LabPki
from support.revocation import crl, write_bundle


def write_lab_evidence(directory: Path, crls: Mapping[str, bytes], *, profile: str = "lab-synthetic") -> str:
    """Write the CRLs and a manifest; return the manifest SHA-256 to pin."""
    directory.mkdir(parents=True, exist_ok=True)
    entries = []
    for name, der in crls.items():
        (directory / name).write_bytes(der)
        entries.append({"file": name, "sha256": hashlib.sha256(der).hexdigest()})
    raw = json.dumps({"format": 1, "profile": profile, "crls": entries}).encode()
    (directory / "manifest.json").write_bytes(raw)
    return hashlib.sha256(raw).hexdigest()


def lab_env(
    tmp_path: Path,
    pki: LabPki,
    *,
    crls: Mapping[str, bytes] | None = None,
    profile: str = "test",
    bundle_id: str = "lab-synthetic",
    version: str = "lab-2026.12",
    **extra: str,
) -> dict[str, str]:
    """An Engine environment with a laboratory trust bundle and (by default) the CAs' empty CRLs."""
    bundle = tmp_path / "trust"
    digest = write_bundle(bundle, [pki.root], bundle_id=bundle_id, version=version)
    env = engine_env(
        tmp_path / "engine",
        ENGINE_PROFILE=profile,
        ENGINE_TRUST_BUNDLE_DIR=str(bundle),
        ENGINE_TRUST_BUNDLE_SHA256=digest,
        **extra,
    )
    wanted = (
        crls if crls is not None else {"root.crl": crl(pki.root), "intermediate.crl": crl(pki.intermediate)}
    )
    if wanted:
        evidence = tmp_path / "lab-revocation"
        env["ENGINE_LAB_REVOCATION_DIR"] = str(evidence)
        env["ENGINE_LAB_REVOCATION_SHA256"] = write_lab_evidence(evidence, wanted)
    return env


def evidence_env(directory: Path, pki: LabPki) -> dict[str, str]:
    """The pinned empty CRLs of the synthetic root and intermediate, as Engine environment members."""
    digest = write_lab_evidence(
        directory, {"root.crl": crl(pki.root), "intermediate.crl": crl(pki.intermediate)}
    )
    return {"ENGINE_LAB_REVOCATION_DIR": str(directory), "ENGINE_LAB_REVOCATION_SHA256": digest}
