# SPDX-License-Identifier: AGPL-3.0-or-later
"""Laboratory revocation evidence (development and tests only).

The synthetic PKI of the laboratory has no revocation service. Without evidence the path
validator cannot close the chain, so the chain, revocation and policy dimensions are all
``indeterminate`` (never ``valid``). This module lets a LABORATORY profile supply CRLs that were
issued by the laboratory CAs, as evidence the validator evaluates exactly like any other
supplied evidence: signature, issuer, scope, ``thisUpdate`` and ``nextUpdate`` are all checked
by the existing validation, and a revoked certificate stays revoked.

It is not a bypass: it adds no trust and relaxes no check. Three independent conditions must
hold, each a startup refusal otherwise:

* ``ENGINE_PROFILE=test`` (never ``production`` or ``development``);
* the trust bundle is a laboratory bundle (``bundle_id`` ``lab-*`` and version ``lab-*``), so
  the evidence is never combined with operational trust and the report names the laboratory;
* the evidence directory and its manifest hash are pinned, like the trust bundle.

A laboratory trust bundle is in turn refused outside the ``test`` profile.
"""

import hashlib
import hmac
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from signport_engine.errors import ConfigurationError, EngineError
from signport_engine.validation.policy import EvidenceLimits, RevocationEvidence
from signport_engine.validation.trust import (
    MANIFEST_NAME,
    TrustStore,
    _read_regular,  # pyright: ignore[reportPrivateUsage]
    _reject_duplicates,  # pyright: ignore[reportPrivateUsage]
)

LAB_PREFIX = "lab-"
MAX_CRLS = 16  # below EvidenceLimits.max_items (20), which also counts evidence supplied with a request
MAX_CRL_BYTES = 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024
_FILE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.crl$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


def is_lab_trust(trust: TrustStore) -> bool:
    return trust.bundle_id.startswith(LAB_PREFIX) and trust.version.startswith(LAB_PREFIX)


def require_profile_matches_trust(env: Mapping[str, str], trust: TrustStore) -> None:
    """A laboratory bundle only in the ``test`` profile; no mixed or half-laboratory bundle."""
    profile = env.get("ENGINE_PROFILE", "production")
    named = trust.bundle_id.startswith(LAB_PREFIX) or trust.version.startswith(LAB_PREFIX)
    if named and not is_lab_trust(trust):
        raise ConfigurationError("a laboratory trust bundle needs a lab- id and a lab- version")
    if named and profile != "test":
        raise ConfigurationError("a laboratory trust bundle is refused outside the test profile")


def load_lab_evidence(env: Mapping[str, str], trust: TrustStore) -> RevocationEvidence | None:
    directory_name = env.get("ENGINE_LAB_REVOCATION_DIR", "")
    digest = env.get("ENGINE_LAB_REVOCATION_SHA256", "")
    if not directory_name and not digest:
        return None
    if not directory_name or not digest:
        raise ConfigurationError("ENGINE_LAB_REVOCATION_DIR and ENGINE_LAB_REVOCATION_SHA256 go together")
    if env.get("ENGINE_PROFILE", "production") != "test":
        raise ConfigurationError("laboratory revocation evidence is refused outside the test profile")
    if not is_lab_trust(trust):
        raise ConfigurationError("laboratory revocation evidence needs a laboratory trust bundle")
    if not _SHA256.fullmatch(digest):
        raise ConfigurationError("laboratory evidence manifest hash must be 64 lowercase hex characters")
    directory = Path(directory_name)
    if not directory.is_absolute() or directory.is_symlink() or not directory.is_dir():
        raise ConfigurationError("laboratory evidence directory must be an absolute, real directory")
    raw = _read_regular(directory / MANIFEST_NAME, MAX_MANIFEST_BYTES)
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), digest):
        raise ConfigurationError("laboratory evidence manifest does not match the configured hash")
    try:
        doc: Any = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ConfigurationError("laboratory evidence manifest is not valid JSON") from None
    if (
        not isinstance(doc, dict)
        or set(doc) != {"format", "profile", "crls"}
        or type(doc["format"]) is not int
        or doc["format"] != 1
    ):
        raise ConfigurationError("laboratory evidence manifest has unexpected or missing keys")
    if doc["profile"] != "lab-synthetic":
        raise ConfigurationError("laboratory evidence manifest names another profile")
    entries = doc["crls"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_CRLS:
        raise ConfigurationError("laboratory evidence must list between 1 and 16 CRLs")
    crls: list[bytes] = []
    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"file", "sha256"}:
            raise ConfigurationError("laboratory evidence entry has unexpected keys")
        name, expected = entry["file"], entry["sha256"]
        if not isinstance(name, str) or not _FILE.fullmatch(name) or name in names:
            raise ConfigurationError("invalid or duplicate laboratory evidence file name")
        if not isinstance(expected, str) or not _SHA256.fullmatch(expected):
            raise ConfigurationError("invalid laboratory evidence hash")
        names.add(name)
        der = _read_regular(directory / name, MAX_CRL_BYTES)
        if not hmac.compare_digest(hashlib.sha256(der).hexdigest(), expected):
            raise ConfigurationError(f"laboratory evidence hash mismatch: {name}")
        crls.append(der)
    if {p.name for p in directory.iterdir()} - names - {MANIFEST_NAME}:
        raise ConfigurationError("laboratory evidence directory contains files not listed in the manifest")
    evidence = RevocationEvidence(crls=tuple(crls))
    try:
        evidence.check(
            EvidenceLimits()
        )  # well-formed DER CRLs within the limits, at startup, not at first use
    except EngineError:
        raise ConfigurationError(
            "laboratory evidence is not a set of well-formed CRLs within the limits"
        ) from None
    return evidence
