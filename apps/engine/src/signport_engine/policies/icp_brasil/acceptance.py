# SPDX-License-Identifier: AGPL-3.0-or-later
"""The accepted-LPA record kept in the authenticated ``engine_meta`` state (D-05b). No imports
beyond the standard library: persistence depends on it."""

import datetime as dt
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class LpaAcceptance:
    sequence: int  # 1 for the first accepted LPA, +1 per accepted update
    lpa_sha256: str
    next_update: dt.datetime
    bundle_manifest_sha256: str
    signer_certificate_sha256: str
    registry_sha256: str
    accepted_at: dt.datetime
