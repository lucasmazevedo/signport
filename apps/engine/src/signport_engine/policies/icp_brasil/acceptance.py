# SPDX-License-Identifier: AGPL-3.0-or-later
"""The accepted-LPA record kept in the authenticated key catalog (D-05b, E7B1-R02). No imports
beyond the standard library: persistence depends on it.

This is the HISTORICAL record of the most recent LPA accepted by an explicit maintenance
operation. It never means that the LPA is usable now: usability is decided at every use by
``state.evaluate_policy_context`` (re-authentication at the current time, E7B1-R05).
"""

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
    # E7B1-R01: what later updates must stay coherent with. Every revocation the accepted LPA
    # lists (OID, revocationDate; unknown OIDs included) and the signingTime its detached
    # signature declared (None when absent).
    revocations: tuple[tuple[str, dt.datetime], ...] = ()
    signed_at: dt.datetime | None = None
