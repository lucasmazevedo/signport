# SPDX-License-Identifier: AGPL-3.0-or-later
"""Publication authorizations for repository-level tests (E7B2-R04). Synthetic values only."""

import dataclasses
import datetime as dt
from typing import Any

from signport_engine.persistence.repository import (
    ArtifactInfo,
    FencingToken,
    PreparationRecord,
    PublicationAuthorization,
)

FAR = dt.datetime(2099, 1, 1, tzinfo=dt.UTC)


def authorization_for(
    record: PreparationRecord, token: FencingToken, *, sha256: str = "0" * 64, size: int = 1, **changes: Any
) -> PublicationAuthorization:
    """An authorization matching ``record`` (claimed) and ``token``; ``changes`` override members."""
    auth = PublicationAuthorization(
        preparation_id=record.preparation_id,
        attempt_id=record.completion_attempt_id or "",
        completion_binding=record.completion_binding or "",
        lease_owner=token.owner,
        state_version=token.state_version + 1,
        artifact_ref=f"artifacts/{record.preparation_id}/{sha256}.bin",
        artifact_sha256=sha256,
        artifact_size=size,
        signature_sha256="1" * 64,
        signed_attributes_digest_b64=record.signed_attributes_digest_b64,
        policy_internal_id="synthetic-adrb-1.3",
        generation_profile="pades-adrb/1",
        registry_sha256="2" * 64,
        lpa_sha256="3" * 64,
        lpa_sequence=1,
        lpa_next_update=FAR,
        decided_at=record.updated_at,
    )
    return dataclasses.replace(auth, **changes)


def open_window(now: dt.datetime | None) -> tuple[dt.datetime, dt.datetime]:
    """A decision window that contains ``now`` (or the real current time): the temporal check is
    mandatory (E9); tests that exercise its bounds pass their own window."""
    at = now or dt.datetime.now(dt.UTC)
    return (at - dt.timedelta(days=3650), at + dt.timedelta(days=3650))


def authorize(
    repo: Any,
    record: PreparationRecord,
    token: FencingToken,
    *,
    deadline: dt.datetime,
    now: dt.datetime | None = None,
    key_id: str = "k1",
    **changes: Any,
) -> tuple[FencingToken, ArtifactInfo]:
    """Authorize the publication of a synthetic artifact; returns the new token and the artifact."""
    auth = authorization_for(record, token, **changes)
    done = repo.authorize_publication(
        record.preparation_id,
        token=token,
        authorization=auth,
        deadline=deadline,
        decision_window=open_window(now),
        now=now,
    )
    return FencingToken(token.owner, done.state_version), ArtifactInfo(
        auth.artifact_ref, auth.artifact_sha256, auth.artifact_size, key_id
    )
