# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7b.2 review findings R02 and R04 (ADR-0015 amendment, ADR-0016). Synthetic PKI and policy only.

R02 — normative acceptance checkpoint: a second authenticated record, distinct from the key
catalog and written in the same transaction, that detects an isolated rollback, removal or edit
of either record. A coordinated restore of both (or of the whole database) is NOT detected.

R04 — durable publication authorization: the live lease holder records, fenced and authenticated,
the decision to publish one exact artifact before writing it. Recovery reconciles that artifact
without re-deciding the normative context, never signs again and never adopts an artifact without
its matching authorization.
"""

import asyncio
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import sqlite3
import threading
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from support import normative
from support.engine import (
    ATTEMPT_ID,
    INSTANCE_ID,
    CrashAt,
    FakeClock,
    SimulatedCrash,
    engine_env,
    new_key,
    repository,
    service,
    sign_view,
)
from support.forge import artifact_aad, blob_store, forge_signed_pdf, load_prepared
from support.icp_policy import LpaItem, lpa_signer, sign_lpa, synthetic_lpa
from support.icp_policy import write_bundle as write_policy_bundle
from support.pki import NOW, LabPki
from support.publication import FAR, authorization_for, authorize
from support.revocation import crl, no_network

from signport_engine.crypto.envelope import EnvelopeKind
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.persistence.repository import ClaimKind, PreparationStatus
from signport_engine.persistence.sqlite import SqlitePreparationRepository
from signport_engine.service import PreparationService, PreparationView

pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network
DOC = "01936f3c-0000-7000-8000-0000000000c4"


# ---------------------------------------------------------------------------------- helpers
def prepare(svc: PreparationService, pki: LabPki, pdf: bytes) -> PreparationView:
    return run(
        svc.prepare(
            pdf,
            document_version_id=DOC,
            expected_document_sha256=sha256_hex(pdf),
            certificate_der=pki.signer.der,
            chain_der=pki.chain_der,
            policy="icpbr-pades-rb",
        )
    )


def complete(svc: PreparationService, view: PreparationView, sig: bytes) -> Any:
    return run(
        svc.complete(
            view.record.preparation_id,
            attempt_id=ATTEMPT_ID,
            signature=sig,
            signature_algorithm="RSA_PKCS1_V1_5",
            certificate_sha256=view.record.certificate_sha256,
        )
    )


@contextlib.contextmanager
def db(env: dict[str, str]) -> Generator[sqlite3.Connection]:
    with contextlib.closing(sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")) as conn, conn:
        yield conn


def meta(env: dict[str, str], key: str) -> str | None:
    with db(env) as conn:
        row = conn.execute("SELECT value FROM engine_meta WHERE key = ?", (key,)).fetchone()
    return None if row is None else str(row[0])


def put_meta(env: dict[str, str], key: str, value: str | None) -> None:
    with db(env) as conn:
        if value is None:
            conn.execute("DELETE FROM engine_meta WHERE key = ?", (key,))
        else:
            conn.execute(
                "INSERT INTO engine_meta VALUES (?, ?) "
                "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                (key, value),
            )


def newer_bundle(
    tmp: Path,
    pki: LabPki,
    env: normative.SyntheticNormative,
    *,
    days: int,
    revoked: bool = False,
    crl_days: int = 365,
) -> dict[str, str]:
    """A synthetic LPA with ``nextUpdate`` = NOW + ``days`` (optionally revoking the policy)."""
    lpa = synthetic_lpa(
        [
            LpaItem(
                normative.POLICY_OID,
                normative.PERIOD,
                hashlib.sha256(env.pa).hexdigest(),
                revoked_at=NOW - dt.timedelta(hours=1) if revoked else None,
            )
        ],
        NOW + dt.timedelta(days=days),
    )
    this, nxt = NOW - dt.timedelta(days=30), NOW + dt.timedelta(days=crl_days)
    directory = tmp / f"lpa-{days}-{revoked}-{crl_days}"
    digest = write_policy_bundle(
        directory,
        lpa=lpa,
        signature=sign_lpa(lpa, lpa_signer(pki.intermediate)),
        policies=[env.pa],
        certificates=[pki.intermediate.der],
        crls=[
            crl(pki.root, this_update=this, next_update=nxt),
            crl(pki.intermediate, this_update=this, next_update=nxt),
        ],
    )
    return {"ENGINE_POLICY_BUNDLE_DIR": str(directory), "ENGINE_POLICY_BUNDLE_SHA256": digest}


def keyfile_env(tmp: Path) -> tuple[dict[str, str], Callable[[str, dict[str, str]], None]]:
    keyfile = tmp / "keys.json"
    env = engine_env(tmp / "engine")
    env.pop("ENGINE_STATE_KEY", None)
    env.pop("ENGINE_STATE_KEY_ID", None)
    env["ENGINE_STATE_KEY_FILE"] = str(keyfile)

    def ring(active: str, keys: dict[str, str]) -> None:
        keyfile.write_text(json.dumps({"active_key_id": active, "keys": keys}))
        keyfile.chmod(0o600)

    return env, ring


def crash_after_artifact(
    env: dict[str, str], clock: FakeClock, pki: LabPki, pdf: bytes
) -> tuple[PreparationView, bytes, str]:
    """A preparation whose process died after the durable publication, before the commit."""
    view = prepare(service(env, clock=clock), pki, pdf)
    sig = sign_view(pki.signer, view)
    with pytest.raises(SimulatedCrash):
        complete(service(env, clock=clock, faults=CrashAt("after_artifact_write")), view, sig)
    pid = view.record.preparation_id
    refs = [b for b in blob_store(env).all_blobs() if b.startswith(f"artifacts/{pid}/")]
    assert len(refs) == 1
    return view, sig, refs[0]


def status(env: dict[str, str], pid: str) -> PreparationStatus:
    return repository(env).get(pid).status


# ============================================================================ R02 — checkpoint
def test_checkpoint_is_written_with_the_catalog_and_binds_it(tmp_path: Path) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)  # accepts the session LPA
    catalog = json.loads(meta(env, "key_catalog") or "")["doc"]
    checkpoint = json.loads(meta(env, "normative_checkpoint") or "")["doc"]
    assert catalog["v"] == 4
    assert checkpoint["v"] == 1
    assert checkpoint["i"] == INSTANCE_ID
    assert (checkpoint["k"], checkpoint["g"]) == (catalog["k"], catalog["g"])
    assert (
        checkpoint["c"]
        == hashlib.sha256(
            json.dumps(catalog, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        ).hexdigest()
    )
    assert (checkpoint["n"], checkpoint["l"]) == (catalog["l"]["n"], catalog["l"]["l"])


def test_new_installation_has_a_checkpoint_without_lpa(tmp_path: Path) -> None:
    env = engine_env(tmp_path / "engine")
    svc = service(env, accept=False)
    assert svc.repository.lpa_acceptance() is None
    checkpoint = json.loads(meta(env, "normative_checkpoint") or "")["doc"]
    assert (checkpoint["n"], checkpoint["l"]) == (0, None)


def test_isolated_restore_of_an_earlier_checkpoint_is_refused(
    tmp_path: Path, pki: LabPki, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    earlier = meta(env, "normative_checkpoint")
    newer = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70)
    run(service(newer).accept_policy_lpa())
    current = meta(env, "normative_checkpoint")
    assert earlier != current
    put_meta(env, "normative_checkpoint", earlier)
    with pytest.raises(StateIntegrityError, match="does not match"):
        repository(env).lpa_acceptance()
    with pytest.raises(StateIntegrityError):
        service(newer)
    put_meta(env, "normative_checkpoint", current)
    assert repository(env).lpa_acceptance().sequence == 2  # type: ignore[union-attr]


@pytest.mark.parametrize("member", ["n", "l", "g", "c", "i", "k", "v"])
def test_edited_checkpoint_is_refused(tmp_path: Path, member: str) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    stored = json.loads(meta(env, "normative_checkpoint") or "")
    stored["doc"][member] = {"n": 7, "l": "0" * 64, "g": 99, "c": "1" * 64, "i": "x", "k": "k9", "v": 2}[
        member
    ]
    put_meta(env, "normative_checkpoint", json.dumps(stored))
    with pytest.raises((StateIntegrityError, ConfigurationError)):
        repository(env).lpa_acceptance()


def test_authenticated_but_inconsistent_checkpoint_is_refused(tmp_path: Path) -> None:
    """Defence beyond the MAC: even a checkpoint authenticated by the right key is compared with
    the exact catalog (sequence and LPA hash), so a correctly tagged but different identity fails."""
    env = engine_env(tmp_path / "engine")
    service(env)
    repo = repository(env)
    stored = json.loads(meta(env, "normative_checkpoint") or "")
    doc = dict(stored["doc"], n=stored["doc"]["n"] + 1)
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    tag = repo._macs.tag(doc["k"], b"normative-checkpoint\x00v1\x00", canonical)  # pyright: ignore[reportPrivateUsage]
    put_meta(env, "normative_checkpoint", json.dumps({"doc": doc, "mac": tag.hex()}))
    with pytest.raises(StateIntegrityError, match="does not match"):
        repo.lpa_acceptance()


def test_checkpoint_forged_without_the_key_for_a_restored_catalog_is_refused(
    tmp_path: Path, pki: LabPki, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """The checkpoint content is computable from the catalog alone: an attacker without the key
    who restores an earlier catalog and writes a matching checkpoint is stopped by its MAC."""
    env = engine_env(tmp_path / "engine")
    service(env)
    earlier = json.loads(meta(env, "key_catalog") or "")
    newer = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70)
    run(service(newer).accept_policy_lpa())
    catalog = earlier["doc"]
    canonical = json.dumps(catalog, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    forged = {
        "v": 1,
        "i": INSTANCE_ID,
        "k": catalog["k"],
        "g": catalog["g"],
        "c": hashlib.sha256(canonical).hexdigest(),
        "n": catalog["l"]["n"],
        "l": catalog["l"]["l"],
    }
    put_meta(env, "key_catalog", json.dumps(earlier))
    put_meta(env, "normative_checkpoint", json.dumps({"doc": forged, "mac": "00" * 32}))
    with pytest.raises(StateIntegrityError, match="authentication failed"):
        repository(env).lpa_acceptance()


@pytest.mark.parametrize("raw", ["{", '{"doc": 1, "mac": "00"}', '{"doc": {}, "mac": "zz"}'])
def test_malformed_checkpoint_is_refused(tmp_path: Path, raw: str) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    put_meta(env, "normative_checkpoint", raw)
    with pytest.raises(StateIntegrityError):
        repository(env).lpa_acceptance()


def test_removed_checkpoint_is_refused_and_never_recreated(tmp_path: Path) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    put_meta(env, "normative_checkpoint", None)
    for attempt in (lambda: repository(env).lpa_acceptance(), lambda: service(env)):
        with pytest.raises(StateIntegrityError, match="checkpoint is missing"):
            attempt()
    assert meta(env, "normative_checkpoint") is None  # not silently re-created


def test_removed_catalog_with_checkpoint_present_is_refused(tmp_path: Path) -> None:
    env = engine_env(tmp_path / "engine")
    service(env, accept=False)  # nothing but the catalog and the checkpoint was written
    with db(env) as conn:
        conn.execute("DELETE FROM engine_meta WHERE key = 'key_catalog'")
        conn.execute("DELETE FROM nonce_counters")
        conn.execute("DELETE FROM key_registry")
    with pytest.raises(StateIntegrityError, match="catalog is missing"):  # never a fresh history
        service(env)


def test_state_copied_from_another_installation_is_refused(tmp_path: Path) -> None:
    key = new_key()
    env = engine_env(tmp_path / "a", key=key)
    service(env)
    other = engine_env(tmp_path / "b", key=key, ENGINE_INSTANCE_ID="01936f3c-0000-7000-8000-0000000000bb")
    service(other)
    put_meta(other, "normative_checkpoint", meta(env, "normative_checkpoint"))
    with pytest.raises(StateIntegrityError):
        repository(other).lpa_acceptance()
    put_meta(other, "key_catalog", meta(env, "key_catalog"))  # both records copied
    with pytest.raises(StateIntegrityError):
        repository(other).lpa_acceptance()


@pytest.mark.parametrize("fail_on", ["catalog", "checkpoint"])
def test_crash_while_writing_leaves_the_previous_consistent_state(
    tmp_path: Path,
    pki: LabPki,
    synthetic_policy_environment: normative.SyntheticNormative,
    monkeypatch: pytest.MonkeyPatch,
    fail_on: str,
) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    before = (meta(env, "key_catalog"), meta(env, "normative_checkpoint"))
    newer = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70)
    operator = service(newer)
    real_checkpoint = SqlitePreparationRepository._checkpoint_doc  # pyright: ignore[reportPrivateUsage]

    def crash_checkpoint(self: SqlitePreparationRepository, catalog: dict[str, Any]) -> dict[str, Any]:
        raise SimulatedCrash("checkpoint")

    def crash_catalog(*_a: Any, **_k: Any) -> None:
        raise SimulatedCrash("catalog")

    with monkeypatch.context() as m:
        if fail_on == "catalog":
            m.setattr(SqlitePreparationRepository, "_write_catalog", crash_catalog)
        else:  # the catalog row was already written in the transaction
            m.setattr(SqlitePreparationRepository, "_checkpoint_doc", crash_checkpoint)
        with pytest.raises(SimulatedCrash):
            run(operator.accept_policy_lpa())
    assert (meta(env, "key_catalog"), meta(env, "normative_checkpoint")) == before
    assert repository(env).lpa_acceptance().sequence == 1  # type: ignore[union-attr]
    assert real_checkpoint is SqlitePreparationRepository._checkpoint_doc  # pyright: ignore[reportPrivateUsage]
    run(operator.accept_policy_lpa())  # retried after the crash: committed atomically
    assert repository(env).lpa_acceptance().sequence == 2  # type: ignore[union-attr]
    service(newer)  # restart: consistent


def test_concurrent_acceptances_leave_one_consistent_checkpoint(
    tmp_path: Path, pki: LabPki, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    env = engine_env(tmp_path / "engine")
    service(env)
    newer = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70)
    operators = [service(newer) for _ in range(3)]
    results: list[Any] = []

    def accept(svc: PreparationService) -> None:
        try:
            results.append(asyncio.run(svc.accept_policy_lpa()).sequence)
        except EngineError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=accept, args=(svc,)) for svc in operators]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert 2 in results
    assert set(results) <= {2, ErrorCode.SERVICE_UNAVAILABLE}
    checkpoint = json.loads(meta(env, "normative_checkpoint") or "")["doc"]
    assert checkpoint["n"] == 2
    assert repository(env).lpa_acceptance().sequence == 2  # type: ignore[union-attr]


def test_rotation_rewrap_retirement_and_restart_keep_the_checkpoint(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, ring = keyfile_env(tmp_path)
    k1, k2 = new_key(), new_key()
    ring("k1", {"k1": k1})
    svc = service(env)
    accepted = svc.repository.lpa_acceptance()
    prepare(svc, pki, pdf)
    ring("k2", {"k1": k1, "k2": k2})
    rotated = service(env)
    checkpoint = json.loads(meta(env, "normative_checkpoint") or "")["doc"]
    assert checkpoint["k"] == "k2"  # re-authenticated with the new active key in the same transaction
    rotated.rewrap()
    rotated.retire_key("k1")
    ring("k2", {"k2": k2})  # the retired key's material leaves the keyring
    restarted = service(env)
    assert restarted.repository.lpa_acceptance() == accepted  # history preserved, never reset
    assert json.loads(meta(env, "normative_checkpoint") or "")["doc"]["n"] == accepted.sequence  # type: ignore[union-attr]


def test_process_started_before_an_acceptance_sees_the_new_state(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """An acceptance does not bump the key generation (processes do not cache the normative
    state): a running process reads the new, consistent record; with its older bundle the
    context is outdated (refused), never the earlier LPA."""
    env = engine_env(tmp_path / "engine")
    running = service(env)
    newer = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70)
    run(service(newer).accept_policy_lpa())
    assert running.repository.lpa_acceptance().sequence == 2  # type: ignore[union-attr]
    with pytest.raises(EngineError) as exc:
        prepare(running, pki, pdf)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE


def _as_e7b1_directory(env: dict[str, str]) -> None:
    """Rewrite a current directory as the E7b.1 local commits left it: schema v2, catalog
    format 3 (authenticated under its label), no checkpoint and no publication table."""
    repo = repository(env)
    stored = json.loads(meta(env, "key_catalog") or "")
    doc = dict(stored["doc"], v=3)
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    tag = repo._macs.tag(doc["k"], b"key-catalog\x00v3\x00", canonical)  # pyright: ignore[reportPrivateUsage]
    put_meta(env, "key_catalog", json.dumps({"doc": doc, "mac": tag.hex()}))
    put_meta(env, "normative_checkpoint", None)
    with db(env) as conn:
        conn.execute("DROP TABLE publication_authorizations")
        conn.execute("DELETE FROM schema_migrations WHERE version = 3")


def test_e7b1_format_3_directory_is_upgraded_preserving_the_normative_history(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env = engine_env(tmp_path / "engine")
    svc = service(env)
    accepted = svc.repository.lpa_acceptance()
    view = prepare(svc, pki, pdf)
    _as_e7b1_directory(env)
    generation = json.loads(meta(env, "key_catalog") or "")["doc"]["g"]
    upgraded = service(env, accept=False)  # migration v3 + format 4 + checkpoint, one transaction
    catalog = json.loads(meta(env, "key_catalog") or "")["doc"]
    assert (catalog["v"], catalog["g"]) == (4, generation + 1)  # running processes must restart
    assert upgraded.repository.lpa_acceptance() == accepted  # sequence, revocations, hashes
    assert meta(env, "normative_checkpoint") is not None
    done = complete(upgraded, view, sign_view(pki.signer, view))  # pending preparation still finishes
    assert done.record.status is PreparationStatus.COMPLETED


def test_format_3_catalog_is_never_accepted_outside_the_migration(tmp_path: Path) -> None:
    """Once the schema has migration v3, an earlier catalog format (isolated restore of a
    pre-upgrade catalog, with or without the checkpoint) fails closed."""
    env = engine_env(tmp_path / "engine")
    service(env)
    checkpoint = meta(env, "normative_checkpoint")
    _as_e7b1_directory(env)
    with db(env) as conn:  # schema v3 still recorded: only the catalog went back
        conn.execute(
            "CREATE TABLE publication_authorizations (preparation_id TEXT PRIMARY KEY, "
            "state_version INTEGER NOT NULL, document TEXT NOT NULL, mac_key_id TEXT NOT NULL, "
            "mac BLOB NOT NULL)"
        )
        conn.execute("INSERT INTO schema_migrations VALUES (3, '2026-12-01T00:00:00Z')")
    with pytest.raises(StateIntegrityError, match="predates the database schema"):
        service(env)
    put_meta(env, "normative_checkpoint", checkpoint)
    with pytest.raises(StateIntegrityError, match="older than its normative checkpoint"):
        service(env)


def test_upgrade_refuses_an_unauthenticated_format_3_catalog(tmp_path: Path) -> None:
    """During the migration there is no checkpoint yet: the format-3 catalog MAC is the only
    protection of the normative history being upgraded, and it must be verified."""
    env = engine_env(tmp_path / "engine")
    service(env)
    _as_e7b1_directory(env)
    stored = json.loads(meta(env, "key_catalog") or "")
    put_meta(env, "key_catalog", json.dumps(dict(stored, mac="00" * 32)))
    with pytest.raises(StateIntegrityError, match="authentication failed"):
        service(env)
    assert meta(env, "normative_checkpoint") is None  # nothing was upgraded


def test_running_process_never_reads_an_earlier_catalog_format(tmp_path: Path) -> None:
    """A process already initialized never takes a format-3 catalog put back under it as an
    upgrade: only the migrating transaction may read earlier formats."""
    env = engine_env(tmp_path / "engine")
    service(env)
    repo = repository(env)
    stored = json.loads(meta(env, "key_catalog") or "")
    doc = dict(stored["doc"], v=3)
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    tag = repo._macs.tag(doc["k"], b"key-catalog\x00v3\x00", canonical)  # pyright: ignore[reportPrivateUsage]
    put_meta(env, "key_catalog", json.dumps({"doc": doc, "mac": tag.hex()}))
    put_meta(env, "normative_checkpoint", None)
    with pytest.raises(StateIntegrityError, match="predates the database schema"):
        repo.lpa_acceptance()


def test_pre_upgrade_catalog_restored_next_to_the_checkpoint_is_refused_by_the_migration(
    tmp_path: Path,
) -> None:
    """A pre-upgrade (format 3) catalog put back in isolation over an upgraded directory whose
    schema rows were also rewound still meets the checkpoint: the migration refuses to upgrade it."""
    env = engine_env(tmp_path / "engine")
    service(env)
    checkpoint = meta(env, "normative_checkpoint")
    _as_e7b1_directory(env)  # schema v2 and format 3: the migration would run again
    put_meta(env, "normative_checkpoint", checkpoint)
    with pytest.raises(StateIntegrityError, match="older than its normative checkpoint"):
        service(env)


# ============================================================================ R04 — publication
def test_completion_records_the_authorization_before_the_artifact(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    seen: list[tuple[str, bool, bool]] = []
    svc = service(env, clock=clock)
    view = prepare(svc, pki, pdf)
    pid = view.record.preparation_id

    class Probe:
        def hit(self, name: str) -> None:
            auth = repository(env).publication_authorization(pid)
            on_disk = any(b.startswith(f"artifacts/{pid}/") for b in blob_store(env).all_blobs())
            seen.append((name, auth is not None, on_disk))

    sig = sign_view(pki.signer, view)
    done = complete(service(env, clock=clock, faults=Probe()), view, sig)
    assert ("before_artifact_write", False, False) in seen
    assert ("after_publication_authorized", True, False) in seen  # durable decision, no artifact yet
    assert ("after_artifact_write", True, True) in seen
    auth = svc.repository.publication_authorization(pid)
    accepted = svc.repository.lpa_acceptance()
    assert auth is not None
    assert accepted is not None
    assert (auth.artifact_ref, auth.artifact_sha256, auth.artifact_size) == (
        done.record.artifact_ref,
        done.record.artifact_sha256,
        done.record.artifact_size,
    )
    assert (auth.attempt_id, auth.completion_binding) == (ATTEMPT_ID, done.record.completion_binding)
    assert auth.signature_sha256 == hashlib.sha256(sig).hexdigest()
    assert auth.signed_attributes_digest_b64 == view.record.signed_attributes_digest_b64
    assert (auth.lpa_sha256, auth.lpa_sequence, auth.lpa_next_update) == (
        accepted.lpa_sha256,
        accepted.sequence,
        accepted.next_update,
    )
    assert auth.policy_internal_id == "synthetic-adrb-1.3"
    assert auth.decided_at == clock.now()
    assert auth.state_version == done.record.state_version - 1  # the event right before "completed"


def test_lpa_expired_before_the_authorization_records_nothing(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env = engine_env(tmp_path / "engine")
    clock = FakeClock(NOW + dt.timedelta(days=60, seconds=-1))
    view = prepare(service(env, clock=clock), pki, pdf)

    class Advance:
        def hit(self, name: str) -> None:
            if name == "before_artifact_write":
                clock.advance(2)

    with pytest.raises(EngineError) as exc:
        complete(service(env, clock=clock, faults=Advance()), view, sign_view(pki.signer, view))
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    assert repository(env).publication_authorization(view.record.preparation_id) is None


@pytest.mark.parametrize("change", ["expired", "revoked"])
def test_authorization_without_artifact_is_never_regenerated(
    tmp_path: Path,
    pki: LabPki,
    pdf: bytes,
    synthetic_policy_environment: normative.SyntheticNormative,
    change: str,
) -> None:
    """Matrix C and G: the process died after the authorization, before writing. Recovery finds
    no artifact and signs nothing; a retry needs the normative context NOW (refused after
    expiry or revocation); the E4 deadline then fails it and nothing is published."""
    env = engine_env(tmp_path / "engine")
    clock = FakeClock(NOW + dt.timedelta(days=60, seconds=-30) if change == "expired" else NOW)
    view = prepare(service(env, clock=clock), pki, pdf)
    sig, pid = sign_view(pki.signer, view), view.record.preparation_id
    with pytest.raises(SimulatedCrash):
        complete(service(env, clock=clock, faults=CrashAt("after_publication_authorized")), view, sig)
    assert repository(env).publication_authorization(pid) is not None
    clock.advance(61)
    after = env
    if change == "revoked":
        after = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70, revoked=True)
        run(service(after, clock=clock).accept_policy_lpa())
    svc = service(after, clock=clock)
    assert run(svc.recover_stale()) == []
    assert status(env, pid) is PreparationStatus.COMPLETING
    with pytest.raises(EngineError) as exc:
        complete(svc, view, sig)
    assert exc.value.code is (
        ErrorCode.SERVICE_UNAVAILABLE if change == "expired" else ErrorCode.UNSUPPORTED_POLICY
    )
    assert not any(b.startswith(f"artifacts/{pid}/") for b in blob_store(env).all_blobs())
    clock.advance(10_000)  # past expires_at + grace
    svc.cleanup()
    assert status(env, pid) is PreparationStatus.FAILED
    assert repository(env).publication_authorization(pid) is not None  # evidence kept until purge


def test_takeover_after_authorization_reauthorizes_with_the_current_context(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view = prepare(service(env, clock=clock), pki, pdf)
    sig, pid = sign_view(pki.signer, view), view.record.preparation_id
    with pytest.raises(SimulatedCrash):
        complete(service(env, clock=clock, faults=CrashAt("after_publication_authorized")), view, sig)
    first = repository(env).publication_authorization(pid)
    clock.advance(61)
    done = complete(service(env, clock=clock), view, sig)  # takeover: fresh normative decision
    second = repository(env).publication_authorization(pid)
    assert first is not None
    assert second is not None
    assert second.state_version > first.state_version
    assert second.decided_at > first.decided_at
    assert second.artifact_sha256 == first.artifact_sha256 == done.record.artifact_sha256  # deterministic


def test_revocation_evidence_expiring_after_publication_allows_reconciliation(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """The LPA signer's revocation evidence (CRL) expires between the durable publication and the
    recovery: the context is no longer authenticated, but the publication was decided before."""
    crl_until = NOW + dt.timedelta(days=30)
    env = engine_env(tmp_path / "engine") | newer_bundle(
        tmp_path, pki, synthetic_policy_environment, days=60, crl_days=30
    )
    clock = FakeClock(crl_until - dt.timedelta(seconds=30))
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    clock.advance(61)
    svc = service(env, clock=clock)
    with pytest.raises(EngineError) as exc:  # no new signature with indeterminate revocation
        prepare(svc, pki, pdf)
    assert exc.value.code is ErrorCode.SERVICE_UNAVAILABLE
    assert run(svc.recover_stale()) == [view.record.preparation_id]
    assert svc.get(view.record.preparation_id).record.artifact_ref == ref


def test_artifact_without_authorization_is_never_adopted(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    """Matrix D: a valid, correctly sealed artifact that no authorization names (written behind the
    Engine's back after the claim) is not adopted; after the deadline it is discardable."""
    env, clock = engine_env(tmp_path / "engine", ENGINE_ORPHAN_GRACE_SECONDS="0"), FakeClock()
    view = prepare(service(env, clock=clock), pki, pdf)
    sig, pid = sign_view(pki.signer, view), view.record.preparation_id
    with pytest.raises(SimulatedCrash):
        complete(service(env, clock=clock, faults=CrashAt("after_claim")), view, sig)
    record = repository(env).get(pid)
    signed = run(forge_signed_pdf(load_prepared(env, record), signature=sig))
    sha = sha256_hex(signed)
    ref = f"artifacts/{pid}/{sha}.bin"
    blob_store(env).put(ref, EnvelopeKind.SIGNED_ARTIFACT, signed, artifact_aad(env, record, sha))
    clock.advance(61)
    svc = service(env, clock=clock)
    assert run(svc.recover_stale()) == []
    assert status(env, pid) is PreparationStatus.COMPLETING
    svc.cleanup()
    assert ref in blob_store(env).all_blobs()  # kept while completing (awaiting reconciliation)
    clock.advance(10_000)
    svc.cleanup()
    assert status(env, pid) is PreparationStatus.FAILED
    svc.cleanup()
    assert ref not in blob_store(env).all_blobs()  # provably discardable after the deadline


def _authorization_row(env: dict[str, str], pid: str) -> tuple[Any, ...]:
    with db(env) as conn:
        return tuple(
            conn.execute(
                "SELECT * FROM publication_authorizations WHERE preparation_id = ?", (pid,)
            ).fetchone()
        )


@pytest.mark.parametrize("damage", ["removed", "document", "mac", "moved", "earlier", "version"])
def test_damaged_authorization_is_never_adopted_and_destroys_nothing(
    tmp_path: Path, pki: LabPki, pdf: bytes, damage: str
) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    pid = view.record.preparation_id
    if damage == "moved":  # an authorization of ANOTHER preparation, put under this one
        other, _, _ = crash_after_artifact(env, clock, pki, pdf)
        row = _authorization_row(env, other.record.preparation_id)
        with db(env) as conn:
            conn.execute("DELETE FROM publication_authorizations WHERE preparation_id = ?", (pid,))
            conn.execute(
                "UPDATE publication_authorizations SET preparation_id = ? WHERE preparation_id = ?",
                (pid, row[0]),
            )
    elif damage == "earlier":  # replay an EARLIER authorization of this preparation (previous lease)
        row = _authorization_row(env, pid)
        clock.advance(61)
        with pytest.raises(SimulatedCrash):
            complete(
                service(env, clock=clock, faults=CrashAt("after_artifact_write")),
                view,
                sign_view(pki.signer, view),
            )
        with db(env) as conn:
            conn.execute(
                "UPDATE publication_authorizations "
                "SET state_version = ?, document = ?, mac_key_id = ?, mac = ? "
                "WHERE preparation_id = ?",
                (*row[1:], pid),
            )
    else:
        with db(env) as conn:
            if damage == "removed":
                conn.execute("DELETE FROM publication_authorizations WHERE preparation_id = ?", (pid,))
            elif damage == "document":
                conn.execute(
                    "UPDATE publication_authorizations "
                    "SET document = replace(document, '\"lpa_sequence\":1', "
                    "'\"lpa_sequence\":0') WHERE preparation_id = ?",
                    (pid,),
                )
            elif damage == "mac":
                conn.execute(
                    "UPDATE publication_authorizations SET mac = zeroblob(32) WHERE preparation_id = ?",
                    (pid,),
                )
            else:
                conn.execute(
                    "UPDATE publication_authorizations SET state_version = state_version - 1 "
                    "WHERE preparation_id = ?",
                    (pid,),
                )
    with pytest.raises(StateIntegrityError):
        repository(env).publication_authorization(pid)
    clock.advance(61)
    svc = service(env, clock=clock)
    assert pid not in run(svc.recover_stale())
    assert status(env, pid) is PreparationStatus.COMPLETING
    assert ref in blob_store(env).all_blobs()  # nothing destroyed before the deadline


@pytest.mark.parametrize(
    "field",
    [
        "signature_sha256",
        "policy_internal_id",
        "generation_profile",
        "registry_sha256",
        "lpa_next_update",
        "lpa_sequence",
        "lpa_sha256",
        "artifact_size",
    ],
)
def test_authorization_not_matching_the_artifact_or_state_is_never_adopted(
    tmp_path: Path, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch, field: str
) -> None:
    """An authenticated authorization whose content does not match the artifact, the preparation
    state or the accepted normative state (a later sequence = rollback) is refused at recovery."""
    value: Any = {
        "signature_sha256": "0" * 64,
        "policy_internal_id": "icpbr-pades-rb-1.3",
        "generation_profile": "other/1",
        "registry_sha256": "0" * 64,
        "lpa_next_update": NOW - dt.timedelta(days=400),
        "lpa_sequence": 2,
        "lpa_sha256": "0" * 64,
        "artifact_size": 1,
    }[field]
    real = SqlitePreparationRepository.authorize_publication

    def altered(self: SqlitePreparationRepository, pid: str, **kw: Any) -> Any:
        kw["authorization"] = dataclasses.replace(kw["authorization"], **{field: value})
        return real(self, pid, **kw)

    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view = prepare(service(env, clock=clock), pki, pdf)
    with monkeypatch.context() as m:
        m.setattr(SqlitePreparationRepository, "authorize_publication", altered)
        with pytest.raises(SimulatedCrash):
            complete(
                service(env, clock=clock, faults=CrashAt("after_artifact_write")),
                view,
                sign_view(pki.signer, view),
            )
    clock.advance(61)
    assert run(service(env, clock=clock).recover_stale()) == []
    assert status(env, view.record.preparation_id) is PreparationStatus.COMPLETING


def test_tampered_artifact_is_never_adopted(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    path = blob_store(env).path(ref)
    data = bytearray(path.read_bytes())
    data[-5] ^= 1
    path.chmod(0o600)
    path.write_bytes(bytes(data))
    clock.advance(61)
    assert run(service(env, clock=clock).recover_stale()) == []
    assert status(env, view.record.preparation_id) is PreparationStatus.COMPLETING


def test_repository_refuses_mismatching_authorizations_and_commits(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env = engine_env(tmp_path / "engine")
    view = prepare(service(env), pki, pdf)
    repo, pid, now = repository(env), view.record.preparation_id, view.record.created_at
    claim = repo.claim_completion(
        pid,
        binding="b",
        attempt_id=ATTEMPT_ID,
        owner="A",
        now=now,
        lease_until=now + dt.timedelta(seconds=30),
        deadline=FAR,
    )
    assert claim.kind is ClaimKind.CLAIMED
    wrong: dict[str, Any] = {
        "attempt_id": "01936f3c-0000-7000-8000-0000000000bb",
        "completion_binding": "other",
        "preparation_id": "01936f3c-0000-7000-8000-0000000000cc",
        "lease_owner": "B",
        "state_version": claim.token.state_version,
        "signed_attributes_digest_b64": "AAAA",
        "artifact_ref": f"artifacts/{pid}/x.bin",
        "artifact_size": 0,
    }
    for name, value in wrong.items():
        auth = authorization_for(claim.record, claim.token, **{name: value})
        with pytest.raises(EngineError) as exc:
            repo.authorize_publication(pid, token=claim.token, authorization=auth, deadline=FAR, now=now)
        assert exc.value.code is ErrorCode.CONFLICT, name
    late = now + dt.timedelta(seconds=31)  # lease expired
    with pytest.raises(EngineError):
        authorize(repo, claim.record, claim.token, deadline=FAR, now=late)
    assert repo.publication_authorization(pid) is None
    token, art = authorize(repo, claim.record, claim.token, deadline=FAR, now=now)
    for other in (
        dataclasses.replace(art, sha256="9" * 64, ref=f"artifacts/{pid}/{'9' * 64}.bin"),
        dataclasses.replace(art, size=2),
    ):
        with pytest.raises(EngineError) as exc:  # only the authorized artifact may be committed
            repo.mark_completed(pid, token=token, binding="b", artifact=other, deadline=FAR, now=now)
        assert exc.value.code is ErrorCode.CONFLICT
    assert repo.mark_completed(pid, token=token, binding="b", artifact=art, deadline=FAR, now=now).status is (
        PreparationStatus.COMPLETED
    )


def test_commit_without_any_authorization_is_refused(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    from signport_engine.persistence.repository import ArtifactInfo

    env = engine_env(tmp_path / "engine")
    view = prepare(service(env), pki, pdf)
    repo, pid, now = repository(env), view.record.preparation_id, view.record.created_at
    claim = repo.claim_completion(
        pid,
        binding="b",
        attempt_id=ATTEMPT_ID,
        owner="A",
        now=now,
        lease_until=now + dt.timedelta(seconds=30),
        deadline=FAR,
    )
    art = ArtifactInfo(f"artifacts/{pid}/{'0' * 64}.bin", "0" * 64, 1, "k1")
    with pytest.raises(EngineError, match="No publication authorization"):
        repo.mark_completed(pid, token=claim.token, binding="b", artifact=art, deadline=FAR, now=now)


def test_crash_inside_the_authorization_transaction_leaves_nothing(
    tmp_path: Path, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view = prepare(service(env, clock=clock), pki, pdf)
    sig, pid = sign_view(pki.signer, view), view.record.preparation_id

    def crash(*_a: Any, **_k: Any) -> None:
        raise SimulatedCrash("authorization row")

    with monkeypatch.context() as m:
        m.setattr(SqlitePreparationRepository, "_write_authorization", crash)
        with pytest.raises(SimulatedCrash):
            complete(service(env, clock=clock), view, sig)
    record = repository(env).get(pid)
    assert record.state_version == 2  # created, claimed: the transition rolled back with the row
    assert repository(env).publication_authorization(pid) is None
    assert not any(b.startswith(f"artifacts/{pid}/") for b in blob_store(env).all_blobs())
    clock.advance(61)
    assert complete(service(env, clock=clock), view, sig).record.status is PreparationStatus.COMPLETED


def test_crash_during_recovery_is_recovered_again(
    tmp_path: Path, pki: LabPki, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Recovery's own takeover moves the version past the authorization; the authorization stays
    the latest one recorded for the completion, so a second recovery still reconciles it."""
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    pid = view.record.preparation_id
    clock.advance(61)

    def crash(*_a: Any, **_k: Any) -> None:
        raise SimulatedCrash("recovery commit")

    with monkeypatch.context() as m:
        m.setattr(SqlitePreparationRepository, "mark_completed", crash)
        with pytest.raises(SimulatedCrash):
            run(service(env, clock=clock).recover_stale())
    auth = repository(env).publication_authorization(pid)
    assert auth is not None
    assert auth.state_version < repository(env).get(pid).state_version
    clock.advance(61)
    assert run(service(env, clock=clock).recover_stale()) == [pid]
    assert repository(env).get(pid).artifact_ref == ref


def test_concurrent_recoveries_reconcile_once(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view, _, _ = crash_after_artifact(env, clock, pki, pdf)
    clock.advance(61)
    services = [service(env, clock=clock) for _ in range(3)]
    results: list[Any] = []

    def recover(svc: PreparationService) -> None:
        try:
            results.append(asyncio.run(svc.recover_stale()))
        except EngineError as exc:
            results.append(exc.code)

    threads = [threading.Thread(target=recover, args=(svc,)) for svc in services]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert [r for r in results if r == [view.record.preparation_id]] == [[view.record.preparation_id]]
    record = repository(env).get(view.record.preparation_id)
    assert record.status is PreparationStatus.COMPLETED
    assert len([b for b in blob_store(env).all_blobs() if b.startswith("artifacts/")]) == 1


def test_cleanup_never_removes_an_artifact_awaiting_reconciliation(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, clock = engine_env(tmp_path / "engine", ENGINE_ORPHAN_GRACE_SECONDS="0"), FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    clock.advance(61)
    svc = service(env, clock=clock)
    svc.cleanup()
    assert ref in blob_store(env).all_blobs()
    assert run(svc.recover_stale()) == [view.record.preparation_id]
    svc.cleanup()
    assert ref in blob_store(env).all_blobs()  # referenced by the completed preparation


def test_unreconciled_artifact_is_discarded_after_the_deadline_and_the_evidence_purged(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    """No indefinite retention: without recovery before expires_at + grace, the E4 deadline fails
    the preparation; the artifact becomes an orphan, and the authorization goes with the row."""
    env = engine_env(
        tmp_path / "engine",
        ENGINE_ORPHAN_GRACE_SECONDS="0",
        ENGINE_TERMINAL_RETENTION_SECONDS="60",
    )
    clock = FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    pid = view.record.preparation_id
    clock.advance(10_000)
    svc = service(env, clock=clock)
    assert run(svc.recover_stale()) == []  # past the deadline: marked failed, nothing adopted
    assert status(env, pid) is PreparationStatus.FAILED
    svc.cleanup()
    assert ref not in blob_store(env).all_blobs()
    assert repository(env).publication_authorization(pid) is not None
    clock.advance(120)
    svc.cleanup()
    with db(env) as conn:
        assert conn.execute("SELECT count(*) FROM publication_authorizations").fetchone()[0] == 0
        assert (
            conn.execute("SELECT count(*) FROM preparations WHERE preparation_id = ?", (pid,)).fetchone()[0]
            == 0
        )


def test_rewrap_and_retirement_with_an_authorization_awaiting_reconciliation(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    env, ring = keyfile_env(tmp_path)
    k1, k2 = new_key(), new_key()
    ring("k1", {"k1": k1})
    clock = FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    pid = view.record.preparation_id
    ring("k2", {"k1": k1, "k2": k2})
    rotated = service(env, clock=clock)
    with pytest.raises(ConfigurationError, match="still in use"):  # authorization MAC'd with k1
        rotated.retire_key("k1")
    rotated.rewrap()
    with db(env) as conn:
        assert conn.execute("SELECT mac_key_id FROM publication_authorizations").fetchone()[0] == "k2"
    auth = rotated.repository.publication_authorization(pid)
    assert auth is not None
    assert auth.artifact_ref == ref
    with pytest.raises(ConfigurationError, match="still in use"):  # the artifact is still sealed with k1
        rotated.retire_key("k1")
    clock.advance(61)
    assert run(rotated.recover_stale()) == [pid]
    rotated.rewrap()  # the now-referenced artifact is re-sealed with k2
    rotated.retire_key("k1")
    ring("k2", {"k2": k2})
    restarted = service(env, clock=clock)
    assert restarted.read_artifact(pid)
    assert restarted.repository.publication_authorization(pid) is not None


def test_completed_operation_is_returned_and_readable_without_normative_context(
    tmp_path: Path, pki: LabPki, pdf: bytes
) -> None:
    """Matrix I and J: once completed, a retry returns the exact artifact and a query reads it,
    with no policy bundle provisioned at all (normative context unavailable)."""
    env = engine_env(tmp_path / "engine")
    view = prepare(service(env), pki, pdf)
    sig = sign_view(pki.signer, view)
    done = complete(service(env), view, sig)
    bare = {k: v for k, v in env.items() if not k.startswith("ENGINE_POLICY_BUNDLE")}
    svc = service(bare)
    again = complete(svc, view, sig)
    assert again.record == done.record
    assert svc.read_artifact(view.record.preparation_id)
    assert again.record.state_version == done.record.state_version  # nothing re-signed or re-committed


def test_reconciliation_needs_no_policy_bundle(tmp_path: Path, pki: LabPki, pdf: bytes) -> None:
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    view, _, ref = crash_after_artifact(env, clock, pki, pdf)
    clock.advance(61)
    bare = {k: v for k, v in env.items() if not k.startswith("ENGINE_POLICY_BUNDLE")}
    svc = service(bare, clock=clock)
    assert run(svc.recover_stale()) == [view.record.preparation_id]
    assert svc.get(view.record.preparation_id).record.artifact_ref == ref


def test_reconciliation_refuses_a_normative_rollback_behind_the_authorization(
    tmp_path: Path, pki: LabPki, pdf: bytes, synthetic_policy_environment: normative.SyntheticNormative
) -> None:
    """A coordinated restore of catalog and checkpoint to a state older than the authorization
    (accepted risk for new decisions) is still caught at reconciliation: the authorization names
    a later accepted LPA than the one now recorded."""
    env, clock = engine_env(tmp_path / "engine"), FakeClock()
    service(env, clock=clock)
    earlier = (meta(env, "key_catalog"), meta(env, "normative_checkpoint"))
    newer = env | newer_bundle(tmp_path, pki, synthetic_policy_environment, days=70)
    run(service(newer, clock=clock).accept_policy_lpa())
    view, _, _ = crash_after_artifact(newer, clock, pki, pdf)
    put_meta(env, "key_catalog", earlier[0])
    put_meta(env, "normative_checkpoint", earlier[1])
    clock.advance(61)
    assert run(service(env, clock=clock).recover_stale()) == []
    assert status(env, view.record.preparation_id) is PreparationStatus.COMPLETING


def test_publication_authorization_is_bound_to_the_installation(tmp_path: Path) -> None:
    key = new_key()
    a = engine_env(tmp_path / "a", key=key)
    b = engine_env(tmp_path / "b", key=key, ENGINE_INSTANCE_ID="01936f3c-0000-7000-8000-0000000000bb")
    service(a)
    service(b)
    document = '{"v":1}'
    tag_a = repository(a)._authorization_mac("k1", document)  # pyright: ignore[reportPrivateUsage]
    tag_b = repository(b)._authorization_mac("k1", document)  # pyright: ignore[reportPrivateUsage]
    assert tag_a != tag_b  # same key material, other installation: never interchangeable
