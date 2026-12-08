# SPDX-License-Identifier: AGPL-3.0-or-later
"""SQLite implementation of PreparationRepository (E3/E4; review REV-01..REV-14).

Pragmas: journal_mode=WAL (verified), synchronous=FULL, foreign_keys=ON, secure_delete=ON,
busy_timeout (default 5000 ms). One short-lived connection per operation. Reads run in an
explicit read transaction (one consistent WAL snapshot for row + events, REV-03); writes use
BEGIN IMMEDIATE so compare-and-set transitions are serialized.

Integrity (all HMAC-SHA256 with the metadata subkey):
- ``row_mac`` over every column of a preparation;
- ``chain_mac`` chaining every event; reads verify the chain ends at the row's version/status;
- ``nonce_counters.mac`` over (installation, key id, key fingerprint, purpose, counter);
- ``key_registry`` binds key id <-> non-secret key fingerprint (no secret stored);
- ``engine_meta['key_catalog']`` (format 4) authenticates the key history, the counters and the
  accepted LPA; ``engine_meta['normative_checkpoint']``, written in the same transaction, binds
  the exact catalog (E7B2-R02): an isolated restore of either record fails closed;
- ``publication_authorizations`` (schema v3, E7B2-R04/ADR-0016): the fenced decision to publish
  one exact artifact, cross-checked with the last ``publication_authorized`` event.
Limits (documented, REV-02/REV-04): these detect tampering and inconsistent partial
rollback. They do NOT detect a coordinated restore of authenticated rows (e.g. a
preparation together with its earlier event chain, or older counter rows), nor a restore
of the whole database. Mitigation: controlled restore procedure with key rotation.

Limitations: single host, local filesystem only (no NFS/SMB: WAL needs shared memory),
one writer at a time. Deleted rows are overwritten in the main file (secure_delete) but
may persist in the WAL until checkpoint, in backups and in storage remanence (REV-11).
"""

import contextlib
import dataclasses
import datetime as dt
import hashlib
import hmac
import json
import sqlite3
from collections.abc import Callable, Generator
from pathlib import Path
from typing import Any

from signport_engine.clock import Clock, SystemClock, from_rfc3339, to_rfc3339
from signport_engine.crypto.envelope import NonceReservation
from signport_engine.crypto.keys import Keyring, Purpose
from signport_engine.errors import ConfigurationError, EngineError, ErrorCode, StateIntegrityError
from signport_engine.persistence.repository import (
    TERMINAL,
    ArtifactInfo,
    ClaimKind,
    ClaimOutcome,
    DecisionWindowElapsed,
    FencingToken,
    IdempotencyRecord,
    PreparationRecord,
    PreparationStatus,
    PublicationAuthorization,
    RegistryState,
    ValidationRow,
    ValidationStatus,
)
from signport_engine.policies.icp_brasil.acceptance import LpaAcceptance

_GENESIS = bytes(32)
_UNSAFE_FILESYSTEMS = frozenset(
    {"nfs", "nfs4", "cifs", "smb3", "smbfs", "fuse.sshfs", "9p", "afs", "glusterfs"}
)

# Pre-release initial schema (no public release yet, so v1 is still the baseline).
MIGRATIONS: tuple[str, ...] = (
    """
    CREATE TABLE engine_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
    CREATE TABLE key_registry (
      key_id TEXT PRIMARY KEY,
      fingerprint TEXT NOT NULL UNIQUE,
      first_seen_at TEXT NOT NULL,
      retired_at TEXT,
      mac BLOB NOT NULL
    ) STRICT;
    CREATE TABLE preparations (
      preparation_id TEXT PRIMARY KEY,
      status TEXT NOT NULL CHECK (status IN
        ('prepared','completing','completed','cancelled','expired','failed')),
      state_version INTEGER NOT NULL CHECK (state_version >= 1),
      document_version_id TEXT NOT NULL,
      document_sha256 TEXT NOT NULL,
      certificate_sha256 TEXT NOT NULL,
      prepared_pdf_sha256 TEXT NOT NULL,
      byte_range_digest_b64 TEXT NOT NULL,
      signed_attributes_digest_b64 TEXT NOT NULL,
      digest_algorithm TEXT NOT NULL,
      signature_algorithm TEXT NOT NULL,
      policy TEXT NOT NULL,
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      state_envelope BLOB,
      state_key_id TEXT,
      prepared_blob TEXT,
      prepared_key_id TEXT,
      lease_owner TEXT,
      lease_expires_at TEXT,
      completion_binding TEXT,
      completion_attempt_id TEXT,
      artifact_ref TEXT,
      artifact_sha256 TEXT,
      artifact_size INTEGER,
      artifact_key_id TEXT,
      artifact_removed_at TEXT,
      terminal_at TEXT,
      failure_reason TEXT,
      mac_key_id TEXT NOT NULL,
      row_mac BLOB NOT NULL
    ) STRICT;
    CREATE INDEX preparations_status_expires ON preparations(status, expires_at);
    CREATE INDEX preparations_status_terminal ON preparations(status, terminal_at);
    CREATE TABLE preparation_events (
      preparation_id TEXT NOT NULL REFERENCES preparations(preparation_id) ON DELETE CASCADE,
      seq INTEGER NOT NULL,
      from_status TEXT,
      to_status TEXT NOT NULL,
      reason TEXT,
      at TEXT NOT NULL,
      mac_key_id TEXT NOT NULL,
      chain_mac BLOB NOT NULL,
      PRIMARY KEY (preparation_id, seq)
    ) STRICT;
    CREATE TABLE nonce_counters (
      key_id TEXT NOT NULL REFERENCES key_registry(key_id),
      purpose TEXT NOT NULL,
      next_counter INTEGER NOT NULL CHECK (next_counter >= 0),
      mac BLOB NOT NULL,
      PRIMARY KEY (key_id, purpose)
    ) STRICT;
    CREATE TABLE blob_intents (path TEXT PRIMARY KEY, created_at TEXT NOT NULL) STRICT;
    """,
    # v2 (E5b): encrypted validation reports. Additive only: E3-E4 tables and data are untouched.
    # The key-catalog upgrade (validation-report counters, catalog format 2) is done separately
    # under the exclusive maintenance lock by sync_key_registry().
    """
    CREATE TABLE validations (
      validation_id TEXT PRIMARY KEY,
      status TEXT NOT NULL CHECK (status IN ('completed','failed')),
      decision TEXT CHECK (decision IN ('valid','invalid','indeterminate')),
      artifact_sha256 TEXT NOT NULL,
      created_at TEXT NOT NULL,
      report_envelope BLOB,
      report_key_id TEXT,
      report_removed_at TEXT,
      mac_key_id TEXT NOT NULL,
      row_mac BLOB NOT NULL,
      CHECK ((report_envelope IS NULL) = (report_key_id IS NULL)),
      CHECK ((report_envelope IS NULL) = (report_removed_at IS NOT NULL))
    ) STRICT;
    CREATE INDEX validations_created ON validations(created_at)
    """,
    # v3 (E7b.2, E7B2-R04, ADR-0016): durable, authenticated publication authorizations. Additive
    # only. One row per preparation: the latest authorization, cross-checked against the
    # authenticated event chain ("publication_authorized"); removed with its preparation. The
    # same transaction upgrades the key catalog to format 4 (normative checkpoint, E7B2-R02).
    """
    CREATE TABLE publication_authorizations (
      preparation_id TEXT PRIMARY KEY REFERENCES preparations(preparation_id) ON DELETE CASCADE,
      state_version INTEGER NOT NULL CHECK (state_version >= 1),
      document TEXT NOT NULL,
      mac_key_id TEXT NOT NULL,
      mac BLOB NOT NULL
    ) STRICT
    """,
    # v4 (E9): Idempotency-Key reservations of the HTTP API (reserved before any effect, then
    # bound). Additive only; MAC-authenticated rows (key catalog format unchanged: 4). An older
    # Engine refuses this schema ("newer"). E9-REV-03: the first draft of v4 (never on main, no
    # state/lease columns) is refused explicitly, never reinterpreted (see _refuse_draft_v4).
    """
    CREATE TABLE idempotency_keys (
      scope TEXT NOT NULL,
      key_sha256 TEXT NOT NULL,
      request_sha256 TEXT NOT NULL,
      resource_id TEXT NOT NULL,
      state TEXT NOT NULL CHECK (state IN ('reserved','bound')),
      lease_until TEXT NOT NULL,
      created_at TEXT NOT NULL,
      mac_key_id TEXT NOT NULL,
      row_mac BLOB NOT NULL,
      PRIMARY KEY (scope, key_sha256)
    ) STRICT;
    CREATE INDEX idempotency_created ON idempotency_keys(created_at)
    """,
)


def _idempotency_expired(record: IdempotencyRecord, valid_after: dt.datetime) -> bool:
    """Retention applies to completed bindings only (E9-R2-02)."""
    return record.state == "bound" and record.created_at < valid_after


_COLUMNS = [f.name for f in dataclasses.fields(PreparationRecord)]
_INSERT_COLUMNS = ", ".join([*_COLUMNS, "mac_key_id", "row_mac"])
_TIME_FIELDS = {
    "created_at",
    "expires_at",
    "updated_at",
    "lease_expires_at",
    "artifact_removed_at",
    "terminal_at",
}
_PREP_SELECT = "SELECT * FROM preparations WHERE preparation_id = ?"
_ENVELOPE_PURPOSES = (Purpose.STATE, Purpose.ARTIFACT, Purpose.VALIDATION_REPORT)
# Catalog format 2 (E5b) is authenticated under a different label, so an Engine built before
# migration v2 (which only knows format 1) fails closed on a migrated database instead of
# operating without knowing about validation reports.
# Format 3 (E7b, E7B1-R02/R03) also carries the accepted ICP-Brasil LPA ("l"), so the normative
# state is part of the one authenticated catalog: its removal, its replacement by an earlier
# authenticated record or a copy from another installation fail closed. The new label makes every
# earlier Engine (E3-E6, which never refuses a generic preparation labelled with the AD-RB policy)
# refuse the upgraded database, at start-up and, through the generation bump of the upgrade, in
# processes that were already running. No SQLite schema change is involved.
# Format 4 (E7b.2, E7B2-R02) has the same members as format 3 and is ALWAYS accompanied by the
# normative checkpoint (below). Formats 1-3 are read only inside the migrating transaction that
# upgrades them (schema v3), never afterwards: once the schema has migration v3, an earlier
# catalog format can only come from an isolated restore and fails closed.
_CATALOG_FORMAT = 4
_CATALOG_LABELS = {
    1: b"key-catalog\x00",
    2: b"key-catalog\x00v2\x00",
    3: b"key-catalog\x00v3\x00",
    4: b"key-catalog\x00v4\x00",
}
_CATALOG_KEYS_V3 = frozenset({"v", "i", "g", "a", "k", "e", "c", "l"})
_LPA_KEYS = frozenset({"n", "l", "u", "m", "s", "r", "a", "x", "t"})
# Pre-release (E7b.1 development checkpoint) location of the LPA state: never read, always refused.
_PRERELEASE_LPA_META_KEY = "icp_lpa_acceptance"
# Normative acceptance checkpoint (E7B2-R02): a second authenticated record, logically distinct
# from the catalog, written in the same transaction as every catalog write. It binds the
# installation, the MAC key of the catalog, the generation, the SHA-256 of the exact catalog
# document and the normative identity (LPA sequence and hash). Restoring, removing or editing the
# catalog OR the checkpoint in isolation fails closed. Restoring BOTH from the same earlier state
# (or the whole database) is a coordinated rollback and is NOT detected: this is not an external
# monotonic anchor (P1.5).
_CHECKPOINT_META_KEY = "normative_checkpoint"
_CHECKPOINT_FORMAT = 1
_CHECKPOINT_LABEL = b"normative-checkpoint\x00v1\x00"
_CHECKPOINT_KEYS = frozenset({"v", "i", "k", "g", "c", "n", "l"})
# Publication authorizations (E7B2-R04, ADR-0016).
_AUTHORIZATION_LABEL = b"publication-authorization\x00v1\x00"
_AUTHORIZATION_FORMAT = 1
_AUTHORIZED_REASON = "publication_authorized"


def ensure_local_filesystem(path: Path, mountinfo: Path = Path("/proc/self/mountinfo")) -> None:
    """Refuse network filesystems for the WAL database (best effort, Linux)."""
    try:
        lines = mountinfo.read_text().splitlines()
    except OSError:
        return
    target, best, fstype = str(path.resolve()), "", ""
    for line in lines:
        left, _, right = line.partition(" - ")
        fields = left.split()
        if len(fields) < 5 or not right:
            continue
        mount_point = fields[4]
        inside = target == mount_point or target.startswith(mount_point.rstrip("/") + "/")
        if inside and len(mount_point) > len(best):
            best, fstype = mount_point, right.split()[0]
    if fstype in _UNSAFE_FILESYSTEMS:
        raise ConfigurationError(
            f"ENGINE_DATA_DIR is on a network filesystem ({fstype}); SQLite WAL needs local storage"
        )


@contextlib.contextmanager
def _db_errors() -> Generator[None]:
    """Normalize SQLite errors (REV-14): busy/locked/I/O -> SERVICE_UNAVAILABLE; corruption -> integrity."""
    try:
        yield
    except sqlite3.OperationalError:
        raise EngineError(
            ErrorCode.SERVICE_UNAVAILABLE, "Engine storage is busy or unavailable; retry later."
        ) from None
    except sqlite3.DatabaseError:
        raise StateIntegrityError("database error") from None


def pending_migrations(db_path: Path) -> bool:
    """Read-only: does opening this database apply a schema migration? (decides the lock mode)."""
    if not db_path.exists():
        return True
    uri = f"file:{db_path}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return True
    try:
        row = conn.execute("SELECT max(version) FROM schema_migrations").fetchone()
    except sqlite3.Error:
        return True
    finally:
        conn.close()
    return row is None or row[0] is None or int(row[0]) < len(MIGRATIONS)


class _Macs:
    def __init__(self, keyring: Keyring) -> None:
        self._keyring = keyring

    @property
    def active_key_id(self) -> str:
        return self._keyring.active_key_id

    def tag(self, key_id: str, label: bytes, data: bytes) -> bytes:
        if not self._keyring.has(key_id):
            raise StateIntegrityError("metadata MAC key id not in keyring")
        return hmac.new(
            self._keyring.subkey(key_id, Purpose.METADATA_MAC), label + data, hashlib.sha256
        ).digest()

    def verify(self, key_id: str, label: bytes, data: bytes, tag: bytes) -> None:
        if not hmac.compare_digest(self.tag(key_id, label, data), tag):
            raise StateIntegrityError("metadata authentication failed")


def _refuse_draft_v4(conn: sqlite3.Connection, applied: set[int]) -> None:
    """E9-REV-03: the draft schema v4 of the first E9 review round (Draft PR #43, never merged,
    never released) had no ``state``/``lease_until``. Its rows cannot be reinterpreted as
    reservations; a development database carrying it must be recreated."""
    if 4 not in applied:
        return
    columns = {r[1] for r in conn.execute("PRAGMA table_info(idempotency_keys)")}
    if columns and not {"state", "lease_until"} <= columns:
        raise ConfigurationError(
            "pre-release E9 draft schema v4 (idempotency_keys without reservations); "
            "recreate this development database"
        )


def _check_window(window: object) -> None:
    """E9: the decision window of a publication authorization is mandatory and well formed."""
    if not (isinstance(window, tuple) and len(window) == 2):  # pyright: ignore[reportUnknownArgumentType]
        raise TypeError("decision_window must be a (evaluated, horizon) pair")
    start, end = window  # pyright: ignore[reportUnknownVariableType]
    if not (isinstance(start, dt.datetime) and isinstance(end, dt.datetime)):
        raise TypeError("decision_window bounds must be datetimes")
    if start.tzinfo is None or end.tzinfo is None:
        raise ValueError("decision_window bounds must be timezone-aware")
    # An empty or reversed window is well formed: no instant lies in it, so the authorization is
    # refused as DecisionWindowElapsed by the temporal check (the horizon may equal the decision).


def _canonical(values: dict[str, Any]) -> bytes:
    return json.dumps(values, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class SqlitePreparationRepository(NonceReservation):
    def __init__(
        self,
        db_path: Path,
        *,
        instance_id: str,
        keyring: Keyring,
        busy_timeout_ms: int = 5000,
        clock: Clock | None = None,
    ) -> None:
        if busy_timeout_ms < 0:
            raise ConfigurationError("busy_timeout must be >= 0")
        if keyring.instance_id != instance_id:
            raise ConfigurationError("keyring is bound to a different installation")
        self._path = db_path
        self._instance_id = instance_id
        self._busy_timeout_ms = busy_timeout_ms
        self._keyring = keyring
        self._macs = _Macs(keyring)
        self._clock = clock or SystemClock()
        ensure_local_filesystem(db_path.parent)
        self._initialize()

    # ------------------------------------------------------------------ connections
    def _connect(self) -> sqlite3.Connection:
        with _db_errors():
            conn = sqlite3.connect(self._path, isolation_level=None, timeout=self._busy_timeout_ms / 1000)
            try:
                conn.row_factory = sqlite3.Row
                conn.execute(f"PRAGMA busy_timeout = {int(self._busy_timeout_ms)}")
                conn.execute("PRAGMA foreign_keys = ON")
                conn.execute("PRAGMA synchronous = FULL")
                conn.execute("PRAGMA secure_delete = ON")
            except BaseException:
                conn.close()  # never leak a connection when the database cannot be configured
                raise
            return conn

    @contextlib.contextmanager
    def _transaction(self, begin: str) -> Generator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with _db_errors():
                conn.execute(begin)
            try:
                yield conn
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
            with _db_errors():
                try:
                    conn.execute("COMMIT")
                except sqlite3.Error:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
        finally:
            conn.close()

    def _tx(self) -> contextlib.AbstractContextManager[sqlite3.Connection]:
        return self._transaction("BEGIN IMMEDIATE")

    def _read(self) -> contextlib.AbstractContextManager[sqlite3.Connection]:
        """One consistent snapshot for related queries (REV-03)."""
        return self._transaction("BEGIN DEFERRED")

    def _rows(self, sql: str, params: tuple[Any, ...]) -> list[Any]:
        with self._read() as conn, _db_errors():
            return list(conn.execute(sql, params))

    def _initialize(self) -> None:
        conn = self._connect()
        try:
            with _db_errors():
                mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
            if str(mode).lower() != "wal":
                raise ConfigurationError("SQLite WAL journal mode is unavailable on this filesystem")
        finally:
            conn.close()
        # ONE transaction for everything a schema change implies (callers that may migrate hold
        # the EXCLUSIVE maintenance lock): DDL, migration records, the instance binding and, when
        # any migration ran, the authenticated key catalog (verification of the previous one,
        # new counters, new format, generation + 1). Nothing is visible before the commit, so a
        # crash or a failure leaves the previous schema and catalog exactly as they were, and no
        # committed state ever pairs a new schema with an old catalog.
        with self._tx() as conn, _db_errors():
            conn.execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations "
                "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL) STRICT"
            )
            applied = {r[0] for r in conn.execute("SELECT version FROM schema_migrations")}
            if applied and max(applied) > len(MIGRATIONS):
                raise ConfigurationError("database schema is newer than this Engine; refusing to run")
            _refuse_draft_v4(conn, applied)
            migrated = False
            now = self._clock.now()
            for version, sql in enumerate(MIGRATIONS, start=1):
                if version not in applied:
                    for statement in filter(str.strip, sql.split(";")):
                        conn.execute(statement)
                    conn.execute("INSERT INTO schema_migrations VALUES (?, ?)", (version, to_rfc3339(now)))
                    migrated = True
            row = conn.execute("SELECT value FROM engine_meta WHERE key = 'instance_id'").fetchone()
            if row is None:
                conn.execute("INSERT INTO engine_meta VALUES ('instance_id', ?)", (self._instance_id,))
            elif row[0] != self._instance_id:
                raise ConfigurationError(
                    "ENGINE_INSTANCE_ID does not match the one bound to this data directory"
                )
            if migrated:  # the only place where an earlier catalog format is upgraded (format 4)
                self._sync_in(conn, self._keyring, now, upgrading=True)

    def schema_version(self) -> int:
        return int(self._rows("SELECT max(version) FROM schema_migrations", ())[0][0])

    def pragmas(self) -> dict[str, object]:
        conn = self._connect()
        try:
            with _db_errors():
                return {
                    name: conn.execute(f"PRAGMA {name}").fetchone()[0]
                    for name in (
                        "journal_mode",
                        "synchronous",
                        "foreign_keys",
                        "busy_timeout",
                        "secure_delete",
                    )
                }
        finally:
            conn.close()

    # ------------------------------------------------------------------ key registry (REV-02, REV-15, REV-17)
    def _registry_mac(self, key_id: str, fingerprint: str, first_seen: str, retired: str | None) -> bytes:
        data = _canonical(
            {"i": self._instance_id, "k": key_id, "f": fingerprint, "s": first_seen, "r": retired}
        )
        return self._macs.tag(key_id, b"key-registry\x00", data)

    @staticmethod
    def _registry_contents(conn: sqlite3.Connection) -> tuple[list[list[Any]], list[list[str]]]:
        entries = [
            [r["key_id"], r["fingerprint"], r["first_seen_at"], r["retired_at"]]
            for r in conn.execute("SELECT * FROM key_registry ORDER BY key_id")
        ]
        counters = [
            [r[0], r[1]] for r in conn.execute("SELECT key_id, purpose FROM nonce_counters ORDER BY 1, 2")
        ]
        return entries, counters

    def _write_catalog(
        self, conn: sqlite3.Connection, generation: int, active_key_id: str, lpa: dict[str, Any] | None
    ) -> None:
        """REV-15: one catalog of the WHOLE key history (retired keys included), authenticated by the
        active key's metadata subkey and re-authenticated on every registry change. It lists every
        registry entry and every nonce counter row, so removing or altering one in isolation is
        detected even after the retired key's material left the keyring. A coordinated rollback of
        the catalog together with the rows it lists is NOT detected (accepted risk, REV-04).
        ``lpa`` is the accepted ICP-Brasil LPA record (E7b), carried over by every rewrite."""
        entries, counters = self._registry_contents(conn)
        doc = {
            "v": _CATALOG_FORMAT,
            "i": self._instance_id,
            "g": generation,
            "a": active_key_id,
            "k": active_key_id,
            "e": entries,
            "c": counters,
            "l": lpa,
        }
        mac = self._macs.tag(active_key_id, _CATALOG_LABELS[_CATALOG_FORMAT], _canonical(doc))
        conn.execute(
            "INSERT INTO engine_meta VALUES ('key_catalog', ?) "
            "ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            (json.dumps({"doc": doc, "mac": mac.hex()}, sort_keys=True),),
        )
        # E7B2-R02: the checkpoint is rewritten in the SAME transaction, with the same (active) key,
        # so it never depends on a key that may be retired later and never lags the catalog.
        checkpoint = self._checkpoint_doc(doc)
        tag = self._macs.tag(active_key_id, _CHECKPOINT_LABEL, _canonical(checkpoint))
        conn.execute(
            "INSERT INTO engine_meta VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            (_CHECKPOINT_META_KEY, json.dumps({"doc": checkpoint, "mac": tag.hex()}, sort_keys=True)),
        )

    def _checkpoint_doc(self, catalog: dict[str, Any]) -> dict[str, Any]:
        """The normative acceptance checkpoint expected for ``catalog`` (E7B2-R02)."""
        lpa = catalog["l"]
        return {
            "v": _CHECKPOINT_FORMAT,
            "i": self._instance_id,
            "k": catalog["k"],
            "g": catalog["g"],
            "c": hashlib.sha256(_canonical(catalog)).hexdigest(),
            "n": 0 if lpa is None else lpa["n"],
            "l": None if lpa is None else lpa["l"],
        }

    def _verify_checkpoint(self, conn: sqlite3.Connection, catalog: dict[str, Any]) -> None:
        """E7B2-R02: the checkpoint must exist, authenticate under the catalog's key and match the
        exact catalog (generation, document digest, LPA sequence and hash). Never re-created."""
        row = conn.execute("SELECT value FROM engine_meta WHERE key = ?", (_CHECKPOINT_META_KEY,)).fetchone()
        if row is None:
            raise StateIntegrityError("normative checkpoint is missing")
        try:
            stored = json.loads(row[0])
            doc, mac = stored["doc"], bytes.fromhex(stored["mac"])
            valid_shape = isinstance(doc, dict) and frozenset(doc) == _CHECKPOINT_KEYS  # pyright: ignore[reportUnknownArgumentType]
        except (ValueError, KeyError, TypeError):
            raise StateIntegrityError("normative checkpoint is malformed") from None
        if not valid_shape or doc["v"] != _CHECKPOINT_FORMAT or doc["k"] != catalog["k"]:
            raise StateIntegrityError("normative checkpoint has an unknown format")
        self._macs.verify(catalog["k"], _CHECKPOINT_LABEL, _canonical(doc), mac)  # pyright: ignore[reportUnknownArgumentType]
        if doc != self._checkpoint_doc(catalog):
            raise StateIntegrityError("normative checkpoint does not match the key catalog")

    def _verify_catalog(self, conn: sqlite3.Connection, *, upgrading: bool = False) -> dict[str, Any] | None:
        """The verified catalog, or None for a brand-new data directory (never for lost history).
        ``upgrading``: only inside the migrating transaction, where formats 1-3 are accepted once
        to be rewritten as format 4."""
        if conn.execute("SELECT 1 FROM engine_meta WHERE key = ?", (_PRERELEASE_LPA_META_KEY,)).fetchone():
            raise StateIntegrityError("pre-release LPA acceptance state is not supported")
        has_checkpoint = (
            conn.execute("SELECT 1 FROM engine_meta WHERE key = ?", (_CHECKPOINT_META_KEY,)).fetchone()
            is not None
        )
        row = conn.execute("SELECT value FROM engine_meta WHERE key = 'key_catalog'").fetchone()
        if row is None:
            used = has_checkpoint or any(
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone()  # noqa: S608 - fixed names
                for table in ("key_registry", "nonce_counters", "preparations")
            )
            if used:
                raise StateIntegrityError("key catalog is missing")
            return None
        try:
            stored = json.loads(row[0])
            doc, mac = stored["doc"], bytes.fromhex(stored["mac"])
            mac_key = doc["k"]
        except (ValueError, KeyError, TypeError):
            raise StateIntegrityError("key catalog is malformed") from None
        if not isinstance(mac_key, str) or not self._keyring.has(mac_key):
            raise ConfigurationError("the key registry is authenticated by a key missing from the keyring")
        label = _CATALOG_LABELS.get(doc.get("v"))  # type: ignore[arg-type]
        if label is None:
            raise StateIntegrityError("unknown key catalog format")
        self._macs.verify(mac_key, label, _canonical(doc), mac)
        entries, counters = self._registry_contents(conn)
        if doc.get("i") != self._instance_id or doc.get("e") != entries or doc.get("c") != counters:
            raise StateIntegrityError("key registry does not match its authenticated catalog")
        if doc["v"] >= 3:
            if frozenset(doc) != _CATALOG_KEYS_V3:
                raise StateIntegrityError("key catalog has unexpected members")
            if doc["l"] is not None and (not isinstance(doc["l"], dict) or frozenset(doc["l"]) != _LPA_KEYS):
                raise StateIntegrityError("LPA acceptance state has an unknown format")
        if doc["v"] == _CATALOG_FORMAT:
            self._verify_checkpoint(conn, doc)
        elif has_checkpoint:  # an earlier catalog next to a checkpoint: isolated catalog restore
            raise StateIntegrityError("key catalog is older than its normative checkpoint")
        elif not upgrading:  # formats 1-3 exist only before the schema v3 migration that upgrades them
            raise StateIntegrityError("key catalog format predates the database schema")
        return dict(doc, l=doc.get("l"))  # formats 1-2 predate the LPA state

    def _check_keyring(self, conn: sqlite3.Connection, keyring: Keyring, *, upgrading: bool = False) -> bool:
        """Validate the keyring against the verified registry. True when no change is needed."""
        rows = {r["key_id"]: r for r in conn.execute("SELECT * FROM key_registry")}
        by_fp = {r["fingerprint"]: r["key_id"] for r in rows.values()}
        current = True
        for kid in sorted(keyring.key_ids):
            fp = keyring.fingerprint(kid)
            row = rows.get(kid)
            if row is None:
                if fp in by_fp:
                    raise ConfigurationError("key material was previously registered under another key id")
                current = False
                continue
            if row["fingerprint"] != fp:
                raise ConfigurationError("key id is registered with different key material")
            expected = self._registry_mac(kid, fp, row["first_seen_at"], row["retired_at"])
            if not hmac.compare_digest(expected, row["mac"]):
                raise StateIntegrityError("key registry entry failed authentication")
        active = rows.get(keyring.active_key_id)
        if active is not None and active["retired_at"] is not None:
            raise ConfigurationError("the active key id was retired and cannot be used again")
        # Identity errors above are reported first (clearer diagnostics); every path fails closed.
        doc = self._verify_catalog(conn, upgrading=upgrading)
        if doc is None or doc["a"] != keyring.active_key_id or doc["v"] != _CATALOG_FORMAT:
            return False  # new install, active-key change, or catalog format upgrade (E5b, E7b.2)
        have = {(r[0], r[1]) for r in conn.execute("SELECT key_id, purpose FROM nonce_counters")}
        wanted = {(kid, p.value) for kid in keyring.key_ids if kid in rows for p in _ENVELOPE_PURPOSES}
        return current and wanted <= have  # e.g. validation-report counters after migration v2

    def verify_key_registry(self, keyring: Keyring) -> bool:
        """Read-only startup check (REV-17); True when the registry already matches the keyring."""
        with self._read() as conn, _db_errors():
            current = self._check_keyring(conn, keyring)
        missing = self.key_ids_referenced() - keyring.key_ids
        if missing:
            raise ConfigurationError(
                "persisted data is sealed or authenticated with keys missing from the keyring"
            )
        return current

    def sync_key_registry(self, keyring: Keyring, *, now: dt.datetime) -> None:
        """Register new keys (with their nonce counters, REV-18) and the active key, bumping the
        authenticated generation. Callers hold the EXCLUSIVE maintenance lock (REV-17)."""
        with self._tx() as conn, _db_errors():
            self._sync_in(conn, keyring, now)
        if not self.verify_key_registry(keyring):
            raise StateIntegrityError("key registry did not converge")

    def _sync_in(
        self, conn: sqlite3.Connection, keyring: Keyring, now: dt.datetime, *, upgrading: bool = False
    ) -> None:
        """Registry changes inside the caller's transaction (no commit here). Earlier catalog
        formats are accepted only when ``upgrading`` (the migrating transaction), once."""
        if self._check_keyring(conn, keyring, upgrading=upgrading):
            return
        doc = self._verify_catalog(conn, upgrading=upgrading)
        registered = {r[0] for r in conn.execute("SELECT key_id FROM key_registry")}
        first = to_rfc3339(now)
        for kid in sorted(keyring.key_ids - registered):
            fp = keyring.fingerprint(kid)
            conn.execute(
                "INSERT INTO key_registry VALUES (?, ?, ?, NULL, ?)",
                (kid, fp, first, self._registry_mac(kid, fp, first, None)),
            )
        # Counters for every envelope purpose and every key whose material is configured.
        # Existing rows are never touched (no reset, no rewind): only missing ones are created
        # at 0, e.g. the validation-report counters introduced by migration v2.
        have = {(r[0], r[1]) for r in conn.execute("SELECT key_id, purpose FROM nonce_counters")}
        for kid in sorted(keyring.key_ids):
            fp = keyring.fingerprint(kid)
            for purpose in _ENVELOPE_PURPOSES:
                if (kid, purpose.value) not in have:
                    conn.execute(
                        "INSERT INTO nonce_counters VALUES (?, ?, 0, ?)",
                        (kid, purpose.value, self._counter_mac(kid, fp, purpose.value, 0)),
                    )
        self._write_catalog(
            conn, (doc["g"] if doc else 0) + 1, keyring.active_key_id, doc["l"] if doc else None
        )

    def registry_state(self) -> RegistryState:
        """The verified registry (REV-15): generation, active key and the full key history."""
        with self._read() as conn, _db_errors():
            doc = self._verify_catalog(conn)
        if doc is None:
            raise StateIntegrityError("key registry was never initialized")
        return RegistryState(
            generation=int(doc["g"]),
            active_key_id=str(doc["a"]),
            keys={e[0]: (from_rfc3339(e[3]) if e[3] else None) for e in doc["e"]},
        )

    def retire_key(self, key_id: str, *, now: dt.datetime) -> None:
        """Callers hold the exclusive maintenance lock. History is kept; the generation is bumped."""
        with self._tx() as conn, _db_errors():
            doc = self._verify_catalog(conn)
            if doc is None:
                raise StateIntegrityError("key registry was never initialized")
            row = conn.execute("SELECT * FROM key_registry WHERE key_id = ?", (key_id,)).fetchone()
            if row is None:
                raise ConfigurationError("unknown key id")
            if row["retired_at"] is not None:
                return
            if key_id == doc["a"]:
                raise ConfigurationError("the active key cannot be retired")
            retired = to_rfc3339(now)
            conn.execute(
                "UPDATE key_registry SET retired_at = ?, mac = ? WHERE key_id = ?",
                (
                    retired,
                    self._registry_mac(key_id, row["fingerprint"], row["first_seen_at"], retired),
                    key_id,
                ),
            )
            self._write_catalog(conn, int(doc["g"]) + 1, str(doc["a"]), doc["l"])

    def registered_keys(self) -> dict[str, dt.datetime | None]:
        return dict(self.registry_state().keys)

    # ------------------------------------------------- ICP-Brasil LPA acceptance (D-05b, E7B1-R02)
    @staticmethod
    def _lpa_from(doc: dict[str, Any]) -> LpaAcceptance:
        try:
            items: Any = doc["x"]
            if not isinstance(items, list) or any(not isinstance(i, list) or len(i) != 2 for i in items):  # pyright: ignore[reportUnknownVariableType]
                raise ValueError("revocations")
            revocations = tuple((str(oid), from_rfc3339(str(at))) for oid, at in items)  # pyright: ignore[reportUnknownVariableType]
            acceptance = LpaAcceptance(
                sequence=int(doc["n"]),
                lpa_sha256=str(doc["l"]),
                next_update=from_rfc3339(str(doc["u"])),
                bundle_manifest_sha256=str(doc["m"]),
                signer_certificate_sha256=str(doc["s"]),
                registry_sha256=str(doc["r"]),
                accepted_at=from_rfc3339(str(doc["a"])),
                revocations=revocations,
                signed_at=None if doc["t"] is None else from_rfc3339(str(doc["t"])),
            )
        except (ValueError, TypeError):
            raise StateIntegrityError("LPA acceptance state has invalid values") from None
        if type(doc["n"]) is not int or acceptance.sequence < 1:
            raise StateIntegrityError("LPA acceptance state has an invalid sequence")
        return acceptance

    def lpa_acceptance(self) -> LpaAcceptance | None:
        """The accepted LPA recorded in the verified key catalog (None: never accepted)."""
        with self._read() as conn, _db_errors():
            doc = self._verify_catalog(conn)
        if doc is None or doc["l"] is None:
            return None
        return self._lpa_from(doc["l"])

    def store_lpa_acceptance(self, acceptance: LpaAcceptance, *, expected_sequence: int) -> None:
        """Atomic compare-and-set inside the key catalog: the stored sequence must still be
        ``expected_sequence`` (0 when none was accepted), the new one must be exactly the next and
        ``nextUpdate`` must strictly increase. The catalog is re-authenticated with the same
        generation (processes do not cache the normative state). Callers hold the EXCLUSIVE
        maintenance lock; the CAS also refuses a concurrent writer that bypassed it."""
        if acceptance.sequence != expected_sequence + 1:
            raise StateIntegrityError("LPA acceptance sequence must advance by one")
        with self._tx() as conn, _db_errors():
            doc = self._verify_catalog(conn)
            if doc is None or doc["v"] != _CATALOG_FORMAT:
                raise StateIntegrityError("key catalog is not initialized in the current format")
            if doc["a"] != self._keyring.active_key_id:
                raise EngineError(
                    ErrorCode.SERVICE_UNAVAILABLE,
                    "Engine keyring is outdated (key registry changed); restart with the current keyring.",
                )
            current = None if doc["l"] is None else self._lpa_from(doc["l"])
            stored = current.sequence if current is not None else 0
            if stored != expected_sequence:
                raise EngineError(ErrorCode.CONFLICT, "LPA acceptance changed concurrently; retry.")
            if current is not None and current.next_update >= acceptance.next_update:
                raise StateIntegrityError("LPA acceptance must be monotonic")
            lpa = {
                "n": acceptance.sequence,
                "l": acceptance.lpa_sha256,
                "u": to_rfc3339(acceptance.next_update),
                "m": acceptance.bundle_manifest_sha256,
                "s": acceptance.signer_certificate_sha256,
                "r": acceptance.registry_sha256,
                "a": to_rfc3339(acceptance.accepted_at),
                "x": [[oid, to_rfc3339(at)] for oid, at in acceptance.revocations],
                "t": None if acceptance.signed_at is None else to_rfc3339(acceptance.signed_at),
            }
            self._write_catalog(conn, int(doc["g"]), str(doc["a"]), lpa)

    # ------------------------------------------------------------------ nonce reservation (REV-02)
    def _counter_mac(self, key_id: str, fingerprint: str, purpose: str, value: int) -> bytes:
        data = _canonical({"i": self._instance_id, "k": key_id, "f": fingerprint, "p": purpose, "n": value})
        return self._macs.tag(key_id, b"nonce-counter\x00", data)

    def reserve_nonce_block(self, key_id: str, purpose: Purpose, size: int) -> int:
        if size < 1:
            raise ValueError("size must be positive")
        with self._tx() as conn, _db_errors():
            reg = conn.execute(
                "SELECT fingerprint, retired_at FROM key_registry WHERE key_id = ?", (key_id,)
            ).fetchone()
            if reg is None or reg["retired_at"] is not None:
                raise StateIntegrityError("encryption key is not registered or was retired")
            if reg["fingerprint"] != self._keyring.fingerprint(key_id):
                raise StateIntegrityError("encryption key does not match its registered identity")
            row = conn.execute(
                "SELECT next_counter, mac FROM nonce_counters WHERE key_id = ? AND purpose = ?",
                (key_id, purpose.value),
            ).fetchone()
            if row is None:  # created with the key (REV-18): absence means loss or tampering
                raise StateIntegrityError("nonce counter is missing")
            current = int(row["next_counter"])
            self._macs.verify(
                key_id,
                b"nonce-counter\x00",
                _canonical(
                    {
                        "i": self._instance_id,
                        "k": key_id,
                        "f": reg["fingerprint"],
                        "p": purpose.value,
                        "n": current,
                    }
                ),
                row["mac"],
            )
            nxt = current + size
            conn.execute(
                "UPDATE nonce_counters SET next_counter = ?, mac = ? WHERE key_id = ? AND purpose = ?",
                (
                    nxt,
                    self._counter_mac(key_id, reg["fingerprint"], purpose.value, nxt),
                    key_id,
                    purpose.value,
                ),
            )
        return current

    def nonce_key_ids(self) -> set[str]:
        """Keys that ever reserved a nonce block (counter rows exist from registration at 0)."""
        return {
            r[0] for r in self._rows("SELECT DISTINCT key_id FROM nonce_counters WHERE next_counter > 0", ())
        }

    def key_ids_referenced(self) -> set[str]:
        ids: set[str] = set()
        with self._read() as conn, _db_errors():
            for col in ("state_key_id", "prepared_key_id", "mac_key_id"):
                ids |= {
                    r[0]
                    # fixed column names from the tuple above, never input
                    for r in conn.execute(f"SELECT DISTINCT {col} FROM preparations WHERE {col} IS NOT NULL")  # noqa: S608
                }
            ids |= {
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT artifact_key_id FROM preparations "
                    "WHERE artifact_key_id IS NOT NULL AND artifact_removed_at IS NULL"
                )
            }
            ids |= {r[0] for r in conn.execute("SELECT DISTINCT mac_key_id FROM preparation_events")}
            # E5b: validation reports (sealed reports and the MAC of every row, tombstones included)
            ids |= {
                r[0]
                for r in conn.execute(
                    "SELECT DISTINCT report_key_id FROM validations WHERE report_key_id IS NOT NULL"
                )
            }
            ids |= {r[0] for r in conn.execute("SELECT DISTINCT mac_key_id FROM validations")}
            # E7B2-R04: publication authorizations (re-authenticated by rewrap)
            ids |= {r[0] for r in conn.execute("SELECT DISTINCT mac_key_id FROM publication_authorizations")}
            # E9: idempotency bindings (re-authenticated by rewrap)
            ids |= {r[0] for r in conn.execute("SELECT DISTINCT mac_key_id FROM idempotency_keys")}
        return ids

    # ------------------------------------------------------------------ rows, MACs and the event chain
    def _row_values(self, record: PreparationRecord) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name in _COLUMNS:
            value = getattr(record, name)
            if name in _TIME_FIELDS and value is not None:
                value = to_rfc3339(value)
            elif isinstance(value, bytes):
                value = hashlib.sha256(value).hexdigest()
            elif isinstance(value, PreparationStatus):
                value = value.value
            out[name] = value
        out["__instance_id"] = self._instance_id
        return out

    def _from_row(self, row: sqlite3.Row) -> PreparationRecord:
        kwargs: dict[str, Any] = {}
        for name in _COLUMNS:
            value = row[name]
            if name in _TIME_FIELDS and value is not None:
                value = from_rfc3339(value)
            if name == "status":
                value = PreparationStatus(value)
            kwargs[name] = value
        record = PreparationRecord(**kwargs)
        self._macs.verify(row["mac_key_id"], b"row\x00", _canonical(self._row_values(record)), row["row_mac"])
        return record

    def _event_bytes(self, preparation_id: str, seq: int, ev: sqlite3.Row | dict[str, Any]) -> bytes:
        return _canonical(
            {
                "instance": self._instance_id,
                "preparation_id": preparation_id,
                "seq": seq,
                "from": ev["from_status"],
                "to": ev["to_status"],
                "reason": ev["reason"],
                "at": ev["at"],
            }
        )

    def _verify_chain(self, conn: sqlite3.Connection, record: PreparationRecord) -> bytes:
        events = conn.execute(
            "SELECT * FROM preparation_events WHERE preparation_id = ? ORDER BY seq", (record.preparation_id,)
        ).fetchall()
        prev = _GENESIS
        for expected_seq, ev in enumerate(events, start=1):
            if ev["seq"] != expected_seq:
                raise StateIntegrityError("event chain has gaps")
            data = prev + self._event_bytes(record.preparation_id, ev["seq"], ev)
            self._macs.verify(ev["mac_key_id"], b"event\x00", data, ev["chain_mac"])
            prev = ev["chain_mac"]
        if (
            not events
            or len(events) != record.state_version
            or events[-1]["to_status"] != record.status.value
        ):
            raise StateIntegrityError(
                "event chain does not match the row (inconsistent rollback or tampering)"
            )
        return prev

    def _load(self, conn: sqlite3.Connection, preparation_id: str) -> tuple[PreparationRecord, bytes]:
        row = conn.execute(_PREP_SELECT, (preparation_id,)).fetchone()
        if row is None:
            raise EngineError(ErrorCode.NOT_FOUND, "Preparation not found.")
        record = self._from_row(row)
        return record, self._verify_chain(conn, record)

    def _append_event(
        self,
        conn: sqlite3.Connection,
        record: PreparationRecord,
        prev_mac: bytes,
        from_status: PreparationStatus | None,
        reason: str | None,
    ) -> None:
        ev = {
            "from_status": from_status.value if from_status else None,
            "to_status": record.status.value,
            "reason": reason,
            "at": to_rfc3339(record.updated_at),
        }
        key_id = self._macs.active_key_id
        data = prev_mac + self._event_bytes(record.preparation_id, record.state_version, ev)
        conn.execute(
            "INSERT INTO preparation_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record.preparation_id,
                record.state_version,
                ev["from_status"],
                ev["to_status"],
                reason,
                ev["at"],
                key_id,
                self._macs.tag(key_id, b"event\x00", data),
            ),
        )

    def _db_values(self, record: PreparationRecord) -> list[Any]:
        values: list[Any] = []
        for name in _COLUMNS:
            value = getattr(record, name)
            if name in _TIME_FIELDS and value is not None:
                value = to_rfc3339(value)
            elif isinstance(value, PreparationStatus):
                value = value.value
            values.append(value)
        key_id = self._macs.active_key_id
        return [*values, key_id, self._macs.tag(key_id, b"row\x00", _canonical(self._row_values(record)))]

    def _write(self, conn: sqlite3.Connection, old: PreparationRecord, new: PreparationRecord) -> None:
        assignments = ", ".join(f"{c} = ?" for c in [*_COLUMNS, "mac_key_id", "row_mac"])
        cur = conn.execute(
            f"UPDATE preparations SET {assignments} WHERE preparation_id = ? AND state_version = ?",  # noqa: S608
            [*self._db_values(new), old.preparation_id, old.state_version],
        )
        if cur.rowcount != 1:
            raise StateIntegrityError("concurrent modification detected")

    def _transition(
        self,
        conn: sqlite3.Connection,
        old: PreparationRecord,
        prev_mac: bytes,
        *,
        to: PreparationStatus,
        now: dt.datetime,
        reason: str | None = None,
        **changes: Any,
    ) -> PreparationRecord:
        if old.status in TERMINAL and to is not old.status:
            raise StateIntegrityError("terminal states never change")
        if to in TERMINAL and old.status not in TERMINAL:
            changes.setdefault("terminal_at", now)
        new = dataclasses.replace(
            old, status=to, state_version=old.state_version + 1, updated_at=now, **changes
        )
        self._write(conn, old, new)
        self._append_event(conn, new, prev_mac, old.status, reason)
        return new

    def _rechain(self, conn: sqlite3.Connection, preparation_id: str) -> bytes:
        """Re-authenticate an already verified event chain with the active key (rotation)."""
        events = conn.execute(
            "SELECT * FROM preparation_events WHERE preparation_id = ? ORDER BY seq", (preparation_id,)
        ).fetchall()
        prev, key_id = _GENESIS, self._macs.active_key_id
        for ev in events:
            mac = self._macs.tag(
                key_id, b"event\x00", prev + self._event_bytes(preparation_id, ev["seq"], ev)
            )
            conn.execute(
                "UPDATE preparation_events SET mac_key_id = ?, chain_mac = ? "
                "WHERE preparation_id = ? AND seq = ?",
                (key_id, mac, preparation_id, ev["seq"]),
            )
            prev = mac
        return prev

    def _update_in_place(
        self, preparation_id: str, now: dt.datetime, *, reason: str, rechain: bool = False, **changes: Any
    ) -> tuple[PreparationRecord, PreparationRecord]:
        """Non-transition update; returns (old, new). Bumps state_version and appends an event."""
        with self._tx() as conn, _db_errors():
            rec, prev = self._load(conn, preparation_id)
            if rechain:
                prev = self._rechain(conn, preparation_id)
            return rec, self._transition(conn, rec, prev, to=rec.status, now=now, reason=reason, **changes)

    # ------------------------------------------------------------------ lifecycle
    def register_intent(self, relpath: str, *, now: dt.datetime) -> None:
        with self._tx() as conn, _db_errors():
            try:
                conn.execute("INSERT INTO blob_intents VALUES (?, ?)", (relpath, to_rfc3339(now)))
            except sqlite3.IntegrityError:
                # E9-REV-03: the same predetermined id is in use (an earlier owner still running,
                # or its crash orphan until the E4 orphan cleanup removes it): never a 500
                raise EngineError(ErrorCode.CONFLICT, "Preparation id is in use.") from None

    def create(self, record: PreparationRecord, *, intent: str) -> None:
        if record.status is not PreparationStatus.PREPARED or record.state_version != 1:
            raise ValueError("new preparations start as prepared/v1")
        placeholders = ", ".join("?" for _ in range(len(_COLUMNS) + 2))
        with self._tx() as conn:
            try:
                conn.execute(
                    f"INSERT INTO preparations ({_INSERT_COLUMNS}) VALUES ({placeholders})",  # noqa: S608
                    self._db_values(record),
                )
            except sqlite3.IntegrityError:
                raise EngineError(ErrorCode.CONFLICT, "Preparation already exists.") from None
            with _db_errors():
                # The file is only protected by its intent until this commit: if cleanup removed the
                # intent (and therefore possibly the file), never create a dangling reference (REV-07).
                cur = conn.execute("DELETE FROM blob_intents WHERE path = ?", (intent,))
                if cur.rowcount != 1:
                    raise EngineError(ErrorCode.SERVICE_UNAVAILABLE, "Preparation raced with cleanup; retry.")
                self._append_event(conn, record, _GENESIS, None, "created")

    def get(self, preparation_id: str) -> PreparationRecord:
        with self._read() as conn, _db_errors():
            return self._load(conn, preparation_id)[0]

    def claim_completion(
        self,
        preparation_id: str,
        *,
        binding: str,
        attempt_id: str,
        owner: str,
        deadline: dt.datetime,
        lease: dt.timedelta | None = None,
        lease_until: dt.datetime | None = None,
        now: dt.datetime | None = None,
    ) -> ClaimOutcome:
        """``now`` defaults to the clock read AFTER the write lock is acquired (REV-19), so a long
        wait for the lock never yields a stale timestamp. The lease never outlives ``deadline``."""
        if (lease is None) == (lease_until is None):
            raise ValueError("pass exactly one of lease / lease_until")
        with self._tx() as conn, _db_errors():
            now = now or self._clock.now()
            lease_until = min(lease_until or now + (lease or dt.timedelta()), deadline)
            rec, prev = self._load(conn, preparation_id)
            if rec.status is PreparationStatus.PREPARED:
                if now >= rec.expires_at:  # first signature after expiry is always rejected (REV-09)
                    new = self._transition(
                        conn, rec, prev, to=PreparationStatus.EXPIRED, now=now, reason="expired"
                    )
                    return ClaimOutcome(ClaimKind.EXPIRED, new)
                new = self._transition(
                    conn,
                    rec,
                    prev,
                    to=PreparationStatus.COMPLETING,
                    now=now,
                    reason="claimed",
                    lease_owner=owner,
                    lease_expires_at=lease_until,
                    completion_binding=binding,
                    completion_attempt_id=attempt_id,
                )
                return ClaimOutcome(ClaimKind.CLAIMED, new)
            if rec.completion_binding != binding:
                return ClaimOutcome(ClaimKind.CONFLICT, rec)
            if rec.status is PreparationStatus.COMPLETED:
                return ClaimOutcome(ClaimKind.ALREADY_COMPLETED, rec)
            if rec.status is PreparationStatus.COMPLETING:
                if rec.lease_expires_at is None:
                    raise StateIntegrityError("completing preparation without a lease")
                if now >= deadline:  # no indefinite takeover (REV-09)
                    new = self._transition(
                        conn,
                        rec,
                        prev,
                        to=PreparationStatus.FAILED,
                        now=now,
                        reason="expired_during_completion",
                        lease_owner=None,
                        lease_expires_at=None,
                        failure_reason="expired_during_completion",
                    )
                    return ClaimOutcome(ClaimKind.DEADLINE_PASSED, new)
                if now < rec.lease_expires_at:
                    return ClaimOutcome(ClaimKind.IN_PROGRESS, rec)
                new = self._transition(
                    conn,
                    rec,
                    prev,
                    to=PreparationStatus.COMPLETING,
                    now=now,
                    reason="lease_taken_over",
                    lease_owner=owner,
                    lease_expires_at=lease_until,
                )
                return ClaimOutcome(ClaimKind.TAKEN_OVER, new)
            return ClaimOutcome(ClaimKind.CONFLICT, rec)

    def _require_fence(
        self,
        rec: PreparationRecord,
        token: FencingToken,
        now: dt.datetime,
        deadline: dt.datetime | None = None,
    ) -> None:
        """REV-06: only the live lease holder at the exact claimed version may commit.
        REV-19: and never at or after the completion deadline, whatever the lease says."""
        valid = (
            rec.status is PreparationStatus.COMPLETING
            and rec.lease_owner == token.owner
            and rec.state_version == token.state_version
            and rec.lease_expires_at is not None
            and now < rec.lease_expires_at
            and (deadline is None or now < deadline)
        )
        if not valid:
            raise EngineError(ErrorCode.CONFLICT, "Completion lease is no longer held by this request.")

    # ------------------------------------------- publication authorization (E7B2-R04, ADR-0016)
    @staticmethod
    def _authorization_values(auth: PublicationAuthorization) -> dict[str, Any]:
        return {
            "v": _AUTHORIZATION_FORMAT,
            "preparation_id": auth.preparation_id,
            "attempt_id": auth.attempt_id,
            "completion_binding": auth.completion_binding,
            "lease_owner": auth.lease_owner,
            "state_version": auth.state_version,
            "artifact_ref": auth.artifact_ref,
            "artifact_sha256": auth.artifact_sha256,
            "artifact_size": auth.artifact_size,
            "signature_sha256": auth.signature_sha256,
            "signed_attributes_digest_b64": auth.signed_attributes_digest_b64,
            "policy_internal_id": auth.policy_internal_id,
            "generation_profile": auth.generation_profile,
            "registry_sha256": auth.registry_sha256,
            "lpa_sha256": auth.lpa_sha256,
            "lpa_sequence": auth.lpa_sequence,
            "lpa_next_update": to_rfc3339(auth.lpa_next_update),
            "decided_at": to_rfc3339(auth.decided_at),
        }

    def _authorization_mac(self, key_id: str, document: str) -> bytes:
        # installation-bound (metadata subkey and explicit member); the document names the preparation
        return self._macs.tag(
            key_id, _AUTHORIZATION_LABEL, _canonical({"i": self._instance_id, "d": document})
        )

    def _write_authorization(self, conn: sqlite3.Connection, auth: PublicationAuthorization) -> None:
        document = _canonical(self._authorization_values(auth)).decode("ascii")
        key_id = self._macs.active_key_id
        conn.execute(
            "INSERT INTO publication_authorizations VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (preparation_id) DO UPDATE SET state_version = excluded.state_version, "
            "document = excluded.document, mac_key_id = excluded.mac_key_id, mac = excluded.mac",
            (
                auth.preparation_id,
                auth.state_version,
                document,
                key_id,
                self._authorization_mac(key_id, document),
            ),
        )

    def _load_authorization(
        self, conn: sqlite3.Connection, rec: PreparationRecord
    ) -> PublicationAuthorization | None:
        """The latest authorization of ``rec`` (whose event chain the caller already verified),
        authenticated and cross-checked with the chain: the row must be the one recorded by the
        LAST "publication_authorized" event; a row without that event, an event without its row, an
        earlier authorization replayed over a later one or a copy from another preparation or
        installation all fail closed."""
        events = conn.execute(
            "SELECT seq, to_status FROM preparation_events WHERE preparation_id = ? AND reason = ? "
            "ORDER BY seq DESC LIMIT 1",
            (rec.preparation_id, _AUTHORIZED_REASON),
        ).fetchone()
        row = conn.execute(
            "SELECT * FROM publication_authorizations WHERE preparation_id = ?", (rec.preparation_id,)
        ).fetchone()
        if row is None and events is None:
            return None
        if row is None or events is None:
            raise StateIntegrityError("publication authorization does not match the event chain")
        self._macs.verify(
            row["mac_key_id"],
            _AUTHORIZATION_LABEL,
            _canonical({"i": self._instance_id, "d": row["document"]}),
            row["mac"],
        )
        try:
            doc = json.loads(row["document"])
            auth = PublicationAuthorization(
                preparation_id=str(doc["preparation_id"]),
                attempt_id=str(doc["attempt_id"]),
                completion_binding=str(doc["completion_binding"]),
                lease_owner=str(doc["lease_owner"]),
                state_version=int(doc["state_version"]),
                artifact_ref=str(doc["artifact_ref"]),
                artifact_sha256=str(doc["artifact_sha256"]),
                artifact_size=int(doc["artifact_size"]),
                signature_sha256=str(doc["signature_sha256"]),
                signed_attributes_digest_b64=str(doc["signed_attributes_digest_b64"]),
                policy_internal_id=str(doc["policy_internal_id"]),
                generation_profile=str(doc["generation_profile"]),
                registry_sha256=str(doc["registry_sha256"]),
                lpa_sha256=str(doc["lpa_sha256"]),
                lpa_sequence=int(doc["lpa_sequence"]),
                lpa_next_update=from_rfc3339(str(doc["lpa_next_update"])),
                decided_at=from_rfc3339(str(doc["decided_at"])),
            )
        except (ValueError, KeyError, TypeError):
            raise StateIntegrityError("publication authorization is malformed") from None
        if (
            doc.get("v") != _AUTHORIZATION_FORMAT
            or _canonical(self._authorization_values(auth)).decode("ascii") != row["document"]
            or auth.preparation_id != rec.preparation_id
            or auth.state_version != row["state_version"]
            or auth.state_version != events["seq"]
            or events["to_status"] != PreparationStatus.COMPLETING.value
            or auth.state_version > rec.state_version
        ):
            raise StateIntegrityError("publication authorization does not match the event chain")
        return auth

    def authorize_publication(
        self,
        preparation_id: str,
        *,
        token: FencingToken,
        authorization: PublicationAuthorization,
        deadline: dt.datetime,
        decision_window: tuple[dt.datetime, dt.datetime],
        now: dt.datetime | None = None,
    ) -> PreparationRecord:
        """Record, fenced by the live claim, the decision to publish exactly this artifact
        (E7B2-R04). Same temporal rules as ``mark_completed``: live lease, exact version, before the
        deadline, time read after the write lock. Never extends the lease. One transaction: the
        transition (event "publication_authorized", version + 1) and the authenticated row.

        ``decision_window`` (E7B-REV-07; mandatory since E9): ``(evaluated, horizon)`` of the
        normative decision; the same instant read under the write lock must lie in
        ``[evaluated, horizon)``, otherwise ``DecisionWindowElapsed`` and nothing is written. That
        instant is the authorization's linearization instant (the commit that follows only makes
        it durable). There is no way to authorize without a window: a missing or malformed one
        is refused before anything is read; an empty one is a temporal refusal."""
        _check_window(decision_window)
        with self._tx() as conn, _db_errors():
            now = now or self._clock.now()  # read after the write lock is held (REV-19)
            rec, prev = self._load(conn, preparation_id)
            self._require_fence(rec, token, now, deadline)
            if not (decision_window[0] <= now < decision_window[1]):
                raise DecisionWindowElapsed
            auth = authorization
            expected_ref = f"artifacts/{preparation_id}/{auth.artifact_sha256}.bin"
            if (
                auth.preparation_id != preparation_id
                or auth.attempt_id != rec.completion_attempt_id
                or auth.completion_binding != rec.completion_binding
                or auth.lease_owner != token.owner
                or auth.state_version != rec.state_version + 1
                or auth.signed_attributes_digest_b64 != rec.signed_attributes_digest_b64
                or auth.artifact_ref != expected_ref
                or auth.artifact_size < 1
            ):
                raise EngineError(ErrorCode.CONFLICT, "Publication authorization does not match the claim.")
            new = self._transition(
                conn, rec, prev, to=PreparationStatus.COMPLETING, now=now, reason=_AUTHORIZED_REASON
            )
            self._write_authorization(conn, auth)
            return new

    def publication_authorization(self, preparation_id: str) -> PublicationAuthorization | None:
        with self._read() as conn, _db_errors():
            rec, _ = self._load(conn, preparation_id)
            return self._load_authorization(conn, rec)

    def mark_completed(
        self,
        preparation_id: str,
        *,
        token: FencingToken,
        binding: str,
        artifact: ArtifactInfo,
        deadline: dt.datetime,
        now: dt.datetime | None = None,
    ) -> PreparationRecord:
        """Commit ``completed``, fenced (REV-06/REV-19), and only for the artifact named by the
        latest durable publication authorization of the same completion (E7B2-R04)."""
        with self._tx() as conn, _db_errors():
            now = now or self._clock.now()  # read after the write lock is held (REV-19)
            rec, prev = self._load(conn, preparation_id)
            if rec.completion_binding != binding:
                raise EngineError(ErrorCode.CONFLICT, "Preparation is bound to a different completion.")
            self._require_fence(rec, token, now, deadline)
            auth = self._load_authorization(conn, rec)
            if (
                auth is None
                or auth.completion_binding != binding
                or auth.attempt_id != rec.completion_attempt_id
                or (auth.artifact_ref, auth.artifact_sha256, auth.artifact_size)
                != (artifact.ref, artifact.sha256, artifact.size)
            ):
                raise EngineError(ErrorCode.CONFLICT, "No publication authorization for this artifact.")
            return self._transition(
                conn,
                rec,
                prev,
                to=PreparationStatus.COMPLETED,
                now=now,
                reason="completed",
                lease_owner=None,
                lease_expires_at=None,
                artifact_ref=artifact.ref,
                artifact_sha256=artifact.sha256,
                artifact_size=artifact.size,
                artifact_key_id=artifact.key_id,
            )

    def mark_failed(
        self,
        preparation_id: str,
        *,
        token: FencingToken,
        reason: str,
        deadline: dt.datetime,
        now: dt.datetime | None = None,
    ) -> PreparationRecord:
        """Same temporal rules as ``mark_completed`` (REV-19): time read after the write lock is
        held, fenced by the token, refused at or after the deadline. Past the deadline the row is
        left to the deadline path (claim/cleanup -> ``failed/expired_during_completion``)."""
        with self._tx() as conn, _db_errors():
            now = now or self._clock.now()
            rec, prev = self._load(conn, preparation_id)
            self._require_fence(rec, token, now, deadline)
            return self._transition(
                conn,
                rec,
                prev,
                to=PreparationStatus.FAILED,
                now=now,
                reason=reason,
                lease_owner=None,
                lease_expires_at=None,
                failure_reason=reason,
            )

    def cancel(self, preparation_id: str, *, now: dt.datetime) -> PreparationRecord:
        with self._tx() as conn, _db_errors():
            rec, prev = self._load(conn, preparation_id)
            if rec.status is PreparationStatus.CANCELLED:
                return rec
            if rec.status is not PreparationStatus.PREPARED:
                raise EngineError(ErrorCode.CONFLICT, "Only prepared preparations can be cancelled.")
            return self._transition(
                conn, rec, prev, to=PreparationStatus.CANCELLED, now=now, reason="cancelled"
            )

    def _ids(self, sql: str, params: tuple[Any, ...]) -> list[str]:
        return [r[0] for r in self._rows(sql, params)]

    def expire_due(self, *, now: dt.datetime, limit: int) -> list[str]:
        ids = self._ids(
            "SELECT preparation_id FROM preparations WHERE status = 'prepared' AND expires_at <= ? "
            "ORDER BY expires_at LIMIT ?",
            (to_rfc3339(now), limit),
        )
        expired: list[str] = []
        for pid in ids:
            with self._tx() as conn, _db_errors():
                rec, prev = self._load(conn, pid)
                if rec.status is PreparationStatus.PREPARED and rec.expires_at <= now:
                    self._transition(conn, rec, prev, to=PreparationStatus.EXPIRED, now=now, reason="expired")
                    expired.append(pid)
        return expired

    def fail_past_deadline(self, *, now: dt.datetime, grace: dt.timedelta, limit: int) -> list[str]:
        ids = self._ids(
            "SELECT preparation_id FROM preparations WHERE status = 'completing' AND expires_at <= ? "
            "ORDER BY expires_at LIMIT ?",
            (to_rfc3339(now - grace), limit),
        )
        failed: list[str] = []
        for pid in ids:
            with self._tx() as conn, _db_errors():
                rec, prev = self._load(conn, pid)
                if rec.status is PreparationStatus.COMPLETING and now >= rec.expires_at + grace:
                    self._transition(
                        conn,
                        rec,
                        prev,
                        to=PreparationStatus.FAILED,
                        now=now,
                        reason="expired_during_completion",
                        lease_owner=None,
                        lease_expires_at=None,
                        failure_reason="expired_during_completion",
                    )
                    failed.append(pid)
        return failed

    def stale_completing(self, *, now: dt.datetime, limit: int) -> list[str]:
        return self._ids(
            "SELECT preparation_id FROM preparations WHERE status = 'completing' AND lease_expires_at <= ? "
            "ORDER BY lease_expires_at LIMIT ?",
            (to_rfc3339(now), limit),
        )

    # ------------------------------------------------------------------ cleanup selections (REV-07, REV-11)
    def discard_due(self, *, limit: int) -> list[str]:
        return self._ids(
            "SELECT preparation_id FROM preparations "
            "WHERE status IN ('completed','cancelled','expired','failed') "
            "AND (state_envelope IS NOT NULL OR prepared_blob IS NOT NULL) ORDER BY terminal_at LIMIT ?",
            (limit,),
        )

    def discard_sensitive_state(self, preparation_id: str, *, now: dt.datetime) -> PreparationRecord:
        """Logical removal first (references dropped in a transaction); returns the OLD record so the
        caller can delete the files afterwards. A crash in between leaves only unreferenced files."""
        rec = self.get(preparation_id)
        if rec.status not in TERMINAL:
            raise EngineError(
                ErrorCode.CONFLICT, "Only terminal preparations can have their state discarded."
            )
        if rec.state_envelope is None and rec.prepared_blob is None:
            return rec
        old, _ = self._update_in_place(
            preparation_id,
            now,
            reason="sensitive_state_discarded",
            state_envelope=None,
            state_key_id=None,
            prepared_blob=None,
            prepared_key_id=None,
        )
        return old

    def artifacts_due(self, *, terminal_before: dt.datetime, limit: int) -> list[str]:
        return self._ids(
            "SELECT preparation_id FROM preparations WHERE status = 'completed' AND artifact_ref IS NOT NULL "
            "AND artifact_removed_at IS NULL AND terminal_at <= ? ORDER BY terminal_at LIMIT ?",
            (to_rfc3339(terminal_before), limit),
        )

    def remove_artifact(self, preparation_id: str, *, now: dt.datetime) -> PreparationRecord:
        rec = self.get(preparation_id)
        if rec.artifact_ref is None or rec.artifact_removed_at is not None:
            return rec
        old, _ = self._update_in_place(
            preparation_id,
            now,
            reason="artifact_removed_by_retention",
            artifact_removed_at=now,
            artifact_key_id=None,
        )
        return old

    def purge_due(self, *, terminal_before: dt.datetime, limit: int) -> list[str]:
        return self._ids(
            "SELECT preparation_id FROM preparations "
            "WHERE status IN ('completed','cancelled','expired','failed') "
            "AND state_envelope IS NULL AND prepared_blob IS NULL "
            "AND (artifact_ref IS NULL OR artifact_removed_at IS NOT NULL) AND terminal_at <= ? "
            "ORDER BY terminal_at LIMIT ?",
            (to_rfc3339(terminal_before), limit),
        )

    def purge(self, preparation_id: str) -> None:
        with self._tx() as conn, _db_errors():
            rec, _ = self._load(conn, preparation_id)
            removable = rec.artifact_ref is None or rec.artifact_removed_at is not None
            if (
                rec.status not in TERMINAL
                or rec.state_envelope is not None
                or rec.prepared_blob
                or not removable
            ):
                raise EngineError(ErrorCode.CONFLICT, "Only discarded terminal preparations can be purged.")
            conn.execute("DELETE FROM preparations WHERE preparation_id = ?", (preparation_id,))

    def delete_if_unreferenced(
        self, relpath: str, *, intent_older_than: dt.datetime, delete: Callable[[str], None]
    ) -> bool:
        """Physical removal only under the write lock after re-checking every reference (REV-07)."""
        with self._tx() as conn, _db_errors():
            intent = conn.execute("SELECT created_at FROM blob_intents WHERE path = ?", (relpath,)).fetchone()
            if intent is not None:
                if from_rfc3339(intent[0]) > intent_older_than:
                    return False
                conn.execute("DELETE FROM blob_intents WHERE path = ?", (relpath,))
            if conn.execute("SELECT 1 FROM preparations WHERE prepared_blob = ?", (relpath,)).fetchone():
                return False
            parts = relpath.split("/")
            if parts[0] == "artifacts" and len(parts) == 3:
                row = conn.execute(
                    "SELECT status, artifact_ref, artifact_removed_at FROM preparations "
                    "WHERE preparation_id = ?",
                    (parts[1],),
                ).fetchone()
                if row is not None and (
                    row["status"] == "completing"
                    or (row["artifact_ref"] == relpath and row["artifact_removed_at"] is None)
                ):
                    return False
            delete(relpath)
            return True

    # ------------------------------------------------------------------ rotation (REV-01, REV-10)
    def rewrap_candidates(self, *, active_key_id: str, limit: int) -> list[str]:
        """Only rows that actually need rotation, so repeated batches always make progress."""
        return self._ids(
            "SELECT p.preparation_id FROM preparations p WHERE "
            "(p.state_key_id IS NOT NULL AND p.state_key_id != ?1) "
            "OR (p.prepared_key_id IS NOT NULL AND p.prepared_key_id != ?1) "
            "OR (p.artifact_key_id IS NOT NULL AND p.artifact_removed_at IS NULL "
            "AND p.artifact_key_id != ?1) "
            "OR p.mac_key_id != ?1 "
            "OR EXISTS (SELECT 1 FROM preparation_events e WHERE e.preparation_id = p.preparation_id "
            "AND e.mac_key_id != ?1) "
            "OR EXISTS (SELECT 1 FROM publication_authorizations a WHERE a.preparation_id = p.preparation_id "
            "AND a.mac_key_id != ?1) ORDER BY p.preparation_id LIMIT ?2",
            (active_key_id, limit),
        )

    def replace_sealed(
        self,
        preparation_id: str,
        *,
        expected_version: int,
        state_envelope: bytes | None,
        state_key_id: str | None,
        prepared_key_id: str | None,
        artifact_key_id: str | None,
        now: dt.datetime,
    ) -> PreparationRecord:
        with self._tx() as conn, _db_errors():
            rec, prev = self._load(conn, preparation_id)
            if rec.state_version != expected_version:
                raise EngineError(ErrorCode.CONFLICT, "Preparation changed during rewrap; retry.")
            active = self._macs.active_key_id
            events_current = not conn.execute(
                "SELECT 1 FROM preparation_events WHERE preparation_id = ? AND mac_key_id != ?",
                (preparation_id, active),
            ).fetchone()
            # E7B2-R04: the authorization is verified with its key, then re-authenticated with the
            # active one in this same transaction (never dependent on a key that may be retired).
            auth = self._load_authorization(conn, rec)
            auth_current = auth is None or (
                conn.execute(
                    "SELECT mac_key_id FROM publication_authorizations WHERE preparation_id = ?",
                    (preparation_id,),
                ).fetchone()[0]
                == active
            )
            unchanged = (
                state_envelope == rec.state_envelope
                and (state_key_id, prepared_key_id, artifact_key_id)
                == (rec.state_key_id, rec.prepared_key_id, rec.artifact_key_id)
                and conn.execute(
                    "SELECT mac_key_id FROM preparations WHERE preparation_id = ?", (preparation_id,)
                ).fetchone()[0]
                == active
                and events_current
                and auth_current
            )
            if unchanged:  # REV-01: no version bump, no event, no updated_at change
                return rec
            prev = self._rechain(conn, preparation_id)
            if auth is not None:
                self._write_authorization(conn, auth)
            return self._transition(
                conn,
                rec,
                prev,
                to=rec.status,
                now=now,
                reason="rewrapped",
                state_envelope=state_envelope,
                state_key_id=state_key_id,
                prepared_key_id=prepared_key_id,
                artifact_key_id=artifact_key_id,
            )

    def invalidate_non_terminal(self, *, reason: str, now: dt.datetime) -> list[str]:
        ids = self._ids(
            "SELECT preparation_id FROM preparations WHERE status IN ('prepared','completing')", ()
        )
        for pid in ids:
            with self._tx() as conn, _db_errors():
                rec, prev = self._load(conn, pid)
                if rec.status not in TERMINAL:
                    self._transition(
                        conn,
                        rec,
                        prev,
                        to=PreparationStatus.FAILED,
                        now=now,
                        reason=reason,
                        lease_owner=None,
                        lease_expires_at=None,
                        failure_reason=reason,
                    )
        return ids

    # ------------------------------------------------------------------ validation reports (E5b)
    def _validation_mac(self, key_id: str, row: ValidationRow) -> bytes:
        envelope = row.report_envelope
        data = _canonical(
            {
                "i": self._instance_id,
                "v": row.validation_id,
                "s": row.status.value,
                "d": row.decision,
                "a": row.artifact_sha256,
                "c": to_rfc3339(row.created_at),
                "k": row.report_key_id,
                "r": to_rfc3339(row.report_removed_at) if row.report_removed_at else None,
                "e": hashlib.sha256(envelope).hexdigest() if envelope is not None else None,
            }
        )
        return self._macs.tag(key_id, b"validation-row\x00", data)

    def _validation_from(self, r: sqlite3.Row) -> ValidationRow:
        try:
            row = ValidationRow(
                validation_id=r["validation_id"],
                status=ValidationStatus(r["status"]),
                decision=r["decision"],
                artifact_sha256=r["artifact_sha256"],
                created_at=from_rfc3339(r["created_at"]),
                report_envelope=r["report_envelope"],
                report_key_id=r["report_key_id"],
                report_removed_at=from_rfc3339(r["report_removed_at"]) if r["report_removed_at"] else None,
            )
        except ValueError:
            raise StateIntegrityError("validation row is malformed") from None
        if not hmac.compare_digest(self._validation_mac(r["mac_key_id"], row), r["row_mac"]):
            raise StateIntegrityError("validation row failed authentication")
        return row

    def _write_validation(self, conn: sqlite3.Connection, row: ValidationRow, *, insert: bool) -> None:
        mac_key = self._macs.active_key_id
        values = (
            row.status.value,
            row.decision,
            row.artifact_sha256,
            to_rfc3339(row.created_at),
            row.report_envelope,
            row.report_key_id,
            to_rfc3339(row.report_removed_at) if row.report_removed_at else None,
            mac_key,
            self._validation_mac(mac_key, row),
        )
        if insert:
            conn.execute(
                "INSERT INTO validations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (row.validation_id, *values)
            )
        else:
            cur = conn.execute(
                "UPDATE validations SET status = ?, decision = ?, artifact_sha256 = ?, created_at = ?, "
                "report_envelope = ?, report_key_id = ?, report_removed_at = ?, mac_key_id = ?, row_mac = ? "
                "WHERE validation_id = ?",
                (*values, row.validation_id),
            )
            if cur.rowcount != 1:
                raise StateIntegrityError("validation row vanished")

    def create_validation(self, row: ValidationRow) -> None:
        if row.report_envelope is None or row.report_key_id is None or row.report_removed_at is not None:
            raise ValueError("a new validation must carry its sealed report")
        with self._tx() as conn, _db_errors():
            try:
                self._write_validation(conn, row, insert=True)
            except sqlite3.IntegrityError:  # E9: a predetermined id already used
                raise EngineError(ErrorCode.CONFLICT, "Validation already exists.") from None

    def _load_validation(self, conn: sqlite3.Connection, validation_id: str) -> ValidationRow:
        r = conn.execute("SELECT * FROM validations WHERE validation_id = ?", (validation_id,)).fetchone()
        if r is None:
            raise EngineError(ErrorCode.NOT_FOUND, "Validation not found.")
        return self._validation_from(r)

    def get_validation(self, validation_id: str) -> ValidationRow:
        with self._read() as conn, _db_errors():
            return self._load_validation(conn, validation_id)

    def validation_reports_due(self, *, created_before: dt.datetime, limit: int) -> list[str]:
        return self._ids(
            "SELECT validation_id FROM validations WHERE report_envelope IS NOT NULL AND created_at < ? "
            "ORDER BY created_at, validation_id LIMIT ?",
            (to_rfc3339(created_before), limit),
        )

    def remove_validation_report(self, validation_id: str, *, now: dt.datetime) -> None:
        """Retention: drop the sealed report, keep an authenticated tombstone (REV-12 pattern)."""
        with self._tx() as conn, _db_errors():
            row = self._load_validation(conn, validation_id)
            if row.report_envelope is None:
                return
            tomb = dataclasses.replace(row, report_envelope=None, report_key_id=None, report_removed_at=now)
            self._write_validation(conn, tomb, insert=False)

    def validations_purge_due(self, *, removed_before: dt.datetime, limit: int) -> list[str]:
        return self._ids(
            "SELECT validation_id FROM validations WHERE report_removed_at IS NOT NULL AND "
            "report_removed_at < ? ORDER BY report_removed_at, validation_id LIMIT ?",
            (to_rfc3339(removed_before), limit),
        )

    def purge_validation(self, validation_id: str) -> None:
        with self._tx() as conn, _db_errors():
            row = self._load_validation(conn, validation_id)
            if row.report_envelope is not None:
                raise StateIntegrityError("refusing to purge a validation that still holds its report")
            conn.execute("DELETE FROM validations WHERE validation_id = ?", (validation_id,))

    # ------------------------------------------------------------------ idempotency keys (E9)
    def _idempotency_mac(self, key_id: str, record: IdempotencyRecord) -> bytes:
        data = _canonical(
            {
                "i": self._instance_id,
                "s": record.scope,
                "k": record.key_sha256,
                "q": record.request_sha256,
                "r": record.resource_id,
                "t": record.state,
                "l": to_rfc3339(record.lease_until),
                "c": to_rfc3339(record.created_at),
            }
        )
        return self._macs.tag(key_id, b"idempotency-row\x00v2\x00", data)

    def _idempotency_from(self, r: sqlite3.Row) -> IdempotencyRecord:
        try:
            record = IdempotencyRecord(
                scope=r["scope"],
                key_sha256=r["key_sha256"],
                request_sha256=r["request_sha256"],
                resource_id=r["resource_id"],
                created_at=from_rfc3339(r["created_at"]),
                state=r["state"],
                lease_until=from_rfc3339(r["lease_until"]),
            )
        except ValueError:
            raise StateIntegrityError("idempotency row is malformed") from None
        if not hmac.compare_digest(self._idempotency_mac(r["mac_key_id"], record), r["row_mac"]):
            raise StateIntegrityError("idempotency row failed authentication")
        return record

    def _idempotency_load(
        self, conn: sqlite3.Connection, scope: str, key_sha256: str
    ) -> IdempotencyRecord | None:
        r = conn.execute(
            "SELECT * FROM idempotency_keys WHERE scope = ? AND key_sha256 = ?", (scope, key_sha256)
        ).fetchone()
        return None if r is None else self._idempotency_from(r)

    def _idempotency_write(
        self, conn: sqlite3.Connection, record: IdempotencyRecord, *, insert: bool
    ) -> None:
        mac_key = self._macs.active_key_id
        values = (
            record.request_sha256,
            record.resource_id,
            record.state,
            to_rfc3339(record.lease_until),
            to_rfc3339(record.created_at),
            mac_key,
            self._idempotency_mac(mac_key, record),
        )
        if insert:
            conn.execute(
                "INSERT INTO idempotency_keys (scope, key_sha256, request_sha256, resource_id, state, "
                "lease_until, created_at, mac_key_id, row_mac) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (record.scope, record.key_sha256, *values),
            )
        else:
            cur = conn.execute(
                "UPDATE idempotency_keys SET request_sha256 = ?, resource_id = ?, state = ?, "
                "lease_until = ?, created_at = ?, mac_key_id = ?, row_mac = ? "
                "WHERE scope = ? AND key_sha256 = ?",
                (*values, record.scope, record.key_sha256),
            )
            if cur.rowcount != 1:
                raise StateIntegrityError("idempotency row vanished")

    def idempotency_get(
        self, scope: str, key_sha256: str, *, valid_after: dt.datetime
    ) -> IdempotencyRecord | None:
        """The record in force. A BOUND record created before ``valid_after`` (retention) is
        expired and ignored even before ``cleanup`` removes it; an unresolved reservation never
        expires by age (E9-R2-02)."""
        with self._read() as conn, _db_errors():
            record = self._idempotency_load(conn, scope, key_sha256)
        return None if record is None or _idempotency_expired(record, valid_after) else record

    def idempotency_reserve(
        self, record: IdempotencyRecord, *, valid_after: dt.datetime
    ) -> tuple[IdempotencyRecord, bool]:
        """Reserve the key BEFORE any effect: one short write transaction, nothing else inside.
        Returns (the record in force, whether it is the caller's). Only a BOUND record past its
        retention (created before ``valid_after``) is replaced. E9-R2-02: an unresolved
        reservation is never replaced, whatever its age: its operation may still produce its
        resource under the reserved id, so it is returned for comparison and reconciliation
        (same request: same id, takeover once its lease expired; different request: conflict)."""
        if record.state != "reserved":
            raise ValueError("a new idempotency record starts reserved")
        with self._tx() as conn, _db_errors():
            existing = self._idempotency_load(conn, record.scope, record.key_sha256)
            if existing is not None and not _idempotency_expired(existing, valid_after):
                return existing, False
            if existing is not None:
                conn.execute(
                    "DELETE FROM idempotency_keys WHERE scope = ? AND key_sha256 = ?",
                    (record.scope, record.key_sha256),
                )
            self._idempotency_write(conn, record, insert=True)
            return record, True

    def idempotency_take_over(
        self, current: IdempotencyRecord, *, lease_until: dt.datetime, now: dt.datetime
    ) -> IdempotencyRecord | None:
        """Compare-and-set: extend an EXPIRED reservation's lease for a retry of the same request
        (the original owner died or gave up). None when anything changed or the lease is live."""
        with self._tx() as conn, _db_errors():
            row = self._idempotency_load(conn, current.scope, current.key_sha256)
            if row is None or row != current or row.state != "reserved" or row.lease_until > now:
                return None
            taken = dataclasses.replace(row, lease_until=lease_until)
            self._idempotency_write(conn, taken, insert=False)
            return taken

    def idempotency_mark_bound(self, current: IdempotencyRecord) -> None:
        """The resource exists: the reservation becomes a plain binding (idempotent)."""
        with self._tx() as conn, _db_errors():
            row = self._idempotency_load(conn, current.scope, current.key_sha256)
            if (
                row is None
                or row.state == "bound"
                or (row.request_sha256, row.resource_id)
                != (
                    current.request_sha256,
                    current.resource_id,
                )
            ):
                return  # expired and replaced, or already bound: nothing to record
            self._idempotency_write(conn, dataclasses.replace(row, state="bound"), insert=False)

    def idempotency_release(self, current: IdempotencyRecord) -> None:
        """The reserved operation failed without producing its resource: drop the reservation
        (only if it is still exactly this one and still reserved) so a retry runs again."""
        with self._tx() as conn, _db_errors():
            row = self._idempotency_load(conn, current.scope, current.key_sha256)
            if row is None or row != current or row.state != "reserved":
                return  # taken over (new lease), bound or replaced: a stale owner never frees it
            conn.execute(
                "DELETE FROM idempotency_keys WHERE scope = ? AND key_sha256 = ?",
                (current.scope, current.key_sha256),
            )

    def idempotency_purge_due(self, *, created_before: dt.datetime, limit: int) -> int:
        """Retire BOUND records past their retention. Unresolved reservations are kept until a
        retry reconciles them (E9-R2-02); they exist only after a crash or a hung operation."""
        with self._tx() as conn, _db_errors():
            cur = conn.execute(
                "DELETE FROM idempotency_keys WHERE rowid IN (SELECT rowid FROM idempotency_keys "
                "WHERE state = 'bound' AND created_at < ? ORDER BY created_at LIMIT ?)",
                (to_rfc3339(created_before), limit),
            )
            return cur.rowcount

    def idempotency_rewrap(self, *, active_key_id: str, limit: int) -> int:
        """Re-authenticate rows under the active MAC key (verified first); returns how many."""
        with self._tx() as conn, _db_errors():
            rows = conn.execute(
                "SELECT * FROM idempotency_keys WHERE mac_key_id != ? ORDER BY created_at LIMIT ?",
                (active_key_id, limit),
            ).fetchall()
            for r in rows:
                self._idempotency_write(conn, self._idempotency_from(r), insert=False)
            return len(rows)

    def validation_rewrap_candidates(self, *, active_key_id: str, limit: int) -> list[str]:
        return self._ids(
            "SELECT validation_id FROM validations WHERE mac_key_id != ?1 "
            "OR (report_key_id IS NOT NULL AND report_key_id != ?1) ORDER BY validation_id LIMIT ?2",
            (active_key_id, limit),
        )

    def replace_validation_sealed(
        self, validation_id: str, *, report_envelope: bytes | None, report_key_id: str | None
    ) -> None:
        """Rewrap: new envelope (or the same tombstone) re-authenticated with the active key.
        A no-op when the row is already current (REV-01 pattern)."""
        with self._tx() as conn, _db_errors():
            row = self._load_validation(conn, validation_id)
            mac_key = conn.execute(
                "SELECT mac_key_id FROM validations WHERE validation_id = ?", (validation_id,)
            ).fetchone()[0]
            if (report_envelope, report_key_id) == (row.report_envelope, row.report_key_id) and (
                mac_key == self._macs.active_key_id
            ):
                return
            if (report_envelope is None) != (row.report_envelope is None):
                raise StateIntegrityError("rewrap cannot add or remove a report")
            self._write_validation(
                conn,
                dataclasses.replace(row, report_envelope=report_envelope, report_key_id=report_key_id),
                insert=False,
            )
