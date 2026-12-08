# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared private document storage (P1 E9, ``ENGINE_STORAGE_DIR``).

``storage_ref`` and ``artifact_ref`` are P0 ``StorageRef`` values: opaque, server-authorized
keys (lowercase relative segments), never URLs or user paths (ADR-0014). They name files below
one root directory shared with the Hub (private filesystem, SPEC §2/§19):

- the Hub writes each original under its own keys; the Engine only READS them (preparation and
  validation of documents it did not produce);
- the Engine EXPORTS each completed signed PDF (decrypted in memory from its own encrypted
  store) to exactly its ``artifact_ref`` (``artifacts/<preparation_id>/<sha256>.bin``), the
  delivery to the Hub decided in plan E3-E6 §2 ("a entrega ao Hub (E9) decifra em memória").
  The Engine's encrypted copy remains the authoritative one for validation.

Export (E9-REV-01). Trust boundary: the shared root is private to the Hub and the Engine.
The ``artifacts/`` namespace belongs to the Engine: it must be owned by the Engine's user and
not writable by group or others, and every directory the Engine creates there is 0750; the Hub
only READS it (run the Engine and the Hub under different users; a Hub with write access to
``artifacts/`` could replace a delivered copy, which the Engine detects as an integrity error
on re-export but cannot prevent). Delivered copies are Hub-managed after delivery (the Engine
never deletes them; its own encrypted copy follows ENGINE_ARTIFACT_RETENTION_SECONDS) and are
NOT authoritative: validation of an Engine artifact always reads the encrypted copy.

Crash safety: the plaintext is written to a temporary file in ``.engine-staging/`` (0700,
Engine-owned, never addressable as a ``storage_ref`` because refs cannot start with ``.``),
named ``<host>.<pid>.<random>.tmp`` (diagnostic only), held under ``flock(LOCK_EX)`` for the whole
export, fsynced, then hard-linked to its final name. A crash can leave a temporary file; the
kernel releases its lock, and ``recover_staging`` (run at startup) removes exactly the files
whose lock it can take, never a live export's. E9-R2-01: creation and the file's first lock
happen under a shared lock on the staging directory that recovery takes exclusively, so no
file is ever observed unlocked between the two. Unlink is not secure erasure. Every directory
on the path is fsynced in its parent, the published entry in its directory (also on an
idempotent replay) and the temporary's removal in the staging directory.

Every path component is opened relative to the previous directory with ``O_NOFOLLOW``: no
symlink, ``..`` or absolute path can leave the root. Reads are bounded (``max_bytes``); writes
are atomic and never overwrite (``link`` of a temporary file; an existing file must be
byte-identical). No URL is ever fetched here (no SSRF surface besides E5c).
"""

import contextlib
import errno
import fcntl
import hashlib
import logging
import os
import re
import stat
import uuid
from collections.abc import Generator
from pathlib import Path

from signport_engine.api.errors import ApiError
from signport_engine.errors import StateIntegrityError

STORAGE_REF = re.compile(r"^[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*){0,15}$")
ARTIFACT_REF = re.compile(r"^artifacts/[0-9a-f-]{36}/[0-9a-f]{64}\.bin$")
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
log = logging.getLogger("signport_engine.http")
STAGING = ".engine-staging"
_HOST = re.sub(r"[^A-Za-z0-9-]", "-", os.uname().nodename)[:64] or "host"
_STAGED = re.compile(r"^([A-Za-z0-9-]{1,64})\.([0-9]{1,10})\.[0-9a-f]{32}\.tmp$")
_CHUNK = 1024 * 1024


def _segments(ref: str) -> list[str]:
    if len(ref) > 512 or not STORAGE_REF.fullmatch(ref):
        raise ApiError("STORAGE_REF_INVALID")
    parts = ref.split("/")
    if any(p in {".", ".."} for p in parts):  # impossible by the pattern; defence in depth
        raise ApiError("STORAGE_REF_INVALID")
    return parts


class SharedStorage:
    def __init__(self, root: Path, *, max_bytes: int) -> None:
        self._root = root
        self._max = max_bytes

    def check(self) -> bool:
        """Readiness: the root is a readable, writable directory."""
        try:
            fd = os.open(self._root, _DIR_FLAGS)
        except OSError:
            return False
        try:
            return stat.S_ISDIR(os.fstat(fd).st_mode) and os.access(self._root, os.R_OK | os.W_OK | os.X_OK)
        finally:
            os.close(fd)

    @contextlib.contextmanager
    def _directory(self, parts: list[str], *, create: bool, owned: bool = False) -> Generator[int]:
        fd = os.open(self._root, _DIR_FLAGS)
        try:
            for part in parts:
                try:
                    nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
                except FileNotFoundError:
                    if not create:
                        raise
                    with contextlib.suppress(FileExistsError):
                        os.mkdir(part, 0o750, dir_fd=fd)
                    nxt = os.open(part, _DIR_FLAGS, dir_fd=fd)
                if create:
                    # E9-R2-01: the entry is durable in its parent before anything is published
                    # below it, whichever process created it (a concurrent exporter may not have
                    # fsynced its mkdir yet)
                    try:
                        os.fsync(fd)
                    except BaseException:
                        os.close(nxt)
                        raise
                os.close(fd)
                fd = nxt
                if owned:
                    self._engine_owned(fd, private=False)
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def _engine_owned(fd: int, *, private: bool) -> None:
        """The directory belongs to the Engine and nobody else may write (or, for the staging
        directory, read) into it; otherwise the export is refused (deployment problem)."""
        info = os.fstat(fd)
        forbidden = 0o077 if private else 0o022
        if info.st_uid != os.geteuid() or info.st_mode & forbidden:
            raise ApiError("SERVICE_UNAVAILABLE")

    def _staging(self) -> int:
        root = os.open(self._root, _DIR_FLAGS)
        try:
            try:
                fd = os.open(STAGING, _DIR_FLAGS, dir_fd=root)
            except FileNotFoundError:
                with contextlib.suppress(FileExistsError):
                    os.mkdir(STAGING, 0o700, dir_fd=root)
                    os.fsync(root)
                fd = os.open(STAGING, _DIR_FLAGS, dir_fd=root)
        finally:
            os.close(root)
        try:
            self._engine_owned(fd, private=True)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def recover_staging(self) -> int:
        """Startup: remove the temporary plaintext files left by a crashed export (E9-REV-01).
        A live export holds ``flock(LOCK_EX)`` on its temporary file for its whole duration and
        the kernel releases it when the process dies; a file whose lock can be taken is an
        orphan, whatever its host, pid or container identity (restarts, PID 1, PID reuse,
        rescheduled pods). A locked file is never touched. Unlink is not secure erasure.
        Requires a filesystem with working ``flock`` (local, like the Engine data directory);
        where locking fails the file is kept and the failure logged."""
        try:
            fd = self._staging()
        except (ApiError, OSError):
            log.warning("staging directory unavailable; orphan recovery skipped")
            return 0
        removed = 0
        try:
            # E9-R2-01: exclusive against every exporter's create-then-lock step (shared, see
            # _create_staged): no file is seen here between its creation and its own lock
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
            except OSError:
                log.warning("staging directory cannot be locked; orphan recovery skipped")
                return 0
            for name in os.listdir(fd):
                if _STAGED.fullmatch(name) is None:
                    continue
                try:
                    tmp = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                except FileNotFoundError:
                    continue
                except OSError:
                    log.warning("staging entry not readable; kept")
                    continue
                try:
                    try:
                        fcntl.flock(tmp, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        continue  # a live export owns it
                    except OSError:
                        log.warning("staging entry cannot be locked; kept")
                        continue
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(name, dir_fd=fd)
                        removed += 1
                finally:
                    os.close(tmp)  # releases our lock
            if removed:
                os.fsync(fd)
        finally:
            os.close(fd)  # releases the staging lock
        return removed

    @staticmethod
    def _create_staged(staging: int, temp: str) -> int:
        """Create the temporary file and take its own lock while holding a SHARED lock on the
        staging directory (E9-R2-01). Recovery holds that lock EXCLUSIVELY for its scan, so it
        never observes a file between its creation and its lock; exporters do not block each
        other, and the directory lock is held only for these two calls, not the PDF write.
        Any locking failure fails closed (the file is removed, the export refused)."""
        fcntl.flock(staging, fcntl.LOCK_SH)
        try:
            fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=staging)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)  # a new file: never contended
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(temp, dir_fd=staging)
                os.close(fd)
                raise
            return fd
        finally:
            fcntl.flock(staging, fcntl.LOCK_UN)

    def read(self, ref: str) -> bytes:
        """Bounded read of a regular file; unknown, symlinked or special entries are refused."""
        parts = _segments(ref)
        try:
            with self._directory(parts[:-1], create=False) as dir_fd:
                fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in {errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.ENAMETOOLONG}:
                raise ApiError("STORAGE_REF_INVALID") from None
            # EACCES/EPERM and I/O errors are a deployment problem, not a bad reference
            raise ApiError("SERVICE_UNAVAILABLE") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ApiError("STORAGE_REF_INVALID")
            if info.st_size > self._max:
                raise ApiError("PAYLOAD_TOO_LARGE")
            chunks: list[bytes] = []
            total = 0
            while chunk := os.read(fd, _CHUNK):
                total += len(chunk)
                if total > self._max:  # the file grew while being read
                    raise ApiError("PAYLOAD_TOO_LARGE")
                chunks.append(chunk)
            return b"".join(chunks)
        except OSError:
            raise ApiError("SERVICE_UNAVAILABLE") from None
        finally:
            os.close(fd)

    def export(self, ref: str, data: bytes) -> None:
        """Atomically publish ``data`` at ``ref`` (Engine artifacts only); idempotent for the
        same bytes, an integrity error for different ones (a modified or conflicting copy is
        never overwritten). The temporary plaintext lives in the private staging directory and
        is removed by this call or, after a crash, by ``recover_staging``."""
        if not ARTIFACT_REF.fullmatch(ref):
            raise StateIntegrityError("the Engine only exports its own artifact references")
        parts = _segments(ref)
        name = parts[-1]
        temp = f"{_HOST}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
        try:
            # one traversal; every component under the root (artifacts/ and below) is checked on
            # the very fd that is used next: Engine-owned, not writable by group or others
            with self._directory(parts[:-1], create=True, owned=True) as dir_fd:
                if self._same(dir_fd, name, data):
                    # already delivered (retry after a lost response or a crash). E9-R2-01: the
                    # crash may have fallen between the link and the fsync of its directory, so
                    # the entry is made durable before the delivery is acknowledged (the file's
                    # data was fsynced before it was linked; ancestors by _directory)
                    os.fsync(dir_fd)
                    return
                staging = self._staging()
                try:
                    # its lock is held until the temporary is gone: recovery never removes it
                    fd = self._create_staged(staging, temp)
                    try:
                        view = memoryview(data)
                        while view:
                            view = view[os.write(fd, view) :]
                        os.fsync(fd)
                        try:
                            os.link(temp, name, src_dir_fd=staging, dst_dir_fd=dir_fd, follow_symlinks=False)
                        except FileExistsError:
                            if not self._same(dir_fd, name, data):
                                raise StateIntegrityError(
                                    "a different file already exists at the artifact reference"
                                ) from None
                        os.fsync(dir_fd)
                    finally:
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(temp, dir_fd=staging)
                        os.close(fd)
                    # the removal of the plaintext temporary is durable too (otherwise a power
                    # loss could bring it back until the next startup recovery)
                    os.fsync(staging)
                finally:
                    os.close(staging)
        except OSError:
            raise ApiError("SERVICE_UNAVAILABLE") from None

    def _same(self, dir_fd: int, name: str, data: bytes) -> bool:
        """The existing entry is a regular file with exactly ``data`` (bounded, non-blocking:
        a FIFO, device or symlink planted at the target is refused, never waited on)."""
        try:
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
        except OSError:
            return False
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size != len(data):
                return False
            digest = hashlib.sha256()
            total = 0
            while chunk := os.read(fd, _CHUNK):
                total += len(chunk)
                if total > len(data):
                    return False
                digest.update(chunk)
            return digest.digest() == hashlib.sha256(data).digest()
        finally:
            os.close(fd)
