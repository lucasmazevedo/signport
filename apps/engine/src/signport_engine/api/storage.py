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

Every path component is opened relative to the previous directory with ``O_NOFOLLOW``: no
symlink, ``..`` or absolute path can leave the root. Reads are bounded (``max_bytes``); writes
are atomic and never overwrite (``link`` of a temporary file; an existing file must be
byte-identical). No URL is ever fetched here (no SSRF surface besides E5c).
"""

import contextlib
import errno
import hashlib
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
    def _directory(self, parts: list[str], *, create: bool) -> Generator[int]:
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
                os.close(fd)
                fd = nxt
            yield fd
        finally:
            os.close(fd)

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
        same bytes, an integrity error for different ones. Never overwrites."""
        if not ARTIFACT_REF.fullmatch(ref):
            raise StateIntegrityError("the Engine only exports its own artifact references")
        parts = _segments(ref)
        name = parts[-1]
        temp = f".tmp-{uuid.uuid4().hex}"
        try:
            with self._directory(parts[:-1], create=True) as dir_fd:
                try:  # the temporary file (plaintext) never outlives this call, whatever fails
                    fd = os.open(
                        temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o640, dir_fd=dir_fd
                    )
                    try:
                        view = memoryview(data)
                        while view:
                            view = view[os.write(fd, view) :]
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    try:
                        os.link(temp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False)
                    except FileExistsError:
                        if not self._same(dir_fd, name, data):
                            raise StateIntegrityError(
                                "a different file already exists at the artifact reference"
                            ) from None
                finally:
                    with contextlib.suppress(FileNotFoundError):
                        os.unlink(temp, dir_fd=dir_fd)
                os.fsync(dir_fd)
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
