# SPDX-License-Identifier: AGPL-3.0-or-later
"""Process and source hygiene for mutation batteries whose suites start Engine workers
(E10-REV-04, E10-R2-02). Development tool, never part of the Engine.

- ``run_suite``: the suite writes to a FILE, never to a pipe, so a descendant in another session
  that inherited the output cannot block the runner; a timeout kills the suite's process group
  and waits a bounded time.
- ``cleanup``: kills the processes of THIS execution only: their command line contains the
  worktree marker (every worker and descendant runs the worktree's interpreter) AND they started
  after this execution began (a recycled pid of an older or unrelated process never matches).
  Survivors are an infrastructure failure.
- ``restored``: restores the worktree source in ``finally`` (timeout, cleanup failure or any
  error) and fails unless the restored tree is identical to the backup.
- ``exclusive``: one execution per worktree at a time (advisory lock), so concurrent runs never
  clean up each other's processes.
"""

import contextlib
import fcntl
import filecmp
import os
import shutil
import signal
import subprocess
import tempfile
import time
from collections.abc import Generator, Sequence
from pathlib import Path

SUITE_EXIT_FAILED = 1  # pytest: tests failed (assertion or error inside a test)
SUITE_EXIT_INFRA = {2, 3, 4, 5}  # interrupted, internal error, usage error, no tests collected


class InfrastructureError(RuntimeError):
    """Never a detection: the run cannot judge the mutant."""


def run_suite(command: Sequence[str], cwd: str, env: dict[str, str], timeout: float) -> tuple[int | None, str]:
    """(exit code, output); exit code None means the suite hung past ``timeout``."""
    with tempfile.TemporaryFile() as out:
        proc = subprocess.Popen(
            list(command), cwd=cwd, env=env, stdout=out, stderr=subprocess.STDOUT, start_new_session=True
        )
        try:
            code: int | None = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                raise InfrastructureError("the suite survived SIGKILL of its process group") from None
            code = None
        out.seek(0)
        return code, out.read().decode("utf-8", errors="replace")


def _elapsed_seconds(etime: str) -> int:
    """``ps`` etime: [[dd-]hh:]mm:ss."""
    days, _, rest = etime.rpartition("-")
    parts = [int(p) for p in rest.split(":")]
    while len(parts) < 3:
        parts.insert(0, 0)
    hours, minutes, seconds = parts
    return (int(days) if days else 0) * 86400 + hours * 3600 + minutes * 60 + seconds


def owned_processes(marker: str, started_at: float) -> list[int]:
    """Pids whose command line contains ``marker`` and that started at or after ``started_at``
    (wall clock, one second of tolerance), excluding this process and its parent."""
    listing = subprocess.run(["ps", "-axo", "pid=,etime=,command="], capture_output=True, text=True).stdout
    now = time.time()
    mine = {os.getpid(), os.getppid()}
    pids: list[int] = []
    for line in listing.splitlines():
        fields = line.split(None, 2)
        if len(fields) < 3 or marker not in fields[2]:
            continue
        pid = int(fields[0])
        if pid in mine:
            continue
        if now - _elapsed_seconds(fields[1]) + 1 >= started_at:
            pids.append(pid)
    return pids


def cleanup(marker: str, started_at: float) -> int:
    """Kill every leftover process of this execution; raise if any survives."""
    pids = owned_processes(marker, started_at)
    for pid in pids:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGKILL)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline and any(p in pids for p in owned_processes(marker, started_at)):
        time.sleep(0.2)
    if any(p in pids for p in owned_processes(marker, started_at)):
        raise InfrastructureError("processes of this mutation execution survive cleanup")
    return len(pids)


def same_tree(left: str, right: str) -> bool:
    cmp = filecmp.dircmp(left, right)
    if cmp.left_only or cmp.right_only or cmp.funny_files:
        return False
    _, mismatch, errors = filecmp.cmpfiles(left, right, cmp.common_files, shallow=False)
    if mismatch or errors:
        return False
    return all(same_tree(os.path.join(left, d), os.path.join(right, d)) for d in cmp.common_dirs)


@contextlib.contextmanager
def restored(source: str, backup: str) -> Generator[None]:
    """Whatever happens inside, ``source`` is replaced by ``backup`` and verified identical."""
    try:
        yield
    finally:
        shutil.rmtree(source, ignore_errors=True)
        shutil.copytree(backup, source)
        if not same_tree(source, backup):
            raise InfrastructureError("the worktree source was not restored identically")


@contextlib.contextmanager
def exclusive(worktree: str) -> Generator[None]:
    lock = Path(worktree).parent / f".{Path(worktree).name}.mutation.lock"
    with open(lock, "w") as handle:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise InfrastructureError("another mutation execution is using this worktree") from None
        yield
