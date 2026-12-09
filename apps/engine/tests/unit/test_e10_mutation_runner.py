# SPDX-License-Identifier: AGPL-3.0-or-later
"""E10-R2-02: the mutation runner's process and source hygiene (tools/engine-research/mutation/
runner_support.py), with real processes in their own sessions."""

import importlib.util
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType

import pytest

SUPPORT = Path(__file__).resolve().parents[4] / "tools" / "engine-research" / "mutation" / "runner_support.py"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("signport_runner_support", SUPPORT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def marked_python(tmp_path: Path) -> Path:
    """An interpreter path inside a fake worktree: every process started with it carries the
    marker in its command line, like the Engine workers of a mutation worktree."""
    worktree = tmp_path / "wt-fake"
    worktree.mkdir()
    python = worktree / "python"
    python.symlink_to(sys.executable)
    return python


def test_a_hung_suite_whose_descendant_keeps_the_output_never_blocks_the_runner(tmp_path: Path) -> None:
    runner = load()
    python = marked_python(tmp_path)
    started = time.time()
    script = (
        "import subprocess, sys, time\n"
        f"p = subprocess.Popen([{str(python)!r}, '-c', 'import time; time.sleep(120)'],\n"
        "                     start_new_session=True)\n"
        "print('grandchild', p.pid, flush=True)\n"
        "time.sleep(120)\n"
    )
    t = time.monotonic()
    code, out = runner.run_suite([str(python), "-c", script], str(tmp_path), dict(os.environ), timeout=2)
    assert code is None  # hung
    assert time.monotonic() - t < 15  # bounded although the grandchild still holds the output
    grandchild = int(out.split("grandchild", 1)[1].split()[0])
    assert alive(grandchild)  # in another session: the group kill missed it
    assert runner.cleanup(str(python.parent), started) >= 1
    assert not alive(grandchild)


def test_cleanup_is_scoped_to_this_execution(tmp_path: Path) -> None:
    runner = load()
    python = marked_python(tmp_path)
    older = subprocess.Popen([str(python), "-c", "import time; time.sleep(120)"], start_new_session=True)
    unrelated = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(120)"], start_new_session=True
    )
    try:
        time.sleep(2.5)
        started = time.time()  # this execution begins after both
        ours = subprocess.Popen([str(python), "-c", "import time; time.sleep(120)"], start_new_session=True)
        time.sleep(0.5)
        assert runner.cleanup(str(python.parent), started) == 1
        ours.wait(timeout=10)
        assert alive(older.pid)  # same marker, started before this execution (e.g. a recycled pid)
        assert alive(unrelated.pid)  # no marker
    finally:
        for proc in (older, unrelated):
            proc.send_signal(signal.SIGKILL)
            proc.wait()


def test_the_source_is_restored_identically_whatever_happens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = load()
    source, backup = tmp_path / "src", tmp_path / "backup"
    (source / "pkg").mkdir(parents=True)
    (source / "pkg" / "a.py").write_text("original\n")
    import shutil

    shutil.copytree(source, backup)

    def mutate_then_fail() -> None:
        with runner.restored(str(source), str(backup)):
            (source / "pkg" / "a.py").write_text("mutated\n")
            (source / "stray.py").write_text("x\n")
            raise RuntimeError("cleanup aborted")

    with pytest.raises(RuntimeError, match="cleanup aborted"):
        mutate_then_fail()
    assert (source / "pkg" / "a.py").read_text() == "original\n"
    assert not (source / "stray.py").exists()
    assert runner.same_tree(str(source), str(backup))
    monkeypatch.setattr(runner, "same_tree", lambda *_a: False)  # pyright: ignore[reportUnknownLambdaType]
    with (
        pytest.raises(runner.InfrastructureError, match="not restored identically"),
        runner.restored(str(source), str(backup)),
    ):
        pass


def test_one_execution_per_worktree(tmp_path: Path) -> None:
    runner = load()
    worktree = tmp_path / "wt-x"
    worktree.mkdir()
    with runner.exclusive(str(worktree)):
        second = runner.exclusive(str(worktree))
        with pytest.raises(runner.InfrastructureError, match="another"):
            second.__enter__()


def test_etime_parsing() -> None:
    runner = load()
    assert runner._elapsed_seconds("05") == 5  # pyright: ignore[reportPrivateUsage]
    assert runner._elapsed_seconds("01:05") == 65  # pyright: ignore[reportPrivateUsage]
    assert runner._elapsed_seconds("02:01:05") == 7265  # pyright: ignore[reportPrivateUsage]
    assert runner._elapsed_seconds("3-02:01:05") == 3 * 86400 + 7265  # pyright: ignore[reportPrivateUsage]
