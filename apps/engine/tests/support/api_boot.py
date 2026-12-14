# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test entry point of the HTTP server: installs the synthetic normative basis carried by the test
configuration, then runs the PRODUCTION ``main()`` with its own logging configuration.
``SIGNPORT_TEST_LOG_HOOK`` makes the process emit personal-data canaries the way a library would."""

import logging
import os
import sys
import threading
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the tests directory

from collections.abc import Mapping
from typing import Any

from support import normative
from support.http import WORKER_COMMAND

from signport_engine.api import __main__ as entry
from signport_engine.api import app

CANARY = "CANARYHOLDER:99999999999"


def install_hook(hook: str) -> None:
    create = entry.create_app

    def noisy(env: Mapping[str, str]) -> Any:  # called after main() has configured logging
        warnings.warn(f"subject {CANARY}", stacklevel=1)
        other = logging.getLogger("signport_engine_lookalike")
        other.warning("subject %s", CANARY, extra={"error_type": CANARY})
        return create(env)

    def failing(*_: Any, **__: Any) -> Any:
        raise ValueError(CANARY)

    def crashing(env: Mapping[str, str]) -> Any:
        thread = threading.Thread(target=failing)
        thread.start()
        thread.join()

        class Finalized:
            def __del__(self) -> None:
                raise KeyError(CANARY)

        Finalized()  # unraisable
        raise ValueError(CANARY)  # escapes main()

    if witness := os.environ.get("SIGNPORT_TEST_WITNESS"):
        # What the library said, kept aside: proves that the withheld record named the holder.
        side = logging.FileHandler(witness)
        logging.getLogger("pyhanko").addHandler(side)

    if hook == "noisy":
        entry.create_app = noisy
    elif hook == "crash":
        entry.create_app = crashing
    elif hook == "startup":
        app.EngineRuntime = failing


def use_test_worker() -> None:
    """The production worker behind the bootstrap that installs the synthetic normative basis."""
    runtime: Any = app.EngineRuntime

    def with_test_worker(env: Mapping[str, str], **kwargs: Any) -> Any:
        return runtime(env, **{**kwargs, "worker_command": WORKER_COMMAND})

    app.EngineRuntime = with_test_worker


if __name__ == "__main__":
    normative.install_from_env(dict(os.environ))
    if os.environ.get("ENGINE_ISOLATION") == "process":
        use_test_worker()
    install_hook(os.environ.get("SIGNPORT_TEST_LOG_HOOK", ""))
    raise SystemExit(entry.main())
