# SPDX-License-Identifier: AGPL-3.0-or-later
"""Test entry point of the isolated worker (E10.2): installs the synthetic normative basis
carried by the test configuration, then runs the PRODUCTION worker unchanged. Optional
test-only operations (``SIGNPORT_TEST_WORKER_OPS=1``) simulate pathological work (CPU burn,
allocation, hang, crash, malformed answers); production never has them."""

import sys
import warnings
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # the tests directory

from collections.abc import Mapping

from support import normative

from signport_engine.api import worker


def prepare(config: Mapping[str, str]) -> None:
    if config.get("SIGNPORT_TEST_INIT_WARNING") == "1":
        warnings.warn("CANARYHOLDER raised while initializing", stacklevel=1)
    normative.install_from_env(config)
    if config.get("SIGNPORT_TEST_WORKER_OPS") == "1":
        from support import worker_ops

        worker_ops.install()
    if init := config.get("SIGNPORT_TEST_INIT"):  # slow, hung or exhausting initialization
        from support import worker_ops

        worker_ops.initialization(init)
    if fault := config.get("SIGNPORT_TEST_FAULT"):
        from support import worker_ops

        worker_ops.install_fault(fault)


if __name__ == "__main__":
    sys.exit(worker.main(prepare=prepare))
