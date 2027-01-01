# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""The pilot's Engine launcher (ADR-0025): the laboratory's Engine, each preparation exported for the host.

    SIGNPORT_PILOT_EVIDENCE=DIR pilot_engine.py <the arguments of apps/hub/tests/Support/engine_server.py>

Synthetic material only. ``DIR`` is the one directory shared with the Windows host; the host does not
trust it.
"""

import os
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def main() -> None:
    evidence = Path(os.environ["SIGNPORT_PILOT_EVIDENCE"])
    if not evidence.is_dir():
        raise SystemExit("pilot_engine: the evidence directory does not exist")
    sys.path.insert(0, str(ROOT / "apps" / "engine" / "src"))
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import pilot_evidence

    pilot_evidence.install(evidence)
    runpy.run_path(str(ROOT / "apps" / "hub" / "tests" / "Support" / "engine_server.py"), run_name="__main__")


if __name__ == "__main__":
    main()
