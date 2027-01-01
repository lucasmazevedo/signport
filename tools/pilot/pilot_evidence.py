# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""ADR-0025: the pilot's Engine leaves, for the pilot host, what proves which document a digest is over.

For each preparation it writes the prepared PDF and the signed attributes, named by the SHA-256 of the
attributes. The pilot host trusts neither file: it recomputes every hash before showing consent. Only the
pilot's launcher installs this; the Engine itself, its API and its contract are unchanged.
"""

import hashlib
import os
from pathlib import Path
from typing import Any

from signport_engine import service


def _write(path: Path, content: bytes) -> None:
    partial = path.with_name(f"{path.name}.partial")
    with os.fdopen(os.open(partial, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as file:
        file.write(content)
    os.replace(partial, path)


def install(directory: Path) -> None:
    """Wraps the preparation the service calls. A preparation whose evidence cannot be written fails."""
    original = service.prepare_adrb_signature

    async def exporting(*args: Any, **kwargs: Any) -> Any:
        prepared = await original(*args, **kwargs)
        name = hashlib.sha256(prepared.signed_attrs_der).hexdigest()
        _write(directory / f"{name}.pdf", prepared.prepared_pdf)
        _write(directory / f"{name}.attrs", prepared.signed_attrs_der)
        return prepared

    service.prepare_adrb_signature = exporting
