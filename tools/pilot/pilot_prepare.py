# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""One preparation of the test document by the running pilot Engine, to be read before a session exists.

It asks the Engine exactly what the Hub asks, with a certificate only: no key is used and nothing is signed.
The exported PDF and signed attributes are copied to ``--out``; the preparation is then cancelled and its files
removed.
"""

import argparse
import base64
import datetime as dt
import hashlib
import json
import shutil
import sys
import urllib.request
import uuid
from pathlib import Path
from typing import Any


def call(
    port: int, token: str, method: str, path: str, body: dict[str, object] | None = None
) -> dict[str, Any]:
    request = urllib.request.Request(  # loopback only
        f"http://127.0.0.1:{int(port)}{path}",
        method=method,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        | ({"Idempotency-Key": "pilot-" + uuid.uuid4().hex} if method == "POST" else {}),
    )
    with urllib.request.urlopen(request, timeout=130) as reply:
        return json.load(reply)


def main() -> int:
    parser = argparse.ArgumentParser()
    for name in ("--state", "--storage", "--evidence", "--certificate", "--document", "--out"):
        parser.add_argument(name, type=Path, required=True)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()

    instance = json.loads((args.state / "instance.json").read_text())
    document = args.document.read_bytes()
    ref = f"originals/{uuid.uuid4()}/{uuid.uuid4()}.pdf"
    stored = args.storage / ref
    stored.parent.mkdir(mode=0o750, parents=True)
    shutil.copyfile(args.document, stored)
    expires = dt.datetime.now(dt.UTC) + dt.timedelta(minutes=10)
    try:
        prepared = call(
            args.port,
            instance["token"],
            "POST",
            "/v1/pdf/preparations",
            {
                "document_version_id": str(uuid.uuid4()),
                "storage_ref": ref,
                "document_sha256": hashlib.sha256(document).hexdigest(),
                "certificate_der_b64": base64.b64encode(args.certificate.read_bytes()).decode(),
                "chain_der_b64": instance["chain_der_b64"],
                "policy": "icpbr-pades-rb",
                "digest_algorithm": "SHA-256",
                "signature_algorithm": "RSA_PKCS1_V1_5",
                "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        )
        name = base64.b64decode(prepared["signed_attributes_digest_b64"]).hex()
        args.out.mkdir(mode=0o700, parents=True, exist_ok=True)
        for suffix in (".pdf", ".attrs"):
            exported = args.evidence / (name + suffix)
            shutil.copyfile(exported, args.out / ("approval" + suffix))
            exported.unlink()
        call(args.port, instance["token"], "DELETE", f"/v1/pdf/preparations/{prepared['preparation_id']}")
    finally:
        shutil.rmtree(stored.parent)
    return 0


if __name__ == "__main__":
    sys.exit(main())
