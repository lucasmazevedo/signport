# SPDX-License-Identifier: AGPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 Lucas Azevedo
"""Disposable real Engine for the Hub's integration tests (P1.5 A4a/A4b).

Runs the PRODUCTION Engine application (``signport_engine.api.app.create_app``) behind uvicorn on a loopback port,
in the ``test`` profile (EXC-01), with the Engine's own synthetic laboratory PKI and synthetic normative basis from its
test support package. Nothing here is a real credential, certificate or document. The Engine's application code is not
patched: only the synthetic ICP-Brasil basis is installed, exactly as the Engine's own test-suite does.

    engine_server.py --state DIR --storage DIR --port N [--host 127.0.0.1]

``DIR`` keeps the Engine data, the synthetic PKI and the token across restarts, so a restart test brings the same
Engine (same idempotency records, same preparations) back. The first line on stdout is a JSON document describing the
instance once it is listening; everything else goes to stderr. Stderr is read by people and copied into reports, and
a library may name a certificate holder in a message or a traceback: only the Engine's own messages are written as they
are. Of any other record (uvicorn's and Python warnings included) only the logger, level and exception class are.
"""

import argparse
import asyncio
import base64
import json
import logging
import os
import secrets
import sys
from pathlib import Path


class _ControlledRecords(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        if record.name == "signport_engine" or record.name.startswith("signport_engine."):
            return f"{record.levelname} {record.name} {record.getMessage()}"  # fixed messages; no traceback
        kind = record.exc_info[0] if record.exc_info else None
        suffix = f" ({kind.__name__})" if kind else ""
        return f"{record.levelname} {record.name} third-party record, content withheld{suffix}"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--state", required=True)
    parser.add_argument("--storage", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--operation-deadline", default="120")
    parser.add_argument("--lease", default="300")
    parser.add_argument("--retention", default="86400")
    parser.add_argument("--sample-pdf", default=None)
    parser.add_argument(
        "--lab-profile",
        choices=["lab-synthetic"],
        default=None,
        help="laboratory profile: a lab- trust bundle and pinned CRLs of the synthetic CAs (instance creation only)",
    )
    parser.add_argument("--crash-at", default=None, help="exit the process at this Engine fault point (test only)")
    parser.add_argument(
        "--official-basis", default=None,
        help="use the official normative basis provisioned by the E8 interop harness in this directory (manual only)",
    )
    args = parser.parse_args()

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_ControlledRecords())
    logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
    logging.captureWarnings(True)

    root = Path(os.environ["SIGNPORT_ENGINE_ROOT"]).resolve()
    sys.path.insert(0, str(root / "src"))
    sys.path.insert(0, str(root / "tests"))

    from cryptography.hazmat.primitives import serialization
    from support import normative
    from support.engine import engine_env, service
    from support.lab import evidence_env as write_lab_evidence
    from support.pdfs import synthetic_pdf
    from support.pki import LabPki, build_lab_pki

    from signport_engine.policies.icp_brasil import basis

    official = basis._ACTIVE  # pyright: ignore[reportPrivateUsage]

    state = Path(args.state)
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    stored = state / "instance.json"
    if stored.exists():
        doc = json.loads(stored.read_text())
        token = doc["token"]
        env_extra = doc["normative_env"]
        key_b64 = doc["state_key"]
        pa = bytes.fromhex(json.loads(env_extra[normative.ENV_KEY])["pa"])
        anchors = tuple(json.loads(env_extra[normative.ENV_KEY])["anchors"])
        basis._ACTIVE = normative.synthetic_basis(pa, anchors)  # pyright: ignore[reportPrivateUsage]
    else:
        pki: LabPki = build_lab_pki()
        lab = args.lab_profile is not None
        synthetic = normative.build(
            pki,
            state,
            **({"trust_bundle_id": "lab-synthetic", "trust_version": "lab-2026.12"} if lab else {}),
        )
        if lab:
            synthetic.env.update(write_lab_evidence(state / "lab-revocation", pki))
        basis._ACTIVE = synthetic.basis  # pyright: ignore[reportPrivateUsage]
        normative.ACTIVE = synthetic
        token = secrets.token_urlsafe(32)
        key_b64 = base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")
        env_extra = synthetic.env
        doc = {
            "token": token,
            "state_key": key_b64,
            "normative_env": env_extra,
            "signer_der_b64": base64.b64encode(pki.signer.der).decode(),
            "other_signer_der_b64": base64.b64encode(pki.other_signer.der).decode(),
            "chain_der_b64": [base64.b64encode(der).decode() for der in pki.chain_der],
            "signer_key_pem": pki.signer.key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode(),
        }
        descriptor = os.open(stored, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)  # never readable by others, not even briefly
        with os.fdopen(descriptor, "w") as handle:
            handle.write(json.dumps(doc))
    normative.ACTIVE = normative.SyntheticNormative(basis._ACTIVE, None, b"", env_extra)  # type: ignore[arg-type]  # pyright: ignore[reportPrivateUsage]

    env = engine_env(state / "engine", key=key_b64)
    env.update(env_extra)
    if args.official_basis:
        # The operator's provisioned data directory, state key and bundles replace every synthetic normative input.
        normative.ACTIVE = None
        basis._ACTIVE = official  # pyright: ignore[reportPrivateUsage]
        workdir = Path(args.official_basis).resolve()
        provisioned = json.loads((workdir / "config.json").read_text())
        for name in env_extra:
            env.pop(name, None)
        env.update({k: v for k, v in provisioned.items() if k.startswith(("ENGINE_TRUST_", "ENGINE_POLICY_"))})
        env.update(
            {
                "ENGINE_DATA_DIR": str(workdir / "engine"),
                "ENGINE_INSTANCE_ID": provisioned["instance_id"],
                "ENGINE_STATE_KEY": provisioned["state_key"],
                "ENGINE_STATE_KEY_ID": "interop1",
                "ENGINE_REVOCATION_FETCH": "on" if provisioned["online_revocation"] else "off",
            }
        )
    env.update(
        {
            "ENGINE_PROFILE": "test",
            "ENGINE_ISOLATION": "inline",
            "ENGINE_SERVICE_TOKEN": token,
            "ENGINE_STORAGE_DIR": args.storage,
            "ENGINE_HTTP_HOST": args.host,
            "ENGINE_HTTP_PORT": str(args.port),
            "ENGINE_OPERATION_DEADLINE_SECONDS": args.operation_deadline,
            "ENGINE_IDEMPOTENCY_LEASE_SECONDS": args.lease,
            "ENGINE_IDEMPOTENCY_RETENTION_SECONDS": args.retention,
        }
    )
    if args.sample_pdf:
        Path(args.sample_pdf).write_bytes(synthetic_pdf())  # synthetic, generated, never a clinical document
    if args.crash_at:
        # A crash of the whole Engine process at a named fault point, as the Engine's own recovery tests do.
        from signport_engine import service as engine_service
        from signport_engine.faults import FAULT_POINTS

        assert args.crash_at in FAULT_POINTS, args.crash_at
        original_init = engine_service.PreparationService.__init__

        class CrashAt:
            def hit(self, name: str) -> None:
                if name == args.crash_at:
                    os._exit(137)

        def crashing_init(self: object, *a: object, **k: object) -> None:
            k["faults"] = CrashAt()
            original_init(self, *a, **k)  # type: ignore[arg-type]

        engine_service.PreparationService.__init__ = crashing_init  # type: ignore[method-assign]
    if not args.official_basis:  # the official LPA was accepted when the operator provisioned the directory
        service(env)  # operator maintenance: migrate and accept the synthetic LPA, as the Engine's own tests do

    import uvicorn

    from signport_engine.api.app import create_app

    config = uvicorn.Config(
        create_app(env), host=args.host, port=args.port, lifespan="on", access_log=False, log_level="warning",
        server_header=False, log_config=None,
    )
    server = uvicorn.Server(config)

    async def run() -> None:
        task = asyncio.create_task(server.serve())
        while not server.started:
            if task.done():
                await task
            await asyncio.sleep(0.05)
        print(json.dumps({"ready": True, "port": args.port, "token": token, "signer_der_b64": doc["signer_der_b64"],
                          "other_signer_der_b64": doc["other_signer_der_b64"], "chain_der_b64": doc["chain_der_b64"]}),
              flush=True)
        await task

    asyncio.run(run())
    return 0


if __name__ == "__main__":
    sys.exit(main())
