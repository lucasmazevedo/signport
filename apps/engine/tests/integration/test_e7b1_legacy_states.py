# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7b.1: v1 preparation states produced by the PREVIOUS Engine (E6, ``3b72bcb``).

The previous Engine is extracted from Git and run in a subprocess on synthetic PKI to build a
real data directory: two pending preparations labelled ``icpbr-pades-rb`` (state v1, no policy
attribute), one completed and one cancelled. The current Engine then opens the same directory.
"""

import base64
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
from conftest import ENGINE_ROOT, REPO_ROOT, run
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from support.engine import engine_env, service
from support.revocation import no_network

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.persistence.repository import PreparationStatus
from signport_engine.policies.icp_brasil import binding as binding_mod

PREVIOUS_COMMIT = "3b72bcb6eba42176d71ef35f0cbbbf798057c336"  # P1 E6 (main before E7b.1)
pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network

_SCRIPT = r"""
import asyncio, base64, json, sys
import signport_engine
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, utils
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.service import open_engine
from support.pdfs import synthetic_pdf
from support.pki import build_lab_pki

env = json.loads(sys.argv[1])
assert "/previous/" in signport_engine.__file__, signport_engine.__file__
pki, pdf = build_lab_pki(), synthetic_pdf()
svc = open_engine(env)

def prepare():
    return asyncio.run(svc.prepare(
        pdf, document_version_id="01936f3c-0000-7000-8000-0000000000e6",
        expected_document_sha256=sha256_hex(pdf), certificate_der=pki.signer.der,
        chain_der=pki.chain_der, policy="icpbr-pades-rb"))

first, second, done, cancelled = prepare(), prepare(), prepare(), prepare()
digest = base64.b64decode(done.signed_attributes_digest_b64)
sig = pki.signer.key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
completed = asyncio.run(svc.complete(done.record.preparation_id,
                                     attempt_id="01936f3c-0000-7000-8000-0000000000e1",
                                     signature=sig, signature_algorithm="RSA_PKCS1_V1_5",
                                     certificate_sha256=done.record.certificate_sha256)).record
svc.cancel(cancelled.record.preparation_id)
key = pki.signer.key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption())
print(json.dumps({
    "pending": [first.record.preparation_id, second.record.preparation_id],
    "digests": [first.signed_attributes_digest_b64, second.signed_attributes_digest_b64],
    "cert_sha": first.record.certificate_sha256,
    "completed": completed.preparation_id, "artifact_sha256": completed.artifact_sha256,
    "cancelled": cancelled.record.preparation_id,
    "signer_key": base64.b64encode(key).decode(),
}))
"""


def _previous_source(tmp: Path) -> Path:
    present = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "cat-file", "-e", f"{PREVIOUS_COMMIT}^{{commit}}"], capture_output=True
    )
    if present.returncode != 0:
        if os.environ.get("SIGNPORT_REQUIRE_LEGACY_ENGINE") == "1":
            pytest.fail(f"previous Engine commit {PREVIOUS_COMMIT} is not available (fetch full history)")
        pytest.skip("previous Engine commit not available in this clone")
    archive = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "archive", "--format=tar", PREVIOUS_COMMIT, "apps/engine/src"],
        capture_output=True,
        check=True,
    ).stdout
    target = tmp / "previous"
    target.mkdir()
    (tmp / "previous.tar").write_bytes(archive)
    with tarfile.open(tmp / "previous.tar") as tar:
        tar.extractall(target, filter="data")
    return target / "apps" / "engine" / "src"


@pytest.fixture(scope="module")
def legacy(tmp_path_factory: pytest.TempPathFactory) -> tuple[dict[str, str], dict[str, Any]]:
    tmp = tmp_path_factory.mktemp("e7b1-legacy")
    src = _previous_source(tmp)
    env = engine_env(tmp / "engine")
    proc = subprocess.run(
        [sys.executable, "-c", _SCRIPT, json.dumps(env)],
        env={**os.environ, "PYTHONPATH": os.pathsep.join([str(src), str(ENGINE_ROOT / "tests")])},
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return env, json.loads(proc.stdout.strip().splitlines()[-1])


def _enabled(*_args: object, **_kwargs: object) -> bool:
    return True  # simulates E7b.2 enabling AD-RB generation


def _signature(data: dict[str, Any], index: int) -> bytes:
    from cryptography.hazmat.primitives.serialization import load_der_private_key

    key: Any = load_der_private_key(base64.b64decode(data["signer_key"]), password=None)
    digest = base64.b64decode(data["digests"][index])
    return key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))


def _complete(svc: Any, data: dict[str, Any], index: int) -> Any:
    return run(
        svc.complete(
            data["pending"][index],
            attempt_id="01936f3c-0000-7000-8000-0000000000e2",
            signature=_signature(data, index),
            signature_algorithm="RSA_PKCS1_V1_5",
            certificate_sha256=data["cert_sha"],
        )
    )


def test_previous_engine_states_remain_readable_and_immutable(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    env, data = legacy
    svc = service(env)
    for pid in data["pending"]:
        assert svc.get(pid).record.status is PreparationStatus.PREPARED
        assert svc.get(pid).record.policy == "icpbr-pades-rb"
    assert svc.get(data["cancelled"]).record.status is PreparationStatus.CANCELLED
    completed = svc.get(data["completed"]).record
    assert completed.status is PreparationStatus.COMPLETED
    assert completed.artifact_sha256 == data["artifact_sha256"]
    assert len(svc.read_artifact(data["completed"])) > 0  # artifacts produced before stay untouched


def test_previous_engine_v1_state_is_refused_once_generation_is_enabled(
    legacy: tuple[dict[str, str], dict[str, Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    env, data = legacy
    svc = service(env)
    before = svc.get(data["pending"][0]).record
    monkeypatch.setattr(binding_mod, "generation_enabled", _enabled)  # simulates E7b.2
    with pytest.raises(EngineError) as exc:
        _complete(svc, data, 0)
    assert exc.value.code is ErrorCode.CONFLICT
    after = svc.get(data["pending"][0]).record
    assert (after.status, after.state_version) == (before.status, before.state_version)  # no transition


def test_previous_engine_v1_state_completes_while_generation_is_disabled(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    env, data = legacy
    record = _complete(service(env), data, 1).record
    assert record.status is PreparationStatus.COMPLETED  # E6 behaviour, label without content (F-01)


def test_previous_engine_states_survive_key_rotation_and_cleanup(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    env, data = legacy
    svc = service(env)
    svc.rewrap()
    svc.cleanup()
    assert svc.get(data["pending"][0]).record.status is PreparationStatus.PREPARED
    assert svc.cancel(data["pending"][0]).status is PreparationStatus.CANCELLED
