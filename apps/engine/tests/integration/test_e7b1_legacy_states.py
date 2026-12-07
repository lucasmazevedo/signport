# SPDX-License-Identifier: AGPL-3.0-or-later
"""E7b.1: v1 preparation states produced by the PREVIOUS Engine (E6, ``3b72bcb``).

The previous Engine is extracted from Git and run in a subprocess on synthetic PKI to build a
real data directory: two pending preparations labelled ``icpbr-pades-rb`` (state v1, no policy
attribute), one completed and one cancelled. The current Engine then opens the same directory.
"""

import base64
import datetime as dt
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
from conftest import ENGINE_ROOT, REPO_ROOT, run
from support import normative
from support.engine import FakeClock, engine_env, service
from support.forge import blob_store
from support.revocation import no_network

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.persistence.repository import PreparationStatus

PREVIOUS_COMMIT = "3b72bcb6eba42176d71ef35f0cbbbf798057c336"  # P1 E6 (main before E7b.1)
pytestmark = pytest.mark.usefixtures("no_network")
_ = no_network

_SCRIPT = r"""
import asyncio, base64, json, sys
import signport_engine
from cryptography.hazmat.primitives import hashes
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

first, second, done, cancelled, crashed = prepare(), prepare(), prepare(), prepare(), prepare()
digest = base64.b64decode(done.signed_attributes_digest_b64)
sig = pki.signer.key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
completed = asyncio.run(svc.complete(done.record.preparation_id,
                                     attempt_id="01936f3c-0000-7000-8000-0000000000e1",
                                     signature=sig, signature_algorithm="RSA_PKCS1_V1_5",
                                     certificate_sha256=done.record.certificate_sha256)).record
svc.cancel(cancelled.record.preparation_id)

class Crash(BaseException):
    pass

class CrashAfterArtifact:
    def hit(self, name):
        if name == "after_artifact_write":
            raise Crash(name)

dying = open_engine(env, faults=CrashAfterArtifact())
digest = base64.b64decode(crashed.signed_attributes_digest_b64)
crash_sig = pki.signer.key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
try:
    asyncio.run(dying.complete(crashed.record.preparation_id,
                               attempt_id="01936f3c-0000-7000-8000-0000000000e4",
                               signature=crash_sig, signature_algorithm="RSA_PKCS1_V1_5",
                               certificate_sha256=crashed.record.certificate_sha256))
except Crash:
    pass
from signport_engine.validation.service import open_validation
validation, _ = open_validation(env, svc)
signed_pdf = svc.read_artifact(completed.preparation_id)
report = asyncio.run(validation.validate_pdf(signed_pdf, expected_sha256=sha256_hex(signed_pdf)))
signatures = [
    pki.signer.key.sign(base64.b64decode(view.signed_attributes_digest_b64),
                        padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    for view in (first, second)
]
print(json.dumps({
    "pending": [first.record.preparation_id, second.record.preparation_id],
    "report": report.to_p0(),
    "report_id": report.validation_id,
    "cert_sha": first.record.certificate_sha256,
    "completed": completed.preparation_id, "artifact_sha256": completed.artifact_sha256,
    "cancelled": cancelled.record.preparation_id,
    "crashed": crashed.record.preparation_id,
    "signatures": [base64.b64encode(sig).decode() for sig in signatures],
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
def previous_src(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return _previous_source(tmp_path_factory.mktemp("e7b1-previous"))


def _previous_env(src: Path) -> dict[str, str]:
    return {**os.environ, "PYTHONPATH": os.pathsep.join([str(src), str(ENGINE_ROOT / "tests")])}


@pytest.fixture(scope="module")
def legacy(
    tmp_path_factory: pytest.TempPathFactory,
    previous_src: Path,
    synthetic_normative: normative.SyntheticNormative,
) -> tuple[dict[str, str], dict[str, Any]]:
    tmp = tmp_path_factory.mktemp("e7b1-legacy")
    env = engine_env(tmp / "engine") | {
        k: v for k, v in synthetic_normative.env.items() if k.startswith("ENGINE_TRUST_BUNDLE_")
    }
    proc = subprocess.run(
        [sys.executable, "-c", _SCRIPT, json.dumps(env)],
        env=_previous_env(previous_src),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    return env, json.loads(proc.stdout.strip().splitlines()[-1])


def _complete(svc: Any, data: dict[str, Any], index: int) -> Any:
    return run(
        svc.complete(
            data["pending"][index],
            attempt_id="01936f3c-0000-7000-8000-0000000000e2",
            signature=base64.b64decode(data["signatures"][index]),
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


def test_previous_engine_report_survives_catalog_upgrade(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    from signport_engine.validation.service import open_validation

    env, data = legacy
    validation, _ = open_validation(env, service(env))
    assert validation.get(data["report_id"]).to_p0() == data["report"]


def test_previous_engine_v1_state_is_refused_with_conflict(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    """E7b.2 (D-06, R07): a v1 state labelled icpbr-pades-rb is never finished, neither as AD-RB
    nor as a generic PAdES; no transition, nothing regenerated; it stays readable and cancellable."""
    env, data = legacy
    svc = service(env)
    for index in (0, 1):
        before = svc.get(data["pending"][index]).record
        with pytest.raises(EngineError) as exc:
            _complete(svc, data, index)
        assert exc.value.code is ErrorCode.CONFLICT
        after = svc.get(data["pending"][index]).record
        assert (after.status, after.state_version) == (before.status, before.state_version)


def test_recovery_never_adopts_an_artifact_of_the_previous_engine(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    """The previous Engine died after writing a (generic) artifact while completing: recovery
    never publishes it as AD-RB; nothing is destroyed and the preparation stays completing."""
    env, data = legacy
    clock = FakeClock(dt.datetime.now(dt.UTC) + dt.timedelta(seconds=120))  # lease expired
    svc = service(env, clock=clock)
    pid = data["crashed"]
    assert svc.get(pid).record.status is PreparationStatus.COMPLETING
    assert run(svc.recover_stale()) == []
    assert svc.get(pid).record.status is PreparationStatus.COMPLETING
    assert any(b.startswith(f"artifacts/{pid}/") for b in blob_store(env).all_blobs())


def test_previous_engine_states_survive_key_rotation_and_cleanup(
    legacy: tuple[dict[str, str], dict[str, Any]],
) -> None:
    env, data = legacy
    svc = service(env)
    svc.rewrap()
    svc.cleanup()
    assert svc.get(data["pending"][0]).record.status is PreparationStatus.PREPARED
    assert svc.cancel(data["pending"][0]).status is PreparationStatus.CANCELLED


# ------------------------------------------- E7B1-R03: the previous Engine cannot bypass activation
_LONG_RUNNING = r"""
import asyncio, base64, json, sys
import signport_engine
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, utils
from signport_engine.errors import EngineError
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

pending = prepare()
print("READY", flush=True)
sys.stdin.readline()  # the current Engine opens the same data directory meanwhile
outcomes = {}
def attempt(name, call):
    try:
        call()
        outcomes[name] = "OK"
    except EngineError as exc:
        outcomes[name] = exc.code.value
    except Exception as exc:
        outcomes[name] = type(exc).__name__

digest = base64.b64decode(pending.signed_attributes_digest_b64)
sig = pki.signer.key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
attempt("prepare", prepare)
attempt("complete", lambda: asyncio.run(svc.complete(
    pending.record.preparation_id, attempt_id="01936f3c-0000-7000-8000-0000000000e3", signature=sig,
    signature_algorithm="RSA_PKCS1_V1_5", certificate_sha256=pending.record.certificate_sha256)))
attempt("cancel", lambda: svc.cancel(pending.record.preparation_id))
attempt("rewrap", lambda: svc.rewrap())
attempt("restart", lambda: open_engine(env))
print(json.dumps({"pending": pending.record.preparation_id, "outcomes": outcomes}), flush=True)
"""

_OPEN_ONLY = r"""
import json, sys
import signport_engine
from signport_engine.service import open_engine
assert "/previous/" in signport_engine.__file__, signport_engine.__file__
try:
    open_engine(json.loads(sys.argv[1]))
    print("OPENED")
except Exception as exc:
    print("REFUSED", type(exc).__name__, exc)
"""

_DECODE_V2 = r"""
import sys
import signport_engine
from signport_engine.state.model import decode_state
assert "/previous/" in signport_engine.__file__, signport_engine.__file__
state, pdf = open(sys.argv[1], "rb").read(), open(sys.argv[2], "rb").read()
try:
    decode_state(state, pdf)
    print("DECODED")
except Exception as exc:
    print("REFUSED", type(exc).__name__, exc)
"""


def _catalog_format(env: dict[str, str]) -> int:
    import contextlib
    import sqlite3

    with contextlib.closing(sqlite3.connect(Path(env["ENGINE_DATA_DIR"]) / "engine.sqlite3")) as conn:
        raw = conn.execute("SELECT value FROM engine_meta WHERE key = 'key_catalog'").fetchone()[0]
    return int(json.loads(raw)["doc"]["v"])


def test_previous_engine_running_before_activation_is_refused_after_it(
    tmp_path: Path, previous_src: Path
) -> None:
    """A previous Engine (E6) process started BEFORE the current Engine opened the data
    directory can neither prepare (it would label a generic PAdES as AD-RB), nor finish a legacy
    preparation, nor do maintenance, nor restart, once the catalog was upgraded."""
    env = engine_env(tmp_path / "engine")
    proc = subprocess.Popen(
        [sys.executable, "-c", _LONG_RUNNING, json.dumps(env)],
        env=_previous_env(previous_src),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        assert proc.stdin is not None
        assert proc.stdout.readline().strip() == "READY"
        assert _catalog_format(env) == 2
        # upgrade: schema v3 and catalog format 4 with its normative checkpoint, generation + 1,
        # in one transaction under the exclusive lock (format 3 at E7b.1)
        current = service(env)
        assert _catalog_format(env) == 4
        proc.stdin.write("go\n")
        proc.stdin.flush()
        out, err = proc.communicate(timeout=300)
    finally:
        if proc.poll() is None:
            proc.kill()
    assert proc.returncode == 0, err[-2000:]
    result = json.loads(out.strip().splitlines()[-1])
    outcomes = result["outcomes"]
    assert outcomes["prepare"] in {"INTERNAL_ERROR", "SERVICE_UNAVAILABLE"}
    assert outcomes["complete"] in {"INTERNAL_ERROR", "SERVICE_UNAVAILABLE"}
    assert outcomes["cancel"] in {"INTERNAL_ERROR", "SERVICE_UNAVAILABLE"}
    assert outcomes["rewrap"] in {"INTERNAL_ERROR", "SERVICE_UNAVAILABLE"}
    assert outcomes["restart"] == "ConfigurationError"  # schema v3 is newer than the E6 Engine's
    record = current.get(result["pending"]).record
    assert record.status is PreparationStatus.PREPARED  # nothing finished behind our back


def test_previous_engine_cannot_start_on_an_upgraded_directory(
    legacy: tuple[dict[str, str], dict[str, Any]], previous_src: Path
) -> None:
    env, _ = legacy
    service(env)  # the current Engine has opened (and upgraded) the directory
    proc = subprocess.run(
        [sys.executable, "-c", _OPEN_ONLY, json.dumps(env)],
        env=_previous_env(previous_src),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    # schema v3 (E7b.2) is newer than the E6 Engine's: refused before the catalog is even read
    assert proc.stdout.startswith("REFUSED ConfigurationError database schema is newer"), proc.stdout


def test_previous_engine_never_reads_a_v2_state(tmp_path: Path, previous_src: Path, prepare: Any) -> None:
    from signport_engine.policies.icp_brasil.binding import binding_for
    from signport_engine.policies.icp_brasil.registry import generation_entry, registry_sha256
    from signport_engine.state.model import encode_state

    policy = generation_entry("icpbr-pades-rb")
    assert policy is not None
    prepared = prepare()
    binding = binding_for(
        policy, registry_sha256=registry_sha256(), lpa_sha256="a" * 64, lpa_next_update="2027-01-01T00:00:00Z"
    )
    (tmp_path / "state").write_bytes(encode_state(prepared, binding))
    (tmp_path / "pdf").write_bytes(prepared.prepared_pdf)
    proc = subprocess.run(
        [sys.executable, "-c", _DECODE_V2, str(tmp_path / "state"), str(tmp_path / "pdf")],
        env=_previous_env(previous_src),
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.startswith("REFUSED StateIntegrityError"), proc.stdout
