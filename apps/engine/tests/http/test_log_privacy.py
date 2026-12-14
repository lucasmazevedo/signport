# SPDX-License-Identifier: AGPL-3.0-or-later
"""O-7: the server process never writes the content of a record the Engine did not write. pyHanko
names the certificate holder inside its message; uvicorn receives lifespan failures as traceback
text. Every canary here is synthetic; the server is the real ``main()`` in a separate process."""

import base64
import datetime as dt
import hashlib
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.x509.oid import NameOID
from support.api_boot import CANARY
from support.engine import service
from support.http import http_env
from support.pdfs import synthetic_pdf

TESTS = Path(__file__).resolve().parents[1]
# The supervisor side, in its own process so that the inherited stderr can be captured whole.
PARENT = f"""
import asyncio, json, sys
sys.path.insert(0, {str(TESTS)!r})
from support import normative
from support.http import WORKER_COMMAND, platform_gate
from signport_engine.api.runtime import EngineRuntime
env = json.loads(sys.argv[1])
normative.install_from_env(env)
with platform_gate():
    runtime = EngineRuntime(env, worker_command=WORKER_COMMAND)
    try:
        print(json.dumps(asyncio.run(runtime.execute("test-diagnostics", {{}}))))
    finally:
        runtime.close()
"""
BOOT = str(Path(__file__).resolve().parents[1] / "support" / "api_boot.py")
CANARIES = ("CANARYHOLDER", "99999999999", "CANARYISSUER", "Traceback")


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _server(env: dict[str, str], log: Path, hook: str = "") -> subprocess.Popen[bytes]:
    with log.open("wb") as sink:
        return subprocess.Popen(
            [sys.executable, "-I", BOOT],
            env={**env, "SIGNPORT_TEST_LOG_HOOK": hook},
            stdout=sink,
            stderr=sink,
        )


def _call(env: dict[str, str], path: str, body: object | None) -> tuple[int, dict[str, Any]]:
    request = urllib.request.Request(
        f"http://127.0.0.1:{env['ENGINE_HTTP_PORT']}{path}",
        data=None if body is None else json.dumps(body).encode(),
        headers={
            "Authorization": f"Bearer {env['ENGINE_SERVICE_TOKEN']}",
            "Content-Type": "application/json",
            "Idempotency-Key": str(uuid.uuid4()),
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310 - loopback
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)


def _ready(env: dict[str, str], process: subprocess.Popen[bytes], log: Path) -> None:
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        assert process.poll() is None, log.read_text()
        try:
            _call(env, "/v1/capabilities", None)
            return
        except urllib.error.URLError:
            time.sleep(0.1)
    raise AssertionError(log.read_text())


def _events(log: Path) -> list[dict[str, object]]:
    written = log.read_text()
    for canary in CANARIES:
        assert canary not in written
    return [json.loads(line) for line in written.splitlines()]  # every line is a controlled event


def _environment(tmp_path: Path) -> dict[str, str]:
    env = http_env(tmp_path, ENGINE_HTTP_PORT=str(_free_port()))
    service(env)  # operator maintenance: migrate and accept the provisioned LPA
    return env


def _canary_certificate() -> tuple[rsa.RSAPrivateKey, bytes]:
    def named(value: str) -> x509.Name:
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value)])

    authority = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = dt.datetime.now(dt.UTC)
    usage = x509.KeyUsage(True, True, False, False, False, False, False, False, False)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(named(CANARY))
        .issuer_name(named("CANARYISSUER"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(hours=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(usage, critical=True)
        .sign(authority, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    return key, certificate


def _sign_and_validate(env: dict[str, str], pdf: bytes) -> list[dict[str, Any]]:
    """A signature by a holder whose issuer is unknown, then its validation: the path cannot be
    built, and pyHanko says so naming the holder."""
    key, certificate = _canary_certificate()
    expires = dt.datetime.now(dt.UTC) + dt.timedelta(minutes=5)
    status, created = _call(
        env,
        "/v1/pdf/preparations",
        {
            "document_version_id": str(uuid.uuid4()),
            "storage_ref": "originals/canary.pdf",
            "document_sha256": hashlib.sha256(pdf).hexdigest(),
            "certificate_der_b64": base64.b64encode(certificate).decode(),
            "chain_der_b64": [],
            "policy": "icpbr-pades-rb",
            "digest_algorithm": "SHA-256",
            "signature_algorithm": "RSA_PKCS1_V1_5",
            "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
    )
    assert status == 201, created
    digest = base64.b64decode(created["signed_attributes_digest_b64"])
    signature = key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
    status, done = _call(
        env,
        f"/v1/pdf/preparations/{created['preparation_id']}/complete",
        {
            "attempt_id": str(uuid.uuid4()),
            "signature_b64": base64.b64encode(signature).decode(),
            "signature_algorithm": "RSA_PKCS1_V1_5",
            "certificate_sha256": created["certificate_sha256"],
        },
    )
    assert status == 200, done
    status, accepted = _call(
        env,
        "/v1/pdf/validations",
        {
            "artifact_ref": done["artifact"]["artifact_ref"],
            "expected_sha256": done["artifact"]["sha256"],
            "expected_certificate_sha256": created["certificate_sha256"],
        },
    )
    assert status == 202, accepted
    path = f"/v1/pdf/validations/{accepted['validation_id']}"
    deadline = time.monotonic() + 60
    while (report := _call(env, path, None)[1])["status"] == "pending":
        assert time.monotonic() < deadline
        time.sleep(0.2)
    assert report["status"] == "completed", report
    return report["signatures"]


@pytest.mark.parametrize("isolation", ["inline", "process"])
def test_a_library_that_names_the_holder_is_recorded_without_its_content(
    tmp_path: Path, isolation: str
) -> None:
    env = _environment(tmp_path)
    env["ENGINE_ISOLATION"] = isolation
    log = tmp_path / "server.log"
    pdf = synthetic_pdf()
    original = Path(env["ENGINE_STORAGE_DIR"]) / "originals" / "canary.pdf"
    original.parent.mkdir(parents=True)
    original.write_bytes(pdf)
    witness = tmp_path / "witness.log"
    env["SIGNPORT_TEST_WITNESS"] = str(witness)
    process = _server(env, log)
    try:
        _ready(env, process, log)
        signatures = _sign_and_validate(env, pdf)
    finally:
        process.terminate()
        process.wait(60)
    events = _events(log)
    # The same decision in both modes: an unknown issuer is never a trusted chain.
    assert [s["checks"]["chain"] for s in signatures] == [
        {"status": "indeterminate", "code": "CHAIN_NOT_FOUND"}
    ]
    if isolation == "inline":
        # Positive control: the library did name the holder, so the absence above means something.
        # (The worker does not even create that record: the worker test proves its emission paths.)
        assert "CANARYHOLDER" in witness.read_text()
        assert any(
            e["event"] == "third_party_record" and str(e["logger"]).startswith("pyhanko") for e in events
        ), events
    assert any(e["event"] == "runtime_initialized" for e in events)
    assert any(e["event"] == "request" for e in events)


def test_warnings_and_lookalike_loggers_are_withheld(tmp_path: Path) -> None:
    env = _environment(tmp_path)
    log = tmp_path / "server.log"
    process = _server(env, log, "noisy")
    try:
        _ready(env, process, log)
    finally:
        process.terminate()
        process.wait(60)
    withheld = [e for e in _events(log) if e["event"] == "third_party_record"]
    assert {e["logger"] for e in withheld} >= {"py.warnings", "signport_engine_lookalike"}
    assert all(set(e) <= {"ts", "level", "event", "logger", "error_type"} for e in withheld)


def test_a_startup_failure_keeps_its_class_and_loses_its_text(tmp_path: Path) -> None:
    env = _environment(tmp_path)
    log = tmp_path / "server.log"
    assert _server(env, log, "startup").wait(60) != 0
    events = _events(log)
    failed = [e for e in events if e["event"] == "startup_failed"]
    assert [e["error_type"] for e in failed] == ["ValueError"]
    assert any(e.get("logger") == "uvicorn.error" for e in events)


def test_uncaught_exceptions_are_reported_by_class_only(tmp_path: Path) -> None:
    env = _environment(tmp_path)
    log = tmp_path / "server.log"
    assert _server(env, log, "crash").wait(60) != 0
    failed = [e for e in _events(log) if e["event"] == "uncaught_exception"]
    assert [e["error_type"] for e in failed] == ["ValueError", "KeyError", "ValueError"]


def test_the_isolated_worker_withholds_every_library_text(tmp_path: Path) -> None:
    """The real worker process, started by the real supervisor, on its inherited stderr."""
    script = tmp_path / "parent.py"
    script.write_text(PARENT)
    env = _environment(tmp_path)
    env.update(
        ENGINE_ISOLATION="process",
        SIGNPORT_TEST_WORKER_OPS="1",
        SIGNPORT_TEST_INIT_WARNING="1",
    )
    ran = subprocess.run(
        [sys.executable, "-I", str(script), json.dumps(env)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert ran.returncode == 0, ran.stderr
    assert json.loads(ran.stdout) == {"emitted": True}  # the IPC is untouched
    for canary in (*CANARIES, "Logging error"):
        assert canary not in ran.stderr
    events = [json.loads(line) for line in ran.stderr.splitlines() if line.startswith("{")]
    other = [line for line in ran.stderr.splitlines() if not line.startswith("{")]
    assert other == ["worker failure: LookupError", "worker failure: KeyError"]
    seen = [(e["event"], e.get("logger"), e.get("error_type")) for e in events]
    assert ("third_party_record", "pyhanko.canary", "RuntimeError") in seen
    assert ("third_party_record", "py.warnings", None) in seen
    assert ("engine_event_written", None, None) in seen
    # the initialization warning of the startup probe and of the job's worker, then the job's own
    assert sum(1 for e in events if e.get("logger") == "py.warnings") == 3
