# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP API test support (P1 E9): a synthetic Engine behind the real ASGI application.

Everything is synthetic (lab PKI, synthetic normative basis, generated PDFs). The service
token is random per environment; nothing here is a real credential.
"""

import base64
import datetime as dt
import hashlib
import json
import secrets
import sys
import uuid
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
from support.asgi import AsgiClient, Response
from support.engine import engine_env, service
from support.pki import Issued, LabPki

from signport_engine.api.app import create_app
from signport_engine.api.runtime import EngineRuntime
from signport_engine.clock import Clock


@dataclass
class Api:
    client: AsgiClient
    env: dict[str, str]
    storage: Path
    token: str

    def runtime(self) -> EngineRuntime:
        """The application's runtime (tests only; via the outermost Guard)."""
        guard: Any = self.client.app
        current = guard._runtime()
        assert current is not None
        return cast(EngineRuntime, current)

    @property
    def auth(self) -> list[tuple[str, str]]:
        return [("authorization", f"Bearer {self.token}")]

    def post(self, path: str, body: object, headers: dict[str, str] | None = None) -> Response:
        raw = json.dumps(body).encode()
        hdrs = [*self.auth, ("content-type", "application/json"), ("content-length", str(len(raw)))]
        return self.client.request("POST", path, headers=[*hdrs, *(headers or {}).items()], body=raw)

    def get(self, path: str, headers: dict[str, str] | None = None) -> Response:
        return self.client.request("GET", path, headers=[*self.auth, *(headers or {}).items()])

    def delete(self, path: str, headers: dict[str, str] | None = None) -> Response:
        return self.client.request("DELETE", path, headers=[*self.auth, *(headers or {}).items()])

    def raw(self, method: str, path: str, **kw: Any) -> Response:
        return self.client.request(method, path, **kw)

    def store(self, pdf: bytes, ref: str | None = None) -> tuple[str, str]:
        """Write a document as the Hub would; returns (storage_ref, sha256)."""
        ref = ref or f"documents/{uuid.uuid4()}/original.pdf"
        path = self.storage / ref
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(pdf)
        return ref, hashlib.sha256(pdf).hexdigest()


def http_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    storage = tmp_path / "storage"
    storage.mkdir(exist_ok=True)
    env = engine_env(tmp_path / "engine")
    env.update(
        {
            "ENGINE_PROFILE": "test",
            "ENGINE_SERVICE_TOKEN": secrets.token_urlsafe(32),
            "ENGINE_STORAGE_DIR": str(storage),
        }
    )
    env.update(extra)
    # E10.2: the E9 behaviour tests run the operations in threads (inline; they inject clocks
    # and patch services in-process). Production refuses inline: production-profile tests and
    # the E10 isolation tests run real worker processes (see WORKER_COMMAND).
    if env.get("ENGINE_PROFILE") != "production":
        env.setdefault("ENGINE_ISOLATION", "inline")
    return env


# The production worker behind a test bootstrap that installs the synthetic normative basis.
WORKER_COMMAND = (sys.executable, "-I", str(Path(__file__).with_name("worker_boot.py")))


@contextmanager
def platform_gate() -> Generator[None]:
    """macOS development hosts only: production refuses to start where RLIMIT_AS is not
    enforced (Linux only). Production-profile tests simulate the Linux gate in the PARENT; the
    worker still applies only what its kernel enforces. On Linux (CI) nothing is simulated, and
    a dedicated test asserts the real refusal on other platforms."""
    if sys.platform.startswith("linux"):
        yield
        return
    from signport_engine.api import isolation

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(isolation, "address_space_limit_supported", lambda: True)
        yield


@contextmanager
def running(env: dict[str, str], clock: Clock | None = None) -> Generator[Api]:
    """Start the application on an existing environment (restart tests reuse the same env)."""
    with platform_gate():
        client = AsgiClient(create_app(env, clock=clock, worker_command=WORKER_COMMAND))
        client.start()
        try:
            yield Api(client, env, Path(env["ENGINE_STORAGE_DIR"]), env["ENGINE_SERVICE_TOKEN"])
        finally:
            client.stop()


@contextmanager
def api(
    tmp_path: Path, *, accept_lpa: bool = True, clock: Clock | None = None, **extra: str
) -> Generator[Api]:
    env = http_env(tmp_path, **extra)
    if accept_lpa:
        service(env, clock=clock)  # operator maintenance: migrate and accept the provisioned LPA
    with running(env, clock) as engine:
        yield engine


_HTTP_ERROR = "https://signport.invalid/schemas/v1/errors.schema.json#/$defs/HttpError"


def assert_http_error(response: Response, code: str) -> dict[str, Any]:
    """Body is a P0 HttpError with the registry status/retryable and a matching correlation id."""
    from conftest import PROTOCOL_ROOT
    from jsonschema import Draft202012Validator
    from support.reports import p0_registry

    body = response.json()
    validator = Draft202012Validator({"$ref": _HTTP_ERROR}, registry=p0_registry())
    assert [e.message for e in validator.iter_errors(body)] == []
    registry = json.loads((PROTOCOL_ROOT / "errors" / "registry.json").read_text())
    [entry] = [e for e in registry["errors"] if e["code"] == code and "engine" in e["surfaces"]]
    assert body["code"] == code
    assert response.status_code == entry["http_status"]
    assert body["retryable"] is entry["retryable"]
    assert response.headers["x-correlation-id"] == body["correlation_id"]
    return body


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def preparation_body(
    pki: LabPki, ref: str, sha: str, *, signer: Issued | None = None, minutes: int = 5, **changes: Any
) -> dict[str, Any]:
    who = signer or pki.signer
    expires = (dt.datetime.now(dt.UTC) + dt.timedelta(minutes=minutes)).replace(microsecond=0)
    body: dict[str, Any] = {
        "document_version_id": str(uuid.uuid4()),
        "storage_ref": ref,
        "document_sha256": sha,
        "certificate_der_b64": b64(who.der),
        "chain_der_b64": [b64(pki.intermediate.der), b64(pki.root.der)],
        "policy": "icpbr-pades-rb",
        "digest_algorithm": "SHA-256",
        "signature_algorithm": "RSA_PKCS1_V1_5",
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    body.update(changes)
    return body


def sign_digest(signer: Issued, digest_b64: str) -> str:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, utils

    digest = base64.b64decode(digest_b64)
    return b64(signer.key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256())))


def completion_body(pki: LabPki, preparation: Mapping[str, Any], **changes: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "attempt_id": str(uuid.uuid4()),
        "signature_b64": sign_digest(pki.signer, preparation["signed_attributes_digest_b64"]),
        "signature_algorithm": "RSA_PKCS1_V1_5",
        "certificate_sha256": preparation["certificate_sha256"],
    }
    body.update(changes)
    return body


_ORIGINAL_READINESS = EngineRuntime.readiness_cached


@pytest.fixture(autouse=True)
def uncached_readiness(monkeypatch: pytest.MonkeyPatch) -> None:
    """The probe is cached for 2 s; tests that observe state changes evaluate on every call.
    Imported (not defined) by the test modules so that it applies to them."""

    async def fresh(self: EngineRuntime, ttl: float = 2.0) -> object:
        return await _ORIGINAL_READINESS(self, 0.0)

    monkeypatch.setattr(EngineRuntime, "readiness_cached", fresh)
