# SPDX-License-Identifier: AGPL-3.0-or-later
"""HTTP settings of the Engine (P1 E9). Fail closed: any invalid value refuses to start.

Trust boundary: the Engine API is a private, service-to-service API (ADR-0014). The only
caller is the Hub, authenticated by ``ENGINE_SERVICE_TOKEN`` (Bearer) in every profile; TLS
never replaces it (SPEC §10, EXC-01). Profiles:

- ``development`` / ``test``: plain HTTP allowed (isolated network or ephemeral tests only).
- ``production`` (the default when ``ENGINE_PROFILE`` is unset): every request must arrive over
  HTTPS as reported by the ASGI server; startup is refused unless the Engine terminates TLS
  itself (``ENGINE_TLS_CERT_FILE`` + ``ENGINE_TLS_KEY_FILE``) or explicitly names the trusted
  reverse proxies whose ``X-Forwarded-Proto`` may be honoured (``ENGINE_TRUSTED_PROXIES``, exact
  IP addresses, never a wildcard). An ``https://`` URL in configuration is never taken as proof
  of the transport. ``ENGINE_BASE_URL``, when present in the Engine environment, must be https.
"""

import ipaddress
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from signport_engine.errors import ConfigurationError

PROFILES = ("development", "test", "production")
_TOKEN = re.compile(r"^[A-Za-z0-9._~+/=-]{32,512}$")  # RFC 6750 b64token, at least 32 characters
KIB = 1024


def _int(env: Mapping[str, str], name: str, default: int, low: int, high: int) -> int:
    raw = env.get(name)
    if raw is None:
        return default
    if not re.fullmatch(r"[0-9]{1,9}", raw):
        raise ConfigurationError(f"{name} must be a non-negative integer")
    value = int(raw)
    if not low <= value <= high:
        raise ConfigurationError(f"{name} must be between {low} and {high}")
    return value


def _file(env: Mapping[str, str], name: str) -> Path | None:
    raw = env.get(name)
    if raw is None:
        return None
    path = Path(raw)
    if not path.is_absolute() or not path.is_file():
        raise ConfigurationError(f"{name} must be an absolute path to an existing file")
    return path


def _directory(env: Mapping[str, str], name: str) -> Path:
    raw = env.get(name)
    if not raw or not Path(raw).is_absolute():
        raise ConfigurationError(f"{name} must be an absolute path")
    path = Path(raw)
    if not path.is_dir():
        raise ConfigurationError(f"{name} must be an existing directory")
    return path


def _proxies(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    out: list[str] = []
    for item in raw.split(","):
        value = item.strip()
        try:
            out.append(str(ipaddress.ip_address(value)))
        except ValueError:
            raise ConfigurationError("ENGINE_TRUSTED_PROXIES must list exact IP addresses") from None
    return tuple(out)


def default_protocol_dir() -> Path | None:
    """``packages/protocol`` of the source checkout (development and tests). Images set
    ``ENGINE_PROTOCOL_DIR`` to the copy taken from the same canonical source at build time."""
    for parent in Path(__file__).resolve().parents:
        candidate = parent / "packages" / "protocol"
        if (candidate / "schemas" / "v1" / "engine" / "api.schema.json").is_file():
            return candidate
    return None


@dataclass(frozen=True, slots=True)
class HttpSettings:
    profile: str
    service_token: str = field(repr=False)
    storage_dir: Path
    protocol_dir: Path
    tls_cert_file: Path | None = None
    tls_key_file: Path | None = None
    tls_client_ca_file: Path | None = None  # optional mTLS (in addition to the token)
    trusted_proxies: tuple[str, ...] = ()
    host: str = "127.0.0.1"
    port: int = 8080
    max_body_bytes: int = 512 * KIB
    max_concurrency: int = 4
    max_queue: int = 16  # requests waiting for a slot (beyond: SERVICE_UNAVAILABLE at once)
    queue_timeout_seconds: float = 2.0

    @property
    def requires_https(self) -> bool:
        return self.profile == "production"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "HttpSettings":
        profile = env.get("ENGINE_PROFILE", "production")
        if profile not in PROFILES:
            raise ConfigurationError("ENGINE_PROFILE must be development, test or production")
        token = env.get("ENGINE_SERVICE_TOKEN")
        if token is None or not _TOKEN.fullmatch(token):
            # every profile: TLS never replaces service authentication; no default token exists
            raise ConfigurationError("ENGINE_SERVICE_TOKEN must be set (at least 32 token characters)")
        storage_dir = _directory(env, "ENGINE_STORAGE_DIR")
        data_dir = env.get("ENGINE_DATA_DIR")
        if data_dir:
            shared, private = Path(os.path.realpath(storage_dir)), Path(os.path.realpath(data_dir))
            if shared == private or private in shared.parents or shared in private.parents:
                # no nesting either way: the private store must never be reachable as a storage_ref
                raise ConfigurationError("ENGINE_STORAGE_DIR and ENGINE_DATA_DIR must be disjoint")
        raw_protocol = env.get("ENGINE_PROTOCOL_DIR")
        protocol_dir = Path(raw_protocol) if raw_protocol else default_protocol_dir()
        if protocol_dir is None or not protocol_dir.is_absolute() or not protocol_dir.is_dir():
            raise ConfigurationError("ENGINE_PROTOCOL_DIR must point to the P0 contracts (packages/protocol)")
        cert, key = _file(env, "ENGINE_TLS_CERT_FILE"), _file(env, "ENGINE_TLS_KEY_FILE")
        if (cert is None) != (key is None):
            raise ConfigurationError("ENGINE_TLS_CERT_FILE and ENGINE_TLS_KEY_FILE go together")
        client_ca = _file(env, "ENGINE_TLS_CLIENT_CA_FILE")
        if client_ca is not None and cert is None:
            raise ConfigurationError("ENGINE_TLS_CLIENT_CA_FILE (mTLS) needs ENGINE_TLS_CERT_FILE")
        proxies = _proxies(env.get("ENGINE_TRUSTED_PROXIES"))
        base_url = env.get("ENGINE_BASE_URL")
        if profile == "production":
            if cert is None and not proxies:
                raise ConfigurationError(
                    "production requires TLS: ENGINE_TLS_CERT_FILE/ENGINE_TLS_KEY_FILE or "
                    "ENGINE_TRUSTED_PROXIES naming the TLS-terminating proxy"
                )
            if base_url is not None and not base_url.startswith("https://"):
                raise ConfigurationError("production refuses an http:// ENGINE_BASE_URL (EXC-01)")
        host = env.get("ENGINE_HTTP_HOST", "127.0.0.1")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise ConfigurationError("ENGINE_HTTP_HOST must be an IP address") from None
        return cls(
            profile=profile,
            service_token=token,
            storage_dir=storage_dir,
            protocol_dir=protocol_dir,
            tls_cert_file=cert,
            tls_key_file=key,
            tls_client_ca_file=client_ca,
            trusted_proxies=proxies,
            host=host,
            port=_int(env, "ENGINE_HTTP_PORT", 8080, 1, 65535),
            max_body_bytes=_int(env, "ENGINE_HTTP_MAX_BODY_BYTES", 512 * KIB, 64 * KIB, 4096 * KIB),
            max_concurrency=_int(env, "ENGINE_HTTP_MAX_CONCURRENCY", 4, 1, 64),
            max_queue=_int(env, "ENGINE_HTTP_MAX_QUEUE", 16, 0, 1024),
            queue_timeout_seconds=_int(env, "ENGINE_HTTP_QUEUE_TIMEOUT_MS", 2000, 0, 60_000) / 1000,
        )
