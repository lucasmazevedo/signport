# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run the Engine HTTP API with uvicorn (P1 E9): ``python -m signport_engine.api``.

Server responsibilities kept here, not in the application:
- TLS termination when ``ENGINE_TLS_CERT_FILE``/``ENGINE_TLS_KEY_FILE`` are set (optional mTLS
  with ``ENGINE_TLS_CLIENT_CA_FILE``: client certificate REQUIRED, in addition to the token);
- forwarded headers (``X-Forwarded-Proto``/``-For``) honoured ONLY from the exact addresses in
  ``ENGINE_TRUSTED_PROXIES``; never from arbitrary clients (no ``*``);
- no ``Server`` header, no uvicorn access log (the application logs a sanitized line per
  request), bounded header size, bounded connection count.
Startup fails (non-zero exit) on any configuration or integrity error.

Privacy: a library may name a certificate holder inside a message or a traceback. Only the Engine's
own records are written with their content; of any other record (uvicorn's and Python warnings
included) only the logger, level and exception class are.
"""

import json
import logging
import os
import ssl
import sys
import threading

import uvicorn

from signport_engine.api.app import create_app
from signport_engine.api.config import HttpSettings


class _JsonLines(logging.Formatter):
    FIELDS = (
        "correlation_id",
        "method",
        "route",
        "status",
        "duration_ms",
        "error_code",
        "error_type",
        "schema",
    )

    def format(self, record: logging.LogRecord) -> str:
        doc: dict[str, object] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname.lower(),
        }
        if record.name == "signport_engine" or record.name.startswith("signport_engine."):
            doc["event"] = record.getMessage()
            for name in self.FIELDS:
                if hasattr(record, name):
                    doc[name] = getattr(record, name)
        else:
            # Never read the message, arguments or extras of a record the Engine did not write.
            doc["event"] = "third_party_record"
            doc["logger"] = record.name
            if record.exc_info and record.exc_info[0]:
                doc["error_type"] = record.exc_info[0].__name__
        return json.dumps(doc, separators=(",", ":"))


def _report_uncaught(kind: type[BaseException] | None) -> None:
    """A traceback printed by the interpreter would bypass the formatter: the class only."""
    logging.getLogger("signport_engine.http").error(
        "uncaught_exception", extra={"error_type": kind.__name__ if kind else "unknown"}
    )


def main() -> int:
    env = dict(os.environ)
    settings = HttpSettings.from_env(env)  # fail fast, before binding the port
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonLines())
    # Root at WARNING: only the Engine's sanitized request and lifecycle events are emitted at INFO.
    logging.basicConfig(level=logging.WARNING, handlers=[handler], force=True)
    logging.getLogger("signport_engine.http").setLevel(logging.INFO)
    logging.captureWarnings(True)  # otherwise printed to stderr outside the formatter
    sys.excepthook = lambda kind, _value, _tb: _report_uncaught(kind)
    threading.excepthook = lambda failed: _report_uncaught(failed.exc_type)
    sys.unraisablehook = lambda failed: _report_uncaught(failed.exc_type)
    config = uvicorn.Config(
        create_app(env),
        host=settings.host,
        port=settings.port,
        lifespan="on",
        proxy_headers=bool(settings.trusted_proxies),
        forwarded_allow_ips=list(settings.trusted_proxies) or None,
        server_header=False,
        date_header=True,
        access_log=False,
        log_config=None,
        # Connection bound. uvicorn has no timeout for an unfinished request head or body
        # (slowloris): production must front the Engine with a proxy enforcing header/body
        # timeouts (plan E9 §4; P8). Past the bound uvicorn answers its own plain 503.
        limit_concurrency=max(128, settings.max_concurrency * 16),
        h11_max_incomplete_event_size=16 * 1024,
        timeout_keep_alive=5,
        # E9-R2-03: bounds only the graceful wait for open HTTP requests/connections. It does NOT
        # interrupt Python threads: the lifespan end (Runtime.close) and interpreter exit still
        # wait for running workers. A hard termination deadline is the supervisor's job (SIGKILL
        # after its own grace period); persistent recovery (E4 leases, reservations, staging)
        # covers a killed process. Whole-operation deadlines and isolation are E10.
        timeout_graceful_shutdown=60,
        ssl_certfile=str(settings.tls_cert_file) if settings.tls_cert_file else None,
        ssl_keyfile=str(settings.tls_key_file) if settings.tls_key_file else None,
        ssl_ca_certs=str(settings.tls_client_ca_file) if settings.tls_client_ca_file else None,
        ssl_cert_reqs=ssl.CERT_REQUIRED if settings.tls_client_ca_file else ssl.CERT_NONE,
    )
    server = uvicorn.Server(config)
    server.run()
    return 0 if server.started else 1


if __name__ == "__main__":
    raise SystemExit(main())
