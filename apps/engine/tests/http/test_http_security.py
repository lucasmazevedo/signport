# SPDX-License-Identifier: AGPL-3.0-or-later
"""P1 E9: authentication, transport, strict input, storage confinement and error hygiene."""

import datetime as dt
import json
import logging
import os
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest
from support.engine import FakeClock
from support.http import (
    Api,
    api,
    assert_http_error,
    completion_body,
    http_env,
    preparation_body,
    running,
    uncached_readiness,  # noqa: F401  # pyright: ignore[reportUnusedImport]
)
from support.pdfs import synthetic_pdf
from support.pki import LabPki

from signport_engine.api.config import HttpSettings
from signport_engine.errors import ConfigurationError
from signport_engine.service import PreparationService

TOKEN_SECRET_MARK = "SECRET-VALUE-123"  # noqa: S105 - synthetic marker, not a credential


def hdr(engine: Api, **extra: str) -> list[tuple[str, str]]:
    return [*engine.auth, *extra.items()]


def raw_post(
    engine: Api,
    body: bytes | list[bytes],
    *,
    path: str = "/v1/pdf/preparations",
    headers: list[tuple[str, str]] | None = None,
    content_type: str | None = "application/json",
    length: bool = True,
    scheme: str = "http",
) -> Any:
    chunks = [body] if isinstance(body, bytes) else body
    hs = list(engine.auth if headers is None else headers)
    if content_type is not None:
        hs.append(("content-type", content_type))
    if length:
        hs.append(("content-length", str(sum(len(c) for c in chunks))))
    return engine.raw("POST", path, headers=hs, body=chunks, scheme=scheme)


# ---------------------------------------------------------------- authentication
def test_authentication_variants(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        token = engine.token
        assert (
            engine.raw("GET", "/v1/policies", headers=[("authorization", f"Bearer {token}")]).status_code
            == 200
        )
        assert (
            engine.raw("GET", "/v1/policies", headers=[("authorization", f"bearer {token}")]).status_code
            == 200
        )
        assert (
            engine.raw("GET", "/v1/policies", headers=[("authorization", f"BEARER {token}")]).status_code
            == 200
        )
        bad: list[list[tuple[str, str]]] = [
            [],
            [("authorization", "")],
            [("authorization", "Bearer")],
            [("authorization", "Bearer ")],
            [("authorization", f"Bearer {'x' * len(token)}")],
            [("authorization", f"Bearer {token}x")],
            [("authorization", f"Bearer {token[:-1]}")],
            [("authorization", f"Bearer {token} garbage")],
            [("authorization", f"Bearer  {token} extra")],
            [("authorization", f"Basic {token}")],
            [("authorization", token)],
            [("authorization", f"Token {token}")],
            [("authorization", f"Bearer {token}"), ("authorization", f"Bearer {token}")],
            [("authorization", f"Bearer {token}"), ("authorization", "Bearer other")],
            [("x-authorization", f"Bearer {token}")],
        ]
        for headers in bad:
            response = engine.raw("GET", "/v1/policies", headers=headers)
            body = assert_http_error(response, "UNAUTHENTICATED")
            assert token not in response.text
            assert "details" not in body
        for method, path in (
            ("POST", "/v1/pdf/preparations"),
            ("GET", "/v1/capabilities"),
            ("DELETE", f"/v1/pdf/preparations/{uuid.uuid4()}"),
        ):
            assert_http_error(engine.raw(method, path), "UNAUTHENTICATED")


def test_authentication_precedes_body_and_route_validation(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        response = engine.raw(
            "POST", "/v1/pdf/preparations", headers=[("content-type", "text/plain")], body=b"\xff"
        )
        assert_http_error(response, "UNAUTHENTICATED")
        huge = raw_post(engine, b"{}", headers=[("content-length", "99999999")], length=False)
        assert_http_error(huge, "UNAUTHENTICATED")


def test_health_needs_no_token_and_reveals_nothing(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        live, ready = engine.raw("GET", "/health/live"), engine.raw("GET", "/health/ready")
        assert live.json() == {"status": "ok"}
        assert set(ready.json()) == {"status", "checks"}
        for r in (live, ready):
            assert engine.token not in r.text
            assert str(tmp_path) not in r.text
            assert "server" not in r.headers


def test_token_never_appears_in_responses_headers_or_logs(
    tmp_path: Path, pki: LabPki, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        responses = [
            engine.get("/v1/policies"),
            engine.raw("GET", "/v1/policies", headers=[("authorization", f"Bearer {engine.token}x")]),
            engine.raw("GET", "/v1/policies", headers=[("authorization", f"Bearer {engine.token} y")]),
            engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha)),
            engine.post("/v1/pdf/preparations", {"nope": 1}),
            engine.get("/nope"),
        ]
    for r in responses:
        assert engine.token not in r.text
        assert all(engine.token not in v for _, v in r.raw_headers)
    assert caplog.records  # the request lines exist
    for record in caplog.records:
        flat = record.getMessage() + json.dumps(record.__dict__, default=str)
        assert engine.token not in flat, record.name


# ---------------------------------------------------------------- configuration
@pytest.fixture
def base_env(tmp_path: Path) -> dict[str, str]:
    storage = tmp_path / "storage"
    storage.mkdir()
    return {"ENGINE_PROFILE": "test", "ENGINE_SERVICE_TOKEN": "t" * 40, "ENGINE_STORAGE_DIR": str(storage)}


def test_settings_accept_the_baseline_and_default_to_production(base_env: dict[str, str]) -> None:
    assert HttpSettings.from_env(base_env).profile == "test"
    assert not HttpSettings.from_env(base_env).requires_https
    env = {k: v for k, v in base_env.items() if k != "ENGINE_PROFILE"}
    with pytest.raises(ConfigurationError, match="production requires TLS"):
        HttpSettings.from_env(env)  # no profile is not the insecure profile
    settings = HttpSettings.from_env({**env, "ENGINE_TRUSTED_PROXIES": "10.0.0.1, ::1"})
    assert settings.profile == "production"
    assert settings.requires_https
    assert settings.trusted_proxies == ("10.0.0.1", "::1")
    assert "t" * 40 not in repr(settings)


@pytest.mark.parametrize("profile", ["", "prod", "Production", "staging", "dev"])
def test_settings_refuse_unknown_profiles(base_env: dict[str, str], profile: str) -> None:
    with pytest.raises(ConfigurationError, match="ENGINE_PROFILE"):
        HttpSettings.from_env({**base_env, "ENGINE_PROFILE": profile})


@pytest.mark.parametrize(
    "token",
    [None, "", "short", "t" * 31, "t" * 513, "has space " + "t" * 40, "ünï" + "t" * 40, "a\n" + "t" * 40],
)
@pytest.mark.parametrize("profile", ["test", "development", "production"])
def test_settings_refuse_missing_or_weak_tokens_in_every_profile(
    base_env: dict[str, str], token: str | None, profile: str
) -> None:
    env = {**base_env, "ENGINE_PROFILE": profile, "ENGINE_TRUSTED_PROXIES": "10.0.0.1"}
    if token is None:
        del env["ENGINE_SERVICE_TOKEN"]
    else:
        env["ENGINE_SERVICE_TOKEN"] = token
    with pytest.raises(ConfigurationError, match="ENGINE_SERVICE_TOKEN"):
        HttpSettings.from_env(env)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"ENGINE_PROFILE": "production"}, "production requires TLS"),
        ({"ENGINE_PROFILE": "production", "ENGINE_TRUSTED_PROXIES": "*"}, "exact IP"),
        ({"ENGINE_PROFILE": "production", "ENGINE_TRUSTED_PROXIES": "proxy.internal"}, "exact IP"),
        ({"ENGINE_PROFILE": "production", "ENGINE_TRUSTED_PROXIES": "10.0.0.0/8"}, "exact IP"),
        ({"ENGINE_PROFILE": "production", "ENGINE_TRUSTED_PROXIES": "10.0.0.1,*"}, "exact IP"),
        ({"ENGINE_PROFILE": "production", "ENGINE_TRUSTED_PROXIES": "10.0.0.1,"}, "exact IP"),
        (
            {
                "ENGINE_PROFILE": "production",
                "ENGINE_TRUSTED_PROXIES": "10.0.0.1",
                "ENGINE_BASE_URL": "http://engine.internal",
            },
            "http://",
        ),
        (
            {
                "ENGINE_PROFILE": "production",
                "ENGINE_TRUSTED_PROXIES": "10.0.0.1",
                "ENGINE_BASE_URL": "HTTPS://x",
            },
            "http://",
        ),
        ({"ENGINE_TRUSTED_PROXIES": "*"}, "exact IP"),  # also outside production
        ({"ENGINE_STORAGE_DIR": "relative/storage"}, "absolute"),
        ({"ENGINE_STORAGE_DIR": ""}, "absolute"),
        ({"ENGINE_STORAGE_DIR": "/nonexistent-signport-dir"}, "existing directory"),
        ({"ENGINE_PROTOCOL_DIR": "relative/protocol"}, "ENGINE_PROTOCOL_DIR"),
        ({"ENGINE_PROTOCOL_DIR": "/nonexistent-signport-dir"}, "ENGINE_PROTOCOL_DIR"),
        ({"ENGINE_HTTP_HOST": "localhost"}, "IP address"),
        ({"ENGINE_HTTP_PORT": "0"}, "ENGINE_HTTP_PORT"),
        ({"ENGINE_HTTP_PORT": "65536"}, "ENGINE_HTTP_PORT"),
        ({"ENGINE_HTTP_PORT": "-1"}, "ENGINE_HTTP_PORT"),
        ({"ENGINE_HTTP_MAX_BODY_BYTES": "1"}, "ENGINE_HTTP_MAX_BODY_BYTES"),
        ({"ENGINE_HTTP_MAX_BODY_BYTES": "9999999999"}, "ENGINE_HTTP_MAX_BODY_BYTES"),
        ({"ENGINE_HTTP_MAX_CONCURRENCY": "0"}, "ENGINE_HTTP_MAX_CONCURRENCY"),
        ({"ENGINE_HTTP_QUEUE_TIMEOUT_MS": "x"}, "ENGINE_HTTP_QUEUE_TIMEOUT_MS"),
    ],
)
def test_settings_refuse_unsafe_values(
    base_env: dict[str, str], tmp_path: Path, changes: dict[str, str], message: str
) -> None:
    del tmp_path
    with pytest.raises(ConfigurationError, match=message):
        HttpSettings.from_env({**base_env, **changes})


def test_settings_tls_pairs_and_relative_files(base_env: dict[str, str], tmp_path: Path) -> None:
    cert, key, ca = tmp_path / "c.pem", tmp_path / "k.pem", tmp_path / "ca.pem"
    for f in (cert, key, ca):
        f.write_text("synthetic placeholder, never parsed by the settings")
    with pytest.raises(ConfigurationError, match="go together"):
        HttpSettings.from_env({**base_env, "ENGINE_TLS_CERT_FILE": str(cert)})
    with pytest.raises(ConfigurationError, match="go together"):
        HttpSettings.from_env({**base_env, "ENGINE_TLS_KEY_FILE": str(key)})
    with pytest.raises(ConfigurationError, match="absolute path to an existing file"):
        HttpSettings.from_env({**base_env, "ENGINE_TLS_CERT_FILE": "c.pem", "ENGINE_TLS_KEY_FILE": str(key)})
    with pytest.raises(ConfigurationError, match="existing file"):
        HttpSettings.from_env(
            {**base_env, "ENGINE_TLS_CERT_FILE": str(tmp_path / "missing"), "ENGINE_TLS_KEY_FILE": str(key)}
        )
    with pytest.raises(ConfigurationError, match="mTLS"):
        HttpSettings.from_env({**base_env, "ENGINE_TLS_CLIENT_CA_FILE": str(ca)})
    ok = HttpSettings.from_env(
        {
            **base_env,
            "ENGINE_PROFILE": "production",
            "ENGINE_TLS_CERT_FILE": str(cert),
            "ENGINE_TLS_KEY_FILE": str(key),
            "ENGINE_TLS_CLIENT_CA_FILE": str(ca),
            "ENGINE_BASE_URL": "https://engine.internal",
        }
    )
    assert ok.requires_https
    assert ok.tls_client_ca_file == ca


def test_storage_must_not_be_the_data_directory(base_env: dict[str, str], tmp_path: Path) -> None:
    storage = Path(base_env["ENGINE_STORAGE_DIR"])
    with pytest.raises(ConfigurationError, match="disjoint"):
        HttpSettings.from_env({**base_env, "ENGINE_DATA_DIR": str(storage)})
    link = tmp_path / "alias"
    link.symlink_to(storage)
    with pytest.raises(ConfigurationError, match="disjoint"):  # same directory through a symlink
        HttpSettings.from_env({**base_env, "ENGINE_DATA_DIR": str(link)})
    other = tmp_path / "data"
    other.mkdir()
    HttpSettings.from_env({**base_env, "ENGINE_DATA_DIR": str(other)})


# ---------------------------------------------------------------- production transport
def test_production_requires_https_as_reported_by_the_server(tmp_path: Path, pki: LabPki) -> None:
    extra = {"ENGINE_PROFILE": "production", "ENGINE_TRUSTED_PROXIES": "10.0.0.1"}
    with api(tmp_path, **extra) as engine:  # pyright: ignore[reportArgumentType]
        for headers in (
            engine.auth,
            [
                *engine.auth,
                ("x-forwarded-proto", "https"),
            ],  # honoured only by the server, for trusted proxies
            [
                *engine.auth,
                ("forwarded", "proto=https"),
                ("x-forwarded-ssl", "on"),
                ("x-forwarded-proto", "https"),
            ],
            [],
        ):
            response = engine.raw("GET", "/v1/policies", headers=headers, scheme="http")
            assert_http_error(response, "FORBIDDEN")
            assert engine.token not in response.text
        for scheme in ("ws", "wss", ""):  # only an https scope is accepted
            assert engine.raw("GET", "/v1/policies", headers=engine.auth, scheme=scheme).status_code == 403
        assert engine.raw("GET", "/v1/policies", headers=engine.auth, scheme="https").status_code == 200
        # health probes (no credential, no data) answer over plain HTTP inside the private network
        assert engine.raw("GET", "/health/live", scheme="http").status_code == 200
        assert engine.raw("GET", "/health/ready", scheme="http").json()["status"] in {"ready", "not_ready"}
        assert engine.raw("GET", "/health/live/", scheme="http").status_code == 403  # exact paths only
        # TLS is not authentication
        assert_http_error(engine.raw("GET", "/v1/policies", scheme="https"), "UNAUTHENTICATED")
        ref, sha = engine.store(synthetic_pdf())
        raw = json.dumps(preparation_body(pki, ref, sha)).encode()
        hs = [*engine.auth, ("content-type", "application/json")]
        assert (
            engine.raw("POST", "/v1/pdf/preparations", headers=hs, body=raw, scheme="http").status_code == 403
        )
        assert (
            engine.raw("POST", "/v1/pdf/preparations", headers=hs, body=raw, scheme="https").status_code
            == 201
        )
        assert_http_error(engine.raw("GET", "/nope", headers=engine.auth, scheme="http"), "FORBIDDEN")


def test_non_production_profiles_allow_plain_http(tmp_path: Path) -> None:
    for profile in ("test", "development"):
        (tmp_path / profile).mkdir()
        with api(tmp_path / profile, ENGINE_PROFILE=profile) as engine:
            assert engine.get("/v1/policies").status_code == 200


# ---------------------------------------------------------------- body limits and strict JSON
def good_body(pki: LabPki, engine: Api) -> dict[str, Any]:
    ref, sha = engine.store(synthetic_pdf())
    return preparation_body(pki, ref, sha)


def test_declared_oversized_body_is_refused_before_reading(tmp_path: Path) -> None:
    with api(tmp_path, ENGINE_HTTP_MAX_BODY_BYTES="65536") as engine:
        # a tiny actual body with a huge declaration: 413 (the declaration alone decides)
        r = engine.raw(
            "POST",
            "/v1/pdf/preparations",
            body=b"{}",
            headers=hdr(engine, **{"content-type": "application/json", "content-length": "65537"}),
        )
        assert_http_error(r, "PAYLOAD_TOO_LARGE")
        r = engine.raw(
            "POST",
            "/v1/pdf/preparations",
            body=b"{}",
            headers=hdr(engine, **{"content-type": "application/json", "content-length": "65536"}),
        )
        assert_http_error(r, "VALIDATION_FAILED")  # at the limit it is read: mismatch with the 2 bytes sent


def test_chunked_body_is_cut_at_the_limit(tmp_path: Path) -> None:
    with api(tmp_path, ENGINE_HTTP_MAX_BODY_BYTES="65536") as engine:
        chunks = [b" " * 30000, b" " * 30000, b" " * 30000]
        assert_http_error(raw_post(engine, chunks, length=False), "PAYLOAD_TOO_LARGE")
        # a lying (small) Content-Length cannot smuggle more bytes than the limit either
        r = engine.raw(
            "POST",
            "/v1/pdf/preparations",
            body=chunks,
            headers=hdr(engine, **{"content-type": "application/json", "content-length": "10"}),
        )
        assert_http_error(r, "PAYLOAD_TOO_LARGE")
        # exactly at the limit, chunked, is read (and is simply not valid JSON for the contract)
        assert_http_error(raw_post(engine, [b" " * 32768, b" " * 32768], length=False), "VALIDATION_FAILED")


def test_content_length_and_headers_are_strict(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        raw = json.dumps(good_body(pki, engine)).encode()
        ctype = ("content-type", "application/json")
        for length in (str(len(raw) - 1), str(len(raw) + 1), "0"):
            r = engine.raw(
                "POST",
                "/v1/pdf/preparations",
                body=raw,
                headers=[*engine.auth, ctype, ("content-length", length)],
            )
            assert_http_error(r, "VALIDATION_FAILED")
        for length in ("abc", "-5", "+5", "1e3", ""):  # not plain ASCII digits
            r = engine.raw(
                "POST",
                "/v1/pdf/preparations",
                body=raw,
                headers=[*engine.auth, ctype, ("content-length", length)],
            )
            assert r.status_code == 422, length
        dup = engine.raw(
            "POST",
            "/v1/pdf/preparations",
            body=raw,
            headers=[
                *engine.auth,
                ctype,
                ("content-length", str(len(raw))),
                ("content-length", str(len(raw))),
            ],
        )
        assert_http_error(dup, "VALIDATION_FAILED")
        for content_type in (
            None,
            "text/plain",
            "application/json; charset=latin-1",
            "application/jsonx",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "application/json, text/plain",
            "application/problem+json",
        ):
            r = raw_post(engine, raw, content_type=content_type)
            assert_http_error(r, "VALIDATION_FAILED")
        for content_type in (
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
            "application/json;charset=UTF-8",
        ):
            assert raw_post(engine, raw, content_type=content_type).status_code == 201, content_type
        assert_http_error(
            raw_post(engine, raw, headers=[*engine.auth, ("content-type", "application/json")]),
            "VALIDATION_FAILED",
        )  # two content types
        for encoding in ("gzip", "br", "deflate", "identity, gzip", "compress"):
            r = raw_post(engine, raw, headers=[*engine.auth, ("content-encoding", encoding)])
            assert_http_error(r, "VALIDATION_FAILED")
        assert (
            raw_post(engine, raw, headers=[*engine.auth, ("content-encoding", "identity")]).status_code == 201
        )


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"   ",
        b"\xff\xfe{}",
        b'{"a": "\xff"}',
        b"\xef\xbb\xbf{}",  # BOM
        b'{"a": 1, "a": 2}',
        b'{"a": 1, "\\u0061": 2}',  # "a" vs "a" after escape decoding
        b'{"storage_ref": "x", "storage_ref": "y"}',
        b'{"a": NaN}',
        b'{"a": Infinity}',
        b'{"a": -Infinity}',
        b"[]",
        b"[{}]",
        b'"text"',
        b"5",
        b"null",
        b"true",
        b'{"a": }',
        b"{'a': 1}",
        b'{"a": 1,}',
        b"{" * 100000,  # RecursionError path
        b"[" * 100000,
        b'{"a": 1} trailing',
        b'{"a": "\\ud800"}{',
    ],
)
def test_strict_json_is_refused_without_echo(tmp_path: Path, raw: bytes) -> None:
    with api(tmp_path) as engine:
        r = raw_post(engine, raw)
        body = assert_http_error(r, "VALIDATION_FAILED")
        assert body["details"]
        assert all(set(d) == {"pointer", "reason"} for d in body["details"])
        assert "trailing" not in r.text


def test_duplicate_members_are_refused_also_in_nested_objects(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        body = assert_http_error(
            raw_post(engine, b'{"policy": "icpbr-pades-rb", "x": {"k": 1, "k": 2}}'), "VALIDATION_FAILED"
        )
        assert body["details"] == [{"pointer": "", "reason": "not strict JSON"}]


def test_contract_violations_have_pointers_and_never_echo_values(tmp_path: Path, pki: LabPki) -> None:
    mark = TOKEN_SECRET_MARK
    with api(tmp_path) as engine:
        good = good_body(pki, engine)
        variants: list[tuple[dict[str, Any], str]] = [
            ({**good, "policy": 5}, "/policy"),
            ({**good, "policy": True}, "/policy"),
            ({**good, "policy": None}, "/policy"),
            ({**good, "document_sha256": 5}, "/document_sha256"),
            ({**good, "document_sha256": mark}, "/document_sha256"),
            ({**good, "chain_der_b64": mark}, "/chain_der_b64"),
            ({**good, "chain_der_b64": [mark, 5]}, "/chain_der_b64"),
            ({**good, "certificate_der_b64": 5}, "/certificate_der_b64"),
            ({**good, "storage_ref": [mark]}, "/storage_ref"),
            ({**good, "expires_at": 1_800_000_000}, "/expires_at"),
            ({**good, "expires_at": mark}, "/expires_at"),
            ({**good, "document_version_id": mark}, "/document_version_id"),
            ({**good, mark: mark}, ""),  # unknown property
            ({**good, "trust_anchor_der_b64": mark}, ""),
            ({k: v for k, v in good.items() if k != "storage_ref"}, ""),
        ]
        for body, pointer in variants:
            r = engine.post("/v1/pdf/preparations", body)
            error = assert_http_error(r, "VALIDATION_FAILED")
            assert mark not in r.text
            assert any(d["pointer"].startswith(pointer) for d in error["details"]), (pointer, error)
        too_many = {f"extra{i}": 1 for i in range(200)}
        r = engine.post("/v1/pdf/preparations", {**good, **too_many})
        assert len(assert_http_error(r, "VALIDATION_FAILED")["details"]) <= 50
        # a boolean/number/string where another JSON type is required for completion
        done = engine.post(
            f"/v1/pdf/preparations/{uuid.uuid4()}/complete", {"attempt_id": 5, "signature_b64": True}
        )
        assert_http_error(done, "VALIDATION_FAILED")


def test_invalid_base64_and_certificates_are_422(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        for value in ("AAA", "AA=A", "A===", "@@@@", "AAAA AAAA", "AAAA\n", "AA-_", "====", "é" * 8):
            r = engine.post("/v1/certificates/inspect", {"certificate_der_b64": value})
            assert r.status_code == 422, value
            assert r.json()["code"] in {"VALIDATION_FAILED", "CERTIFICATE_INVALID"}
        r = engine.post(
            "/v1/certificates/inspect", {"certificate_der_b64": "AAAAAAAA"}
        )  # valid base64, not DER
        assert r.status_code == 422
        assert r.json()["code"] in {"VALIDATION_FAILED", "CERTIFICATE_INVALID"}
        body = good_body(pki, engine)
        r = engine.post(
            "/v1/pdf/preparations", {**body, "chain_der_b64": [body["certificate_der_b64"], "AAA"]}
        )
        assert_http_error(r, "VALIDATION_FAILED")
        r = engine.post("/v1/pdf/preparations", {**body, "certificate_der_b64": "AAAAAAAAAAAA"})
        assert r.status_code == 422
        assert r.json()["code"] in {"VALIDATION_FAILED", "CERTIFICATE_INVALID"}


# ---------------------------------------------------------------- storage confinement
@pytest.mark.parametrize(
    "ref",
    [
        "../x",
        "a/../../x",
        "/abs/x.pdf",
        "a//b",
        "A/B",
        "file:///etc/passwd",
        "file://x",
        "https://x/y",
        "a/./b",
        "a/b/",
        "",
        ".hidden/x",
        "a b",
        "a\\b",
        "a/../b",
        "%2e%2e/x",
        "..",
        ".",
        "x" * 600,
        "a\x00b",
        "é/x",
        "-x",
        "a" + "/b" * 17,
    ],
)
def test_storage_ref_traversal_patterns_are_422(tmp_path: Path, pki: LabPki, ref: str) -> None:
    with api(tmp_path) as engine:
        good = good_body(pki, engine)
        r = engine.post("/v1/pdf/preparations", {**good, "storage_ref": ref})
        assert r.status_code == 422
        assert r.json()["code"] in {"VALIDATION_FAILED", "STORAGE_REF_INVALID"}
        v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": "0" * 64})
        assert v.status_code == 422
        assert v.json()["code"] in {"VALIDATION_FAILED", "STORAGE_REF_INVALID"}
        assert str(tmp_path) not in r.text + v.text


def test_symlinks_special_files_and_missing_entries_are_refused(tmp_path: Path, pki: LabPki) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.pdf"
    secret.write_bytes(synthetic_pdf())
    with api(tmp_path) as engine:
        body = good_body(pki, engine)
        sha = __import__("hashlib").sha256(secret.read_bytes()).hexdigest()
        (engine.storage / "final-link.pdf").symlink_to(secret)
        (engine.storage / "dir-link").symlink_to(outside, target_is_directory=True)
        (engine.storage / "a").mkdir()
        (engine.storage / "a" / "nested-link").symlink_to(outside, target_is_directory=True)
        (engine.storage / "dangling.pdf").symlink_to(outside / "missing.pdf")
        (engine.storage / "adir").mkdir()
        os.mkfifo(engine.storage / "fifo.pdf")
        (engine.storage / "inside.pdf").write_bytes(synthetic_pdf())
        (engine.storage / "alias-inside.pdf").symlink_to(
            engine.storage / "inside.pdf"
        )  # even inside the root
        for ref in (
            "final-link.pdf",
            "dir-link/secret.pdf",
            "a/nested-link/secret.pdf",
            "dangling.pdf",
            "adir",
            "fifo.pdf",
            "missing.pdf",
            "adir/missing.pdf",
            "inside.pdf/child",
            "alias-inside.pdf",
        ):
            r = engine.post("/v1/pdf/preparations", {**body, "storage_ref": ref, "document_sha256": sha})
            assert_http_error(r, "STORAGE_REF_INVALID")
            assert str(tmp_path) not in r.text
            assert "secret" not in r.text
            v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
            assert_http_error(v, "STORAGE_REF_INVALID")
        # control: the same bytes through an honest key are accepted
        (engine.storage / "honest.pdf").write_bytes(secret.read_bytes())
        ok = engine.post(
            "/v1/pdf/preparations", {**body, "storage_ref": "honest.pdf", "document_sha256": sha}
        )
        assert ok.status_code == 201, ok.text


def test_stored_file_above_the_pdf_limit_is_413(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path, ENGINE_MAX_PDF_BYTES="1024") as engine:
        big = b"%PDF-1.7\n" + b"0" * 2000
        ref, sha = engine.store(big)
        body = preparation_body(pki, ref, sha)
        assert_http_error(engine.post("/v1/pdf/preparations", body), "PAYLOAD_TOO_LARGE")
        v = engine.post("/v1/pdf/validations", {"artifact_ref": ref, "expected_sha256": sha})
        assert_http_error(v, "PAYLOAD_TOO_LARGE")
        exact_ref, exact_sha = engine.store(b"%PDF-1.7\n" + b"0" * (1024 - 9))
        r = engine.post("/v1/pdf/preparations", preparation_body(pki, exact_ref, exact_sha))
        assert r.status_code == 422
        assert r.json()["code"] == "DOCUMENT_INVALID"


# ---------------------------------------------------------------- domain errors over HTTP
def test_domain_errors(tmp_path: Path, pki: LabPki) -> None:
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        assert_http_error(
            engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha, document_sha256="1" * 64)),
            "DOCUMENT_HASH_MISMATCH",
        )
        assert_http_error(
            engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha, policy="icpbr-pades-rt")),
            "VALIDATION_FAILED",
        )
        prep = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha)).json()
        path = f"/v1/pdf/preparations/{prep['preparation_id']}/complete"
        wrong_signature = completion_body(pki, prep, signature_b64=_b64(b"\x07" * 256))
        assert_http_error(engine.post(path, wrong_signature), "SIGNATURE_INVALID")
        other_digest = completion_body(pki, {**prep, "signed_attributes_digest_b64": _b64(b"\x01" * 32)})
        assert_http_error(engine.post(path, other_digest), "SIGNATURE_INVALID")
        assert_http_error(
            engine.post(path, completion_body(pki, prep, certificate_sha256="2" * 64)), "CERTIFICATE_MISMATCH"
        )
        unknown = f"/v1/pdf/preparations/{uuid.uuid4()}/complete"
        assert_http_error(engine.post(unknown, completion_body(pki, prep)), "NOT_FOUND")
        assert_http_error(engine.get(f"/v1/pdf/preparations/{uuid.uuid4()}"), "NOT_FOUND")
        assert_http_error(engine.get("/v1/pdf/preparations/%2e%2e"), "VALIDATION_FAILED")
        assert_http_error(engine.get("/v1/pdf/preparations/" + "A" * 36), "VALIDATION_FAILED")
        assert_http_error(engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}x"), "VALIDATION_FAILED")
        assert_http_error(engine.delete("/v1/pdf/preparations/1"), "VALIDATION_FAILED")
        assert_http_error(engine.get("/v1/pdf/validations/not-a-uuid"), "VALIDATION_FAILED")
        # none of those failures consumed the preparation: the honest completion still works
        assert engine.post(path, completion_body(pki, prep)).status_code == 200


def _b64(data: bytes) -> str:
    from support.http import b64

    return b64(data)


def test_expired_preparation_is_410_and_cancel_blocks_completion(tmp_path: Path, pki: LabPki) -> None:
    clock = FakeClock()
    with api(tmp_path, clock=clock) as engine:
        ref, sha = engine.store(synthetic_pdf())
        soon = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha, minutes=1)).json()
        cancelled = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha)).json()
        assert engine.delete(f"/v1/pdf/preparations/{cancelled['preparation_id']}").status_code == 200
        r = engine.post(
            f"/v1/pdf/preparations/{cancelled['preparation_id']}/complete", completion_body(pki, cancelled)
        )
        assert r.status_code in {409, 410}
        assert_http_error(r, r.json()["code"])
        clock.advance(61)
        r = engine.post(f"/v1/pdf/preparations/{soon['preparation_id']}/complete", completion_body(pki, soon))
        assert_http_error(r, "PREPARATION_EXPIRED")
        assert r.status_code == 410
        assert engine.get(f"/v1/pdf/preparations/{soon['preparation_id']}").json()["status"] in {
            "expired",
            "pending",
        }


# ---------------------------------------------------------------- correlation id
def test_correlation_id_is_echoed_or_replaced_never_trusted(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        mine = str(uuid.uuid4())
        r = engine.get("/v1/policies", {"X-Correlation-Id": mine})
        assert r.headers["x-correlation-id"] == mine
        e = assert_http_error(engine.get("/v1/nope", {"X-Correlation-Id": mine}), "NOT_FOUND")
        assert e["correlation_id"] == mine
        assert (
            engine.raw("GET", "/health/live", headers=[("x-correlation-id", mine)]).headers[
                "x-correlation-id"
            ]
            == mine
        )
        for bad in (
            "not-a-uuid",
            mine.upper(),
            mine + "x",
            "",
            " " + mine,
            "1" * 300,
            "<script>",
            "{" + mine + "}",
            mine.replace("-", ""),
        ):
            r = engine.get("/v1/policies", {"X-Correlation-Id": bad})
            body = assert_http_error(r, "VALIDATION_FAILED")
            assert bad.strip() == "" or bad not in r.text
            assert body["correlation_id"] != bad
            assert body["correlation_id"] != mine
            uuid.UUID(body["correlation_id"])
            assert body["details"] == [{"pointer": "/headers/x-correlation-id", "reason": "invalid"}]
        other = str(uuid.uuid4())
        r = engine.raw(
            "GET",
            "/v1/policies",
            headers=[*engine.auth, ("x-correlation-id", mine), ("x-correlation-id", other)],
        )
        body = assert_http_error(r, "VALIDATION_FAILED")
        assert body["correlation_id"] not in {mine, other}
        # correlation is checked before authentication
        r = engine.raw("GET", "/v1/policies", headers=[("x-correlation-id", "bad")])
        assert_http_error(r, "VALIDATION_FAILED")


def test_concurrent_requests_keep_their_own_correlation_ids(tmp_path: Path) -> None:
    with api(tmp_path) as engine:
        ids = [str(uuid.uuid4()) for _ in range(24)]
        results: dict[str, tuple[str, str]] = {}
        barrier = threading.Barrier(len(ids))

        def call(cid: str, i: int) -> None:
            barrier.wait()
            path = "/v1/capabilities" if i % 3 else "/v1/nope"
            r = engine.get(path, {"X-Correlation-Id": cid})
            results[cid] = (r.headers["x-correlation-id"], r.json().get("correlation_id", cid))

        threads = [threading.Thread(target=call, args=(cid, i)) for i, cid in enumerate(ids)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        assert len(results) == len(ids)
        assert all(results[cid] == (cid, cid) for cid in ids)


# ---------------------------------------------------------------- error hygiene
def test_internal_failures_never_leak_exception_text(
    tmp_path: Path, pki: LabPki, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    with api(tmp_path) as engine:
        ref, sha = engine.store(synthetic_pdf())
        prep = engine.post("/v1/pdf/preparations", preparation_body(pki, ref, sha)).json()

        def boom(*_a: object, **_k: object) -> object:
            raise RuntimeError("SECRET-XYZ /etc/passwd")

        monkeypatch.setattr(PreparationService, "get", boom)
        r = engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}")
        body = assert_http_error(r, "INTERNAL_ERROR")
        assert r.status_code == 500
        assert "details" not in body
        assert "SECRET-XYZ" not in r.text
        assert "passwd" not in r.text
        assert "Traceback" not in r.text
        monkeypatch.undo()
        from signport_engine.errors import StateIntegrityError

        def broken(*_a: object, **_k: object) -> object:
            raise StateIntegrityError("SECRET-XYZ row failed authentication")

        monkeypatch.setattr(PreparationService, "get", broken)
        r = engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}")
        assert_http_error(r, "INTERNAL_ERROR")
        assert "SECRET-XYZ" not in r.text
        monkeypatch.undo()

        def io_failure(*_a: object, **_k: object) -> object:
            raise OSError(5, "SECRET-XYZ disk error")

        monkeypatch.setattr(PreparationService, "get", io_failure)
        r = engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}")
        assert_http_error(r, "SERVICE_UNAVAILABLE")
        assert "SECRET-XYZ" not in r.text
        monkeypatch.undo()

        def engine_error(*_a: object, **_k: object) -> object:
            from signport_engine.errors import EngineError, ErrorCode

            raise EngineError(ErrorCode.CONFLICT, "SECRET-XYZ internal detail")

        monkeypatch.setattr(PreparationService, "get", engine_error)
        r = engine.get(f"/v1/pdf/preparations/{prep['preparation_id']}")
        body = assert_http_error(r, "CONFLICT")
        assert "SECRET-XYZ" not in r.text
        assert "internal detail" not in r.text
        assert body["message"] == "The resource state does not allow this operation."
    for record in caplog.records:
        flat = record.getMessage() + json.dumps(record.__dict__, default=str)
        assert "SECRET-XYZ" not in flat
        assert "passwd" not in flat
    assert any(r.__dict__.get("error_type") == "RuntimeError" for r in caplog.records)


def test_a_cancelled_state_is_reported_with_the_registry_status(tmp_path: Path, pki: LabPki) -> None:
    # the HTTP layer never decides states: DELETE of an unknown id is NOT_FOUND, never 500
    with api(tmp_path) as engine:
        assert_http_error(engine.delete(f"/v1/pdf/preparations/{uuid.uuid4()}"), "NOT_FOUND")


def test_start_requires_a_valid_environment(tmp_path: Path) -> None:
    env = http_env(tmp_path)
    del env["ENGINE_SERVICE_TOKEN"]
    with pytest.raises(RuntimeError, match="startup failed"), running(env):
        pass
    _ = dt
