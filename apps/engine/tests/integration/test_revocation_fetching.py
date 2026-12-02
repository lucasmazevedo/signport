# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5c: online revocation fetching against controlled local servers only.

Every test runs under ``lab_network_only``: connections are allowed only to the loopback lab
server, any real DNS lookup / certvalidator default fetcher / trust fallback fails the test.
Hostnames in the synthetic certificates are resolved by an injected resolver.
"""

import asyncio
import dataclasses
import datetime as dt
import hashlib
import socket
from pathlib import Path
from typing import Any

import pytest
from conftest import run
from cryptography import x509
from cryptography.x509 import ocsp
from support.engine import FakeClock, service
from support.netlab import (
    LabServer,
    NetPki,
    Route,
    fake_lookup,
    gzip_bomb,
    lab_network_only,
    lab_policy,
    net_pki,
    tls_lab,
)
from support.reports import signed_pdf
from support.revocation import crl, ocsp_response, write_bundle

from signport_engine.errors import EngineError, ErrorCode
from signport_engine.network import client as client_module
from signport_engine.network.client import PROCESS_SLOTS, FetchFailed, FetchLimits, GuardedHttpClient
from signport_engine.network.policy import EgressDenied
from signport_engine.pdf.external_signing import sha256_hex
from signport_engine.validation import checks as C
from signport_engine.validation.checks import CheckStatus, Decision
from signport_engine.validation.service import CertificateService, NetworkOptions, ValidationService
from signport_engine.validation.trust import load_trust_bundle

pytestmark = pytest.mark.usefixtures("lab_network_only")
_ = lab_network_only
HOST = "crl.lab.invalid"


@dataclasses.dataclass
class Lab:
    server: LabServer
    pki: NetPki
    lookups: list[str]
    certs: CertificateService
    tmp: Path

    def options(self, **over: Any) -> NetworkOptions:
        base: dict[str, Any] = {
            "policy": lab_policy(self.server.port),
            "lookup": fake_lookup({HOST: ["127.0.0.1"]}, self.lookups),
        }
        return NetworkOptions(**(base | over))


def make_lab(
    tmp_path: Path, server: LabServer, *, leaf_ocsp: bool = False, ca_issuers: bool = False, **env: str
) -> Lab:
    pki = net_pki(f"http://{HOST}:{server.port}", leaf_ocsp=leaf_ocsp, ca_issuers=ca_issuers)
    digest = write_bundle(tmp_path / "trust", [pki.root])
    trust = load_trust_bundle(tmp_path / "trust", expected_manifest_sha256=digest)
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine", ENGINE_REVOCATION_FETCH="on", **env))
    lookups: list[str] = []
    options = NetworkOptions(lab_policy(server.port), fake_lookup({HOST: ["127.0.0.1"]}, lookups))
    certs = CertificateService(trust, engine.clock, settings=engine.settings, network=options)
    return Lab(server, pki, lookups, certs, tmp_path)


def serve_good_crls(lab: Lab) -> None:
    lab.server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    lab.server.routes["/ca.crl"] = Route(body=crl(lab.pki.ca))


def check(lab: Lab, **kw: Any) -> dict[str, Any]:
    return run(lab.certs.validate(lab.pki.leaf.der, list(lab.pki.chain), **kw))


def rev(result: dict[str, Any]) -> tuple[str, str | None]:
    r = result["checks"]["revocation"]
    return r["status"], r.get("code")


@pytest.fixture
def server() -> Any:
    with LabServer() as s:
        yield s


# ------------------------------------------------------------------ happy paths and E5a controls


def test_online_crls_are_fetched_and_classified(tmp_path: Path, server: LabServer) -> None:
    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    result = check(lab)
    assert result["decision"] == "valid"
    assert {s.path for s in server.seen} == {"/root.crl", "/ca.crl"}
    assert all(s.host == f"{HOST}:{server.port}" for s in server.seen)  # Host header = URL host
    assert set(lab.lookups) == {HOST}


def test_online_revocation_is_detected(tmp_path: Path, server: LabServer) -> None:
    lab = make_lab(tmp_path, server)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ca.crl"] = Route(body=crl(lab.pki.ca, (lab.pki.leaf.cert,)))
    assert rev(check(lab)) == ("failed", C.REVOKED)


def test_online_ocsp(tmp_path: Path, server: LabServer) -> None:
    lab = make_lab(tmp_path, server, leaf_ocsp=True)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ocsp"] = Route(body=ocsp_response(lab.pki.leaf, lab.pki.ca, lab.pki.ca))
    assert check(lab)["decision"] == "valid"
    assert [s.method for s in server.seen if s.path == "/ocsp"] == ["POST"]


@pytest.mark.parametrize("case", ["wrong_signer", "stale"])
def test_fetched_evidence_goes_through_e5a_controls(tmp_path: Path, server: LabServer, case: str) -> None:
    lab = make_lab(tmp_path, server)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    if case == "wrong_signer":  # "revokes" the leaf, but is not authentic: proves nothing
        body = crl(lab.pki.ca, (lab.pki.leaf.cert,), signer=lab.pki.root)
        expected = (CheckStatus.INDETERMINATE.value, C.REVOCATION_EVIDENCE_INVALID)
    else:
        from support.pki import NOW

        body = crl(
            lab.pki.ca, this_update=NOW - dt.timedelta(days=10), next_update=NOW - dt.timedelta(days=1)
        )
        expected = (CheckStatus.INDETERMINATE.value, C.REVOCATION_EVIDENCE_NOT_CURRENT)
    server.routes["/ca.crl"] = Route(body=body)
    result = check(lab)
    assert rev(result) == expected
    assert result["decision"] != "valid"


def test_online_is_off_by_default(tmp_path: Path, server: LabServer) -> None:
    pki = net_pki(f"http://{HOST}:{server.port}")
    digest = write_bundle(tmp_path / "trust", [pki.root])
    trust = load_trust_bundle(tmp_path / "trust", expected_manifest_sha256=digest)
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine"))  # ENGINE_REVOCATION_FETCH not set
    lookups: list[str] = []
    certs = CertificateService(
        trust,
        engine.clock,
        settings=engine.settings,
        network=NetworkOptions(lab_policy(server.port), fake_lookup({HOST: ["127.0.0.1"]}, lookups)),
    )
    result = run(certs.validate(pki.leaf.der, list(pki.chain)))
    assert rev(result) == ("indeterminate", C.REVOCATION_SOURCE_UNAVAILABLE)
    assert server.seen == [] and lookups == []  # noqa: PT018


def test_historic_validation_never_fetches(tmp_path: Path, server: LabServer) -> None:
    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    result = check(lab, validation_time=dt.datetime.now(dt.UTC) - dt.timedelta(days=1))
    assert result["decision"] != "valid"
    assert server.seen == []  # D11: past instants use only supplied evidence


def test_aia_issuers_are_never_fetched(tmp_path: Path, server: LabServer) -> None:
    lab = make_lab(tmp_path, server, ca_issuers=True)
    serve_good_crls(lab)
    server.routes["/ca.der"] = Route(body=lab.pki.ca.der)
    result = run(lab.certs.validate(lab.pki.leaf.der, []))  # intermediate NOT supplied
    checks: Any = result["checks"]
    assert checks["chain"] == {"status": "indeterminate", "code": C.CHAIN_NOT_FOUND}
    assert "/ca.der" not in {s.path for s in server.seen}


@pytest.mark.parametrize("status", [404, 500, 503])
def test_unavailable_sources_are_never_valid(tmp_path: Path, server: LabServer, status: int) -> None:
    lab = make_lab(tmp_path, server)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ca.crl"] = Route(status=status, body=b"nope")
    assert rev(check(lab)) == ("indeterminate", C.REVOCATION_SOURCE_UNAVAILABLE)


# ------------------------------------------------------------------ redirects, proxies, DNS


@pytest.mark.parametrize(
    "location", ["/ca2.crl", "http://169.254.169.254/latest/meta-data/", "http://127.0.0.1/"]
)
def test_redirects_are_never_followed(tmp_path: Path, server: LabServer, location: str) -> None:
    lab = make_lab(tmp_path, server)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ca.crl"] = Route(status=302, headers={"Location": location})
    server.routes["/ca2.crl"] = Route(body=crl(lab.pki.ca))
    assert rev(check(lab))[0] == "indeterminate"
    assert "/ca2.crl" not in {s.path for s in server.seen}


def test_environment_proxies_are_ignored(
    tmp_path: Path, server: LabServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    with LabServer() as proxy:
        for var in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY"):
            monkeypatch.setenv(var, f"http://127.0.0.1:{proxy.port}")
        lab = make_lab(tmp_path, server)
        serve_good_crls(lab)
        assert check(lab)["decision"] == "valid"
        assert proxy.seen == []  # never went through the proxy


@pytest.mark.parametrize(
    "answer",
    [
        ["10.0.0.1"],
        ["169.254.169.254"],
        ["127.0.0.1", "10.0.0.1"],
        ["::1"],
        ["::ffff:10.0.0.1"],
        ["fe80::1"],
        [],
    ],
)
def test_forbidden_resolutions_are_refused(tmp_path: Path, server: LabServer, answer: list[str]) -> None:
    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    lab.certs = CertificateService(
        _trust(lab),
        service_clock(),
        settings=_settings(lab),
        network=lab.options(lookup=fake_lookup({HOST: answer})),
    )
    assert rev(check(lab)) == ("indeterminate", C.REVOCATION_SOURCE_UNAVAILABLE)
    assert server.seen == []  # nothing was sent anywhere


def _trust(lab: Lab) -> Any:
    digest = hashlib.sha256((lab.tmp / "trust" / "manifest.json").read_bytes()).hexdigest()
    return load_trust_bundle(lab.tmp / "trust", expected_manifest_sha256=digest)


def _settings(lab: Lab) -> Any:
    from support.engine import engine_env

    from signport_engine.config import EngineSettings

    return EngineSettings.from_env(engine_env(lab.tmp / "engine", ENGINE_REVOCATION_FETCH="on"))


def service_clock() -> FakeClock:
    return FakeClock(dt.datetime.now(dt.UTC))


def test_dns_rebinding_cannot_redirect_the_connection(tmp_path: Path, server: LabServer) -> None:
    """First answer allowed, second answer internal: every resolution is validated on its own,
    and the connection only ever goes to an address authorised for that very request."""
    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    answers = iter([["127.0.0.1"], ["10.0.0.1"]])

    async def rebinding(host: str) -> list[str]:
        return next(answers, ["10.0.0.1"])

    lab.certs = CertificateService(
        _trust(lab), service_clock(), settings=_settings(lab), network=lab.options(lookup=rebinding)
    )
    result = check(lab)
    assert result["decision"] != "valid"
    assert len(server.seen) == 1  # the second request was refused before any connection


def test_peer_must_be_an_address_authorised_for_that_host(
    server: LabServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Resolver records a different address than the one aiohttp would connect to: the
    pre-connection check refuses it, and no socket is ever created."""
    server.routes["/x"] = Route(body=b"ok")
    real_resolve = client_module.GuardedResolver.resolve
    sockets: list[object] = []
    real_make = client_module.GuardedConnector._make_socket  # pyright: ignore[reportPrivateUsage]

    async def resolve_but_authorise_another(self: Any, host: str, port: int = 0, family: Any = 0) -> Any:
        result = await real_resolve(self, host, port, family)
        self.resolutions[host.lower()] = [frozenset({"127.0.0.2"})]
        return result

    def counting_make(self: Any, addr_info: Any) -> Any:
        sockets.append(addr_info)
        return real_make(self, addr_info)

    monkeypatch.setattr(client_module.GuardedResolver, "resolve", resolve_but_authorise_another)
    monkeypatch.setattr(client_module.GuardedConnector, "_make_socket", counting_make)
    with pytest.raises(FetchFailed, match="not authorised"):
        _fetch(server, "/x")
    assert sockets == []  # refused BEFORE any TCP connection attempt
    assert server.seen == []


@pytest.mark.parametrize("url", ["http://127.0.0.1:{port}/root.crl", "http://[::1]:{port}/root.crl"])
def test_ip_literals_are_checked_without_the_resolver(server: LabServer, url: str) -> None:
    """aiohttp bypasses the resolver for IP literals: the URL policy must refuse them itself."""

    async def go() -> None:
        async with GuardedHttpClient(lab_policy(server.port, loopback=False)) as http:
            with pytest.raises(FetchFailed, match="egress policy"):
                await http.fetch(url.format(port=server.port), max_bytes=1024)

    run(go())
    assert server.seen == []


# ------------------------------------------------------------------ TLS


def test_tls_hostname_sni_and_verification(tmp_path: Path) -> None:
    tls = tls_lab(tmp_path / "tls", HOST)
    with LabServer(tls=tls.server) as https:
        https.routes["/x"] = Route(body=b"ok")
        url = f"https://{HOST}:{https.port}/x"
        lookup = fake_lookup({HOST: ["127.0.0.1"], "other.lab.invalid": ["127.0.0.1"]})

        async def fetch(host: str, ctx: Any) -> bytes:
            async with GuardedHttpClient(lab_policy(https.port), lookup=lookup, ssl_context=ctx) as http:
                return await http.fetch(url.replace(HOST, host), max_bytes=1024)

        assert run(fetch(HOST, tls.client)) == b"ok"  # verified chain + hostname via SNI
        with pytest.raises(FetchFailed):
            run(fetch(HOST, None))  # system trust does not know the lab CA
        with pytest.raises(FetchFailed):
            run(fetch("other.lab.invalid", tls.client))  # certificate is for another name


# ------------------------------------------------------------------ sizes, compression, time, budget


def _client(server: LabServer, **limits: Any) -> GuardedHttpClient:
    return GuardedHttpClient(
        lab_policy(server.port), FetchLimits(**limits), lookup=fake_lookup({HOST: ["127.0.0.1"]})
    )


def _fetch(server: LabServer, path: str, max_bytes: int = 1024, **limits: Any) -> bytes:
    async def go() -> bytes:
        async with _client(server, **limits) as http:
            return await http.fetch(f"http://{HOST}:{server.port}{path}", max_bytes=max_bytes)

    return run(go())


def _gz(data: bytes) -> bytes:
    import gzip

    return gzip.compress(data)


GZ = {"Content-Encoding": "gzip"}
OFF = "compression is disabled"


@pytest.mark.parametrize(
    ("route", "reason"),
    [
        (Route(body=b"x" * 2048), r"too large \(declared\)"),  # rejected before reading the body
        (Route(body=b"x" * 2048, chunked=True), "too large"),  # no length declared
        # NET-R04: compression is disabled, so every compressed form is refused unread
        (Route(body=gzip_bomb(10 * 1024 * 1024), headers=GZ), OFF),
        (Route(body=gzip_bomb(10 * 1024 * 1024), headers=GZ, chunked=True), OFF),
        (Route(body=_gz(b"hello")[:-6], headers=GZ), OFF),  # truncated gzip
        (Route(body=_gz(b"a") + _gz(b"b"), headers=GZ), OFF),  # concatenated members
        (Route(body=_gz(b"a") + b"\0" * 4096, headers=GZ), OFF),  # trailing bytes
        (Route(body=_gz(b"hello"), headers={"Content-Encoding": "deflate"}), OFF),
        (Route(body=b"\x00" * 10, headers={"Content-Encoding": "br"}), OFF),
        (Route(body=b"\x00" * 10, headers={"Content-Encoding": "identity, gzip"}), OFF),
        (Route(body=b"ok", headers={"X-Big": "a" * 20000}), "transport"),  # oversized header
        (Route(body=b"short", content_length=100), "transport"),  # truncated body
    ],
)
def test_size_limits_and_compression(server: LabServer, route: Route, reason: str) -> None:
    server.routes["/r"] = route
    with pytest.raises(FetchFailed, match=reason):
        _fetch(server, "/r")


def test_bytes_beyond_the_declared_length_are_never_read(server: LabServer) -> None:
    """The extra bytes are either ignored or, depending on timing, detected by aiohttp as a
    protocol violation (a failure). Never are they returned."""
    server.routes["/r"] = Route(body=b"abc" + b"X" * 4096, content_length=3)
    try:
        assert _fetch(server, "/r") == b"abc"
    except FetchFailed as exc:
        assert "transport" in str(exc)  # noqa: PT017


def test_request_timeout(server: LabServer) -> None:
    server.routes["/slow"] = Route(body=b"late", delay=1.5)
    with pytest.raises(FetchFailed, match="timeout"):
        _fetch(server, "/slow", request_timeout=0.3)


def test_global_budget_and_request_count(server: LabServer) -> None:
    server.routes["/a"] = Route(body=b"a")
    server.routes["/slow"] = Route(body=b"s", delay=0.4)

    async def go() -> None:
        async with _client(server, max_requests=2, total_timeout=0.6, request_timeout=5) as http:
            base = f"http://{HOST}:{server.port}"
            assert await http.fetch(f"{base}/a", max_bytes=10) == b"a"
            assert await http.fetch(f"{base}/slow", max_bytes=10) == b"s"
            with pytest.raises(FetchFailed, match="requests"):
                await http.fetch(f"{base}/a", max_bytes=10)
        async with _client(server, total_timeout=0.5, request_timeout=5) as http:
            await http.fetch(f"{base}/slow", max_bytes=10)
            await asyncio.sleep(0.2)
            with pytest.raises(FetchFailed, match=r"budget exhausted \(time\)"):
                await http.fetch(f"{base}/a", max_bytes=10)
            assert http.budget.used == 1  # refused up front: never started, not an attempt

    run(go())


def test_concurrency_per_validation_and_per_process(server: LabServer) -> None:
    server.routes["/slow"] = Route(body=b"s", delay=0.3)

    async def go(limits: dict[str, Any], clients: int) -> None:
        async def one() -> None:
            async with _client(server, **limits) as http:
                await asyncio.gather(
                    *(http.fetch(f"http://{HOST}:{server.port}/slow", max_bytes=10) for _ in range(3))
                )

        await asyncio.gather(*(one() for _ in range(clients)))

    run(go({"concurrency": 1, "process_concurrency": 64}, 1))
    assert server.max_active == 1  # per validation
    server.max_active = 0
    run(go({"concurrency": 4, "process_concurrency": 2}, 2))
    assert server.max_active <= 2  # per process


def test_cancellation_closes_the_session(server: LabServer) -> None:
    server.routes["/slow"] = Route(body=b"s", delay=2)
    client = _client(server)

    async def go() -> None:
        async def fetch() -> None:
            async with client as http:
                await http.fetch(f"http://{HOST}:{server.port}/slow", max_bytes=10)

        task = asyncio.create_task(fetch())
        await asyncio.sleep(0.2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    run(go())  # an unclosed session would raise a ResourceWarning (warnings are errors)
    assert client._session is None  # pyright: ignore[reportPrivateUsage]  # session closed


# ------------------------------------------------------------------ the validation service


def test_validation_reports_record_online_evidence(tmp_path: Path, server: LabServer, pdf: bytes) -> None:
    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    from support.engine import engine_env

    env = engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on")
    engine = service(env)
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)
    report = run(vs.validate_pdf(signed, expected_sha256=sha256_hex(signed)))
    assert report.decision is Decision.VALID
    assert report.context is not None
    assert report.context.revocation_source == "online"
    fetched = {hashlib.sha256(server.routes[p].body).hexdigest() for p in ("/root.crl", "/ca.crl")}
    assert fetched <= set(report.context.evidence_sha256)
    _ = x509, ocsp


def test_dns_timeout(server: LabServer) -> None:
    async def slow_dns(host: str) -> list[str]:
        await asyncio.sleep(2)
        return ["127.0.0.1"]

    async def go() -> None:
        async with GuardedHttpClient(
            lab_policy(server.port), FetchLimits(request_timeout=0.3), lookup=slow_dns
        ) as http:
            with pytest.raises(FetchFailed, match="timeout"):
                await http.fetch(f"http://{HOST}:{server.port}/x", max_bytes=10)

    run(go())
    assert server.seen == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_any_redirect_status_is_a_failure(server: LabServer, status: int) -> None:
    server.routes["/r"] = Route(status=status, headers={"Location": "/elsewhere"})
    server.routes["/elsewhere"] = Route(body=b"should never be read")
    with pytest.raises(FetchFailed, match="redirects are not followed"):
        _fetch(server, "/r")
    assert [s.path for s in server.seen] == ["/r"]


def test_settings_refuse_redirects_and_unknown_switch_values(tmp_path: Path) -> None:
    from support.engine import engine_env

    from signport_engine.config import EngineSettings
    from signport_engine.errors import ConfigurationError

    base = engine_env(tmp_path / "engine")
    assert EngineSettings.from_env(base).revocation_fetch is False  # off by default
    assert EngineSettings.from_env(base | {"ENGINE_REVOCATION_FETCH": "on"}).revocation_fetch is True
    for bad in ({"ENGINE_REVOCATION_FETCH": "yes"}, {"ENGINE_REVOCATION_MAX_REDIRECTS": "3"}):
        with pytest.raises(ConfigurationError):
            EngineSettings.from_env(base | bad)


# ------------------------------------------------------------------ NET-R02: before the connection


def _bypass_precheck(self: Any, host: str, candidates: list[str]) -> frozenset[str]:
    return frozenset({"127.0.0.2"})


def test_socket_factory_refuses_when_the_precheck_is_bypassed(
    server: LabServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Second layer: even if the pre-connection check were defeated, each socket Happy
    Eyeballs creates is checked against the candidates bound to this request."""
    server.routes["/x"] = Route(body=b"ok")
    monkeypatch.setattr(client_module.GuardedConnector, "precheck", _bypass_precheck)
    with pytest.raises(FetchFailed, match="transport"):
        _fetch(server, "/x")
    assert server.seen == []


def test_effective_peer_is_checked_before_the_request(
    server: LabServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Last layer (and proof that the private aiohttp hook still runs): with both earlier
    layers defeated, the connected peer is not a candidate, so the transport is closed before
    any byte of the request is sent."""
    server.routes["/x"] = Route(body=b"ok")
    monkeypatch.setattr(client_module.GuardedConnector, "precheck", _bypass_precheck)

    def plain_socket(self: Any, addr_info: Any) -> socket.socket:
        family, type_, proto, _, _ = addr_info
        return socket.socket(family=family, type=type_, proto=proto)

    monkeypatch.setattr(client_module.GuardedConnector, "_make_socket", plain_socket)
    with pytest.raises(FetchFailed, match="peer was not authorised"):
        _fetch(server, "/x")
    assert server.seen == []


def test_candidates_come_from_one_resolution_of_that_host() -> None:
    async def go() -> None:
        async with GuardedHttpClient() as http:
            resolver = http._resolver  # pyright: ignore[reportPrivateUsage]
            assert resolver is not None
            resolver.resolutions["a.example"] = [frozenset({"8.8.8.8"}), frozenset({"1.1.1.1"})]
            connector = http.connector
            assert connector.precheck("a.example", ["8.8.8.8"]) == {"8.8.8.8"}
            assert connector.precheck("A.example", ["1.1.1.1"]) == {"1.1.1.1"}
            assert connector.precheck("8.8.8.8", ["8.8.8.8"]) == {"8.8.8.8"}  # its own literal
            for host, candidates in (
                ("a.example", ["8.8.8.8", "1.1.1.1"]),  # mixes two resolutions
                ("b.example", ["8.8.8.8"]),  # resolved for another host
                ("a.example", ["9.9.9.9"]),  # never resolved
                ("a.example", []),
                ("8.8.8.8", ["1.1.1.1"]),  # literal URL, other address
            ):
                with pytest.raises(FetchFailed):
                    connector.precheck(host, candidates)
            with pytest.raises(EgressDenied):
                connector.precheck("a.example", ["10.0.0.1"])
            with pytest.raises(EgressDenied):
                connector.precheck("a.example", ["2606:4700:4700::1111%eth0"])

    run(go())


def test_exactly_one_resolution_per_request_and_none_for_literals(server: LabServer) -> None:
    server.routes["/x"] = Route(body=b"ok")
    lookups: list[str] = []

    async def go() -> None:
        lookup = fake_lookup({HOST: ["127.0.0.1"]}, lookups)
        async with GuardedHttpClient(lab_policy(server.port), lookup=lookup) as http:
            for _ in range(3):
                assert await http.fetch(f"http://{HOST}:{server.port}/x", max_bytes=10) == b"ok"
            assert lookups == [HOST] * 3  # no cache, no second resolution per request
            assert await http.fetch(f"http://127.0.0.1:{server.port}/x", max_bytes=10) == b"ok"
            assert lookups == [HOST] * 3  # literal: no resolution at all

    run(go())
    assert [s.host for s in server.seen] == [f"{HOST}:{server.port}"] * 3 + [f"127.0.0.1:{server.port}"]


def test_concurrent_resolutions_of_the_same_host_stay_separate(server: LabServer) -> None:
    server.routes["/x"] = Route(body=b"ok", delay=0.1)
    answers = iter([["127.0.0.1"], ["10.0.0.1"], ["127.0.0.1"], ["10.0.0.1"]])

    async def flapping(host: str) -> list[str]:
        await asyncio.sleep(0.01)
        return next(answers)

    async def go() -> list[object]:
        async with GuardedHttpClient(lab_policy(server.port), lookup=flapping) as http:
            url = f"http://{HOST}:{server.port}/x"
            return await asyncio.gather(
                *(http.fetch(url, max_bytes=10) for _ in range(4)), return_exceptions=True
            )

    results = run(go())
    assert sorted(type(r).__name__ for r in results) == ["FetchFailed", "FetchFailed", "bytes", "bytes"]
    assert len(server.seen) == 2  # the internal answers never produced a connection


# ------------------------------------------------------------------ NET-R03 / NET-R05


@pytest.mark.parametrize(("raw", "decoded"), [(1000, 10**6), (10**6, 1000)])
def test_cumulative_byte_budget_is_shared_by_concurrent_requests(
    server: LabServer, raw: int, decoded: int
) -> None:
    server.routes["/a"] = Route(body=b"a" * 600, chunked=True)

    async def go() -> tuple[list[bytes | BaseException], int, int]:
        async with _client(server, max_total_raw_bytes=raw, max_total_decoded_bytes=decoded) as http:
            url = f"http://{HOST}:{server.port}/a"
            results = await asyncio.gather(
                *(http.fetch(url, max_bytes=1024) for _ in range(3)), return_exceptions=True
            )
            return results, http.budget.raw, http.budget.decoded

    results, used_raw, used_decoded = run(go())
    assert sum(isinstance(r, bytes) for r in results) == 1
    assert all("budget exhausted" in str(r) for r in results if isinstance(r, FetchFailed))
    assert used_raw <= raw + 3 * 600  # rejected chunks count too: at most one per in-flight request
    assert used_decoded <= decoded


def test_byte_budget_settings(tmp_path: Path) -> None:
    from support.engine import engine_env

    from signport_engine.config import EngineSettings

    base = engine_env(tmp_path / "engine")
    s = EngineSettings.from_env(base)
    assert (s.revocation_max_total_raw_bytes, s.revocation_max_total_decoded_bytes) == (
        32 * 2**20,
        32 * 2**20,
    )
    s = EngineSettings.from_env(base | {"ENGINE_REVOCATION_MAX_TOTAL_RAW_BYTES": "4096"})
    assert s.revocation_max_total_raw_bytes == 4096


def test_global_deadline_covers_waiting_and_dns(server: LabServer) -> None:
    server.routes["/slow"] = Route(body=b"s", delay=0.4)
    url = f"http://{HOST}:{server.port}/slow"

    async def queued() -> list[object]:
        async with _client(server, concurrency=1, total_timeout=0.6, request_timeout=5) as http:
            return await asyncio.gather(
                *(http.fetch(url, max_bytes=10) for _ in range(3)), return_exceptions=True
            )

    results = run(queued())
    assert any(isinstance(r, FetchFailed) and "budget exhausted (time)" in str(r) for r in results)

    async def slow_dns(host: str) -> list[str]:
        await asyncio.sleep(2)
        return ["127.0.0.1"]

    async def dns() -> None:
        limits = FetchLimits(total_timeout=0.3, request_timeout=5)
        async with GuardedHttpClient(lab_policy(server.port), limits, lookup=slow_dns) as http:
            with pytest.raises(FetchFailed, match=r"budget exhausted \(time\)"):
                await http.fetch(url, max_bytes=10)

    run(dns())


def test_failed_attempts_count_against_the_request_budget(server: LabServer) -> None:
    async def go() -> None:
        async with _client(server, max_requests=2) as http:
            for _ in range(2):
                with pytest.raises(FetchFailed, match="404"):
                    await http.fetch(f"http://{HOST}:{server.port}/missing", max_bytes=10)
            with pytest.raises(FetchFailed, match=r"\(requests\)"):
                await http.fetch(f"http://{HOST}:{server.port}/missing", max_bytes=10)

    run(go())
    assert len(server.seen) == 2


def test_process_slots_are_shared_and_released_on_cancellation(server: LabServer) -> None:
    server.routes["/slow"] = Route(body=b"s", delay=0.5)
    url = f"http://{HOST}:{server.port}/slow"
    assert PROCESS_SLOTS.active == 0

    async def go() -> None:
        async with _client(server, process_concurrency=1) as a, _client(server, process_concurrency=1) as b:
            first = asyncio.create_task(a.fetch(url, max_bytes=10))
            await asyncio.sleep(0.1)
            waiting = asyncio.create_task(b.fetch(url, max_bytes=10))  # another client, same process
            await asyncio.sleep(0.1)
            assert PROCESS_SLOTS.active == 1
            assert len(server.seen) == 1
            waiting.cancel()
            with pytest.raises(asyncio.CancelledError):
                await waiting
            assert await first == b"s"

    run(go())
    assert PROCESS_SLOTS.active == 0
    assert len(server.seen) == 1


def test_cancellation_while_waiting_for_the_semaphore(server: LabServer) -> None:
    server.routes["/slow"] = Route(body=b"s", delay=0.4)
    url = f"http://{HOST}:{server.port}/slow"

    async def go() -> None:
        async with _client(server, concurrency=1) as http:
            first = asyncio.create_task(http.fetch(url, max_bytes=10))
            await asyncio.sleep(0.1)
            second = asyncio.create_task(http.fetch(url, max_bytes=10))
            await asyncio.sleep(0.05)
            second.cancel()
            with pytest.raises(asyncio.CancelledError):
                await second
            assert await first == b"s"

    run(go())
    assert PROCESS_SLOTS.active == 0
    assert len(server.seen) == 1


def test_only_the_ocsp_request_leaves_the_engine(tmp_path: Path, server: LabServer, pdf: bytes) -> None:
    """Privacy: the PDF, cookies and signer data never leave; an OCSP request carries only the
    CertID (issuer name/key hashes and the serial number) and a nonce."""
    from asn1crypto import ocsp as asn1_ocsp

    lab = make_lab(tmp_path, server, leaf_ocsp=True)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ocsp"] = Route(body=ocsp_response(lab.pki.leaf, lab.pki.ca, lab.pki.ca))
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on"))
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)
    report = run(vs.validate_pdf(signed, expected_sha256=sha256_hex(signed)))
    assert report.decision is Decision.VALID
    for seen in server.seen:
        assert "Cookie" not in seen.headers
        assert "Authorization" not in seen.headers
        assert signed[:64] not in seen.body
        assert len(seen.body) < 512
        assert seen.headers.get("User-Agent") == "SignPort-Engine"
    [post] = [s for s in server.seen if s.method == "POST"]
    request = asn1_ocsp.OCSPRequest.load(post.body)
    [single] = request["tbs_request"]["request_list"]
    assert single["req_cert"]["serial_number"].native == lab.pki.leaf.cert.serial_number
    assert request["optional_signature"].native is None  # unsigned: no requestor identity
    assert [g.native for g in [request["tbs_request"]["requestor_name"]]] == [None]


# ------------------------------------------------------------------ E5-REV-01 / E5-REV-02


def test_ocsp_produced_during_the_operation_is_current(tmp_path: Path, server: LabServer, pdf: bytes) -> None:
    """E5-REV-01: the responder signs its answer AFTER the validation started (producedAt later
    than the instant captured at the start). Legitimate evidence: it must not be NOT_CURRENT."""
    lab = make_lab(tmp_path, server, leaf_ocsp=True)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))

    def respond_now(_request: bytes) -> bytes:  # producedAt = the responder's clock at signing
        now = dt.datetime.now(dt.UTC)
        return ocsp_response(
            lab.pki.leaf,
            lab.pki.ca,
            lab.pki.ca,
            this_update=now - dt.timedelta(seconds=1),
            next_update=now + dt.timedelta(hours=1),
        )

    server.routes["/ocsp"] = Route(respond=respond_now, delay=1.5)  # crosses a clock second
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on"))
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)
    report = run(vs.validate_pdf(signed, expected_sha256=sha256_hex(signed)))
    [sig] = report.signatures
    assert sig.checks["revocation"].status is CheckStatus.PASSED, sig.checks["revocation"]
    assert report.decision is Decision.VALID
    lab.server.routes["/ocsp"] = Route(respond=respond_now, delay=1.5)
    result = check(lab)  # CertificateService: same rule
    assert rev(result) == ("passed", None)


def test_late_evidence_revokes_an_earlier_signature(tmp_path: Path, server: LabServer, pdf: bytes) -> None:
    """E5-REV-02: signature 1's signer has no CRL DP; signature 2's signer points at the CA's CRL,
    which lists signer 1 as revoked. That CRL is only obtained while assessing signature 2, yet
    the proven revocation of signer 1 must not be ignored because of the evaluation order."""
    from support.netlab import lab_leaf

    lab = make_lab(tmp_path, server)
    first = lab_leaf(lab.pki.ca, "LAB SIGNER ONE")  # no CRL DP, no OCSP
    second = lab_leaf(lab.pki.ca, "LAB SIGNER TWO", crl_url=f"{lab.pki.base}/ca.crl")
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ca.crl"] = Route(body=crl(lab.pki.ca, (first.cert,)))
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on"))
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    from support.reports import pyhanko_signed

    once = pyhanko_signed(pdf, first, (lab.pki.ca,), "Sig1")
    twice = pyhanko_signed(once, second, (lab.pki.ca,), "Sig2")
    report = run(vs.validate_pdf(twice, expected_sha256=sha256_hex(twice)))
    first_sig, second_sig = report.signatures
    assert first_sig.checks["revocation"].status is CheckStatus.FAILED, first_sig.checks["revocation"]
    assert first_sig.checks["revocation"].code == C.REVOKED
    assert first_sig.decision is Decision.INVALID
    assert second_sig.checks["revocation"].status is CheckStatus.PASSED
    assert report.decision is Decision.INVALID
    # E6b: the later signature is a permitted change for the first one (modifications are
    # classified offline, in the definitive pass, with the same analysis as E6a)
    assert first_sig.checks["modifications"].status is CheckStatus.PASSED
    assert second_sig.checks["modifications"].status is CheckStatus.PASSED


# ------------------------------------------------------------------ E5-REV-03: cumulative accounting


def test_the_chunk_that_causes_a_rejection_is_counted(server: LabServer) -> None:
    server.routes["/big"] = Route(body=b"x" * 4096, chunked=True)

    async def go() -> tuple[int, int]:
        async with _client(server) as http:
            with pytest.raises(FetchFailed, match="too large"):
                await http.fetch(f"http://{HOST}:{server.port}/big", max_bytes=1024)
            return http.budget.raw, http.budget.decoded

    raw, decoded = run(go())
    assert raw > 1024  # delivered by the stream, counted although rejected
    assert decoded == 0  # nothing was kept


def test_an_exhausted_byte_budget_refuses_new_attempts(server: LabServer) -> None:
    server.routes["/a"] = Route(body=b"a" * 600, chunked=True)
    server.routes["/small"] = Route(body=b"s")

    async def go() -> int:
        async with _client(server, max_total_raw_bytes=1000) as http:
            base = f"http://{HOST}:{server.port}"
            assert await http.fetch(f"{base}/a", max_bytes=1024) == b"a" * 600
            with pytest.raises(FetchFailed, match=r"exhausted \(bytes\)"):
                await http.fetch(f"{base}/a", max_bytes=1024)  # counted, then over budget
            for _ in range(3):  # no further attempt, not even a tiny one
                with pytest.raises(FetchFailed, match=r"exhausted \(bytes\)"):
                    await http.fetch(f"{base}/small", max_bytes=1024)
            return http.budget.used

    assert run(go()) == 2
    assert [s.path for s in server.seen] == ["/a", "/a"]


def test_declared_length_beyond_the_remaining_budget_is_refused_unread(server: LabServer) -> None:
    server.routes["/a"] = Route(body=b"a" * 600)

    async def go() -> int:
        async with _client(server, max_total_raw_bytes=1000) as http:
            base = f"http://{HOST}:{server.port}"
            await http.fetch(f"{base}/a", max_bytes=1024)
            with pytest.raises(FetchFailed, match=r"bytes, declared"):
                await http.fetch(f"{base}/a", max_bytes=1024)
            return http.budget.raw

    assert run(go()) == 600  # the second body was never read


def test_repeated_oversized_responses_cannot_bypass_the_budget(server: LabServer) -> None:
    server.routes["/big"] = Route(body=b"x" * 3000, chunked=True)

    async def go() -> tuple[int, list[str]]:
        async with _client(server, max_total_raw_bytes=10_000, max_requests=20) as http:
            reasons: list[str] = []
            for _ in range(20):
                try:
                    await http.fetch(f"http://{HOST}:{server.port}/big", max_bytes=1024)
                except FetchFailed as exc:
                    reasons.append(str(exc))
            return http.budget.raw, reasons

    raw, reasons = run(go())
    assert raw <= 10_000 + 3000  # at most one chunk beyond the budget is ever counted
    assert len(server.seen) < 20  # the budget, not the attempt count, stopped it
    assert reasons[-1] == "validation fetch budget exhausted (bytes)"


# ------------------------------------------------------------------ E5-REV-04: DNS cancellation, candidates


def test_cancelled_dns_resolution_never_connects(server: LabServer, monkeypatch: pytest.MonkeyPatch) -> None:
    """The lookup runs in an executor thread (like getaddrinfo) and cannot be interrupted; its
    late result must be discarded: no resolution recorded, no socket, slots and semaphore freed."""
    import threading
    import time as _time

    server.routes["/x"] = Route(body=b"ok")
    finished = threading.Event()
    sockets: list[object] = []
    real_make = client_module.GuardedConnector._make_socket  # pyright: ignore[reportPrivateUsage]

    def counting_make(self: Any, addr_info: Any) -> Any:
        sockets.append(addr_info)
        return real_make(self, addr_info)

    monkeypatch.setattr(client_module.GuardedConnector, "_make_socket", counting_make)

    def blocking_lookup() -> list[str]:
        _time.sleep(0.5)  # the "system resolver", not cancellable
        finished.set()
        return ["127.0.0.1"]

    async def threaded_lookup(host: str) -> list[str]:
        return await asyncio.get_running_loop().run_in_executor(None, blocking_lookup)

    async def go() -> None:
        async with GuardedHttpClient(
            lab_policy(server.port), FetchLimits(concurrency=1), lookup=threaded_lookup
        ) as http:
            task = asyncio.create_task(http.fetch(f"http://{HOST}:{server.port}/x", max_bytes=10))
            await asyncio.sleep(0.1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            await asyncio.to_thread(finished.wait, 2)
            await asyncio.sleep(0.1)  # give a late result every chance to act
            resolver = http._resolver  # pyright: ignore[reportPrivateUsage]
            assert resolver is not None
            assert resolver.resolutions == {}  # the late answer was never recorded
            assert PROCESS_SLOTS.active == 0
            assert not http._semaphore.locked()  # pyright: ignore[reportPrivateUsage]

    run(go())
    assert finished.is_set()
    assert sockets == []
    assert server.seen == []


def test_multiple_candidates_are_each_checked_and_failed_sockets_closed(
    server: LabServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deterministic multi-candidate connection: the first candidate (127.0.0.2, nothing
    listening) is refused by the kernel, aiohttp moves to the next (127.0.0.1). Every candidate
    went through the socket factory, and every socket created is closed afterwards."""
    import ipaddress

    from support import netlab

    monkeypatch.setattr(netlab, "LAB_HOSTS", frozenset({"127.0.0.1", "127.0.0.2"}))
    server.routes["/x"] = Route(body=b"ok")
    created: list[socket.socket] = []
    real_make = client_module.GuardedConnector._make_socket  # pyright: ignore[reportPrivateUsage]

    def recording_make(self: Any, addr_info: Any) -> socket.socket:
        sock = real_make(self, addr_info)
        created.append(sock)
        return sock

    monkeypatch.setattr(client_module.GuardedConnector, "_make_socket", recording_make)
    policy = client_module.EgressPolicy(
        allowed_ports=frozenset({server.port}), extra_allowed_networks=(ipaddress.ip_network("127.0.0.0/30"),)
    )

    async def go() -> bytes:
        lookup = fake_lookup({HOST: ["127.0.0.2", "127.0.0.1"]})
        async with GuardedHttpClient(policy, lookup=lookup) as http:
            return await http.fetch(f"http://{HOST}:{server.port}/x", max_bytes=10)

    assert run(go()) == b"ok"
    assert len(created) == 2  # both candidates were tried, each through the factory
    assert all(s.fileno() == -1 for s in created)  # the refused one and the used one: closed
    assert len(server.seen) == 1


def test_collected_crl_revocation_is_not_hidden_by_a_collected_ocsp_good(
    tmp_path: Path, server: LabServer
) -> None:
    """Spike S1 with ONLINE evidence: the signer declares both an OCSP responder ("good") and a
    CRL DP (CRL lists it as revoked). certvalidator stops at the first "good"; only the
    complementary classification of the COLLECTED evidence, in the definitive pass, sees the
    proven revocation. Ignoring the collected evidence there would yield a false ``valid``."""
    from support.netlab import lab_leaf

    lab = make_lab(tmp_path, server)
    both = lab_leaf(
        lab.pki.ca, "LAB SIGNER BOTH", crl_url=f"{lab.pki.base}/ca.crl", ocsp_url=f"{lab.pki.base}/ocsp"
    )
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ca.crl"] = Route(body=crl(lab.pki.ca, (both.cert,)))
    server.routes["/ocsp"] = Route(body=ocsp_response(both, lab.pki.ca, lab.pki.ca))
    result = run(lab.certs.validate(both.der, list(lab.pki.chain)))
    assert {s.path for s in server.seen} >= {"/ocsp", "/ca.crl"}  # both were collected
    assert rev(result) == ("failed", C.REVOKED)
    assert result["decision"] == "invalid"


def test_two_phase_contract_of_an_online_pdf_validation(
    tmp_path: Path, server: LabServer, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Collection (with fetchers) then ONE definitive offline pass: no fetchers, one explicit
    instant for every signature, all collected evidence available, and that very instant is the
    one reported and persisted."""
    from signport_engine.validation import service as service_module

    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    calls: list[dict[str, Any]] = []
    real = service_module.assess_pdf_signatures

    async def spy(pdf_bytes: bytes, **kw: Any) -> Any:
        calls.append(kw)
        return await real(pdf_bytes, **kw)

    monkeypatch.setattr(service_module, "assess_pdf_signatures", spy)
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on"))
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)
    report = run(vs.validate_pdf(signed, expected_sha256=sha256_hex(signed)))
    collection, definitive = calls
    assert collection["fetchers"] is not None
    assert definitive.get("fetchers") is None  # the definitive pass never touches the network
    collected = definitive["collected"]
    assert {hashlib.sha256(c).hexdigest() for c in collected.crls} == {
        hashlib.sha256(server.routes[p].body).hexdigest() for p in ("/root.crl", "/ca.crl")
    }
    assert definitive["moment"] >= collection["moment"]
    assert report.decision is Decision.VALID
    assert report.created_at == definitive["moment"]
    assert report.checked_at == definitive["moment"]
    stored = vs.get(report.validation_id)
    assert stored.created_at == definitive["moment"]
    assert stored.checked_at == definitive["moment"]


def test_a_failed_collection_still_evaluates_the_gathered_evidence(
    tmp_path: Path, server: LabServer, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The collection pass breaks AFTER obtaining a CRL that revokes the signer: the definitive
    evaluation still runs on what was gathered, so the proven revocation is reported."""
    from signport_engine.network.fetchers import GuardedFetchers
    from signport_engine.validation.certificate import ValidationExecutionError

    lab = make_lab(tmp_path, server)
    server.routes["/root.crl"] = Route(body=crl(lab.pki.root))
    server.routes["/ca.crl"] = Route(body=crl(lab.pki.ca, (lab.pki.leaf.cert,)))
    real = GuardedFetchers.collect_crls

    async def collect_then_break(self: GuardedFetchers, certificates: Any) -> None:
        await real(self, certificates)
        raise ValidationExecutionError("simulated collection failure")

    monkeypatch.setattr(GuardedFetchers, "collect_crls", collect_then_break)
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on"))
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)
    report = run(vs.validate_pdf(signed, expected_sha256=sha256_hex(signed)))
    assert report.decision is Decision.INVALID
    [sig] = report.signatures
    assert sig.checks["revocation"].code == C.REVOKED
    assert rev(check(lab)) == ("failed", C.REVOKED)  # CertificateService: same rule


# ------------------------------------------------------------------ final review: definitive exhaustion


def _queued_after_exhaustion(server: LabServer, **limits: Any) -> tuple[list[bytes | BaseException], int]:
    """The first request exhausts the raw budget while the second one is still WAITING (for the
    per-validation semaphore or the process slot, depending on ``limits``)."""
    server.routes["/big"] = Route(body=b"x" * 1200, chunked=True, delay=0.2)
    server.routes["/small"] = Route(body=b"s")

    async def go() -> tuple[list[bytes | BaseException], int]:
        async with _client(server, max_total_raw_bytes=1000, **limits) as http:
            base = f"http://{HOST}:{server.port}"
            first = asyncio.create_task(http.fetch(f"{base}/big", max_bytes=4096))
            await asyncio.sleep(0.05)
            second = asyncio.create_task(http.fetch(f"{base}/small", max_bytes=4096))
            results = await asyncio.gather(first, second, return_exceptions=True)
            return list(results), http.budget.used

    return run(go())


@pytest.mark.parametrize(
    "limits",
    [{"concurrency": 1}, {"concurrency": 4, "process_concurrency": 1}],
    ids=["semaphore", "process-slot"],
)
def test_a_waiting_request_never_connects_after_the_budget_is_exhausted(
    server: LabServer, limits: dict[str, Any]
) -> None:
    results, used = _queued_after_exhaustion(server, **limits)
    assert all(isinstance(r, FetchFailed) and "exhausted (bytes)" in str(r) for r in results), results
    assert [s.path for s in server.seen] == ["/big"]  # the waiting request never connected
    assert used == 2  # each attempt counted exactly once
    assert PROCESS_SLOTS.active == 0


def test_decoded_exhaustion_before_raw_is_definitive(server: LabServer) -> None:
    server.routes["/a"] = Route(body=b"a" * 600)
    server.routes["/small"] = Route(body=b"s")

    async def go() -> tuple[int, int, int]:
        async with _client(server, max_total_raw_bytes=10**6, max_total_decoded_bytes=1000) as http:
            base = f"http://{HOST}:{server.port}"
            assert await http.fetch(f"{base}/a", max_bytes=4096) == b"a" * 600
            with pytest.raises(FetchFailed, match=r"exhausted \(decoded bytes\)"):
                await http.fetch(f"{base}/a", max_bytes=4096)  # would exceed the decoded budget
            for _ in range(2):  # definitive: not even a 1-byte response afterwards
                with pytest.raises(FetchFailed, match="exhausted"):
                    await http.fetch(f"{base}/small", max_bytes=4096)
            return http.budget.used, http.budget.decoded, http.budget.raw

    used, decoded, raw = run(go())
    assert [s.path for s in server.seen] == ["/a", "/a"]  # no connection after exhaustion
    assert used == 2
    assert decoded == 600  # the rejected bytes were never delivered
    assert raw == 1200  # but they were received and counted


def test_the_pdf_analysis_runs_once_for_both_passes(
    tmp_path: Path, server: LabServer, pdf: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """E6b keeps the E5 two-phase model: the offline structural analysis runs ONCE, before the
    online collection pass, and both passes reuse it (no redundant analysis)."""
    from signport_engine.pdf import prior_signatures as pdfsig

    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)  # E6a also uses the analysis: before counting
    calls: list[int] = []
    real = pdfsig.analyse_document

    def counting(pdf_bytes: bytes, **kw: Any) -> Any:
        calls.append(len(pdf_bytes))
        return real(pdf_bytes, **kw)

    monkeypatch.setattr(pdfsig, "analyse_document", counting)
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "engine2", ENGINE_REVOCATION_FETCH="on"))
    vs = ValidationService(engine, _trust(lab), network=lab.options())
    report = run(vs.validate_pdf(signed, expected_sha256=sha256_hex(signed)))
    assert report.decision is Decision.VALID
    assert calls == [len(signed)]


def _online(tmp_path: Path, lab: Any) -> ValidationService:
    from support.engine import engine_env

    engine = service(engine_env(tmp_path / "online", ENGINE_REVOCATION_FETCH="on"))
    return ValidationService(engine, _trust(lab), network=lab.options())


def test_a_structurally_rejected_document_makes_no_external_request(
    tmp_path: Path, server: LabServer, pdf: bytes
) -> None:
    """E6b-R05: a document rejected at document level (here a duplicated /Fields reference) is
    refused before the online collection pass: no request at all."""
    from support.signed_pdfs import rewrite

    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    signed = signed_pdf(pdf, lab.pki.leaf, lab.pki.chain)

    def duplicate(writer: Any) -> None:
        form = writer.root["/AcroForm"]["/Fields"]
        form.append(form[0])
        writer.update_container(form)

    doc = rewrite(signed, duplicate)
    with pytest.raises(EngineError) as err:
        run(_online(tmp_path, lab).validate_pdf(doc, expected_sha256=sha256_hex(doc)))
    assert err.value.code is ErrorCode.DOCUMENT_INVALID
    assert server.seen == []


def test_a_signature_with_broken_integrity_makes_no_external_request(
    tmp_path: Path, server: LabServer, pdf: bytes
) -> None:
    """E6b-R05: revocation evidence cannot change the verdict of a signature whose bytes do not
    match, so the collection pass does not fetch for it."""
    lab = make_lab(tmp_path, server)
    serve_good_crls(lab)
    tampered = bytearray(signed_pdf(pdf, lab.pki.leaf, lab.pki.chain))
    pos = bytes(tampered).rindex(b"/Adobe.PPKLite") + len(b"/Adobe.PPKLit")  # covered /Filter
    tampered[pos : pos + 1] = b"f"
    doc = bytes(tampered)
    report = run(_online(tmp_path, lab).validate_pdf(doc, expected_sha256=sha256_hex(doc)))
    [s] = report.signatures
    assert s.checks["integrity"].code == "DIGEST_MISMATCH"
    assert report.decision is Decision.INVALID
    assert server.seen == []
