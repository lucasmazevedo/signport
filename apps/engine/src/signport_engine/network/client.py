# SPDX-License-Identifier: AGPL-3.0-or-later
"""Guarded HTTP client for revocation evidence (E5c).

Connection path (NET-R02). No forbidden address ever reaches the TCP connect:
1. ``GuardedResolver``: one controlled resolution per connection (``use_dns_cache=False``,
   ``force_close=True``). EVERY answer must be allowed or the whole resolution is refused.
   Each resolution is recorded as one immutable set, per host. IP literals never reach the
   resolver (aiohttp skips it); the URL policy has already checked them.
2. ``GuardedConnector._wrap_create_connection``, BEFORE connecting: every candidate address
   aiohttp is about to try (all Happy Eyeballs candidates) must be allowed AND belong to one
   single recorded resolution of that very host (or be the URL's own IP literal).
3. ``socket_factory`` (public aiohttp/aiohappyeyeballs hook), for each socket Happy Eyeballs
   creates: the target is checked again against the host bound to this connection attempt
   (a ``ContextVar``, inherited by the racing tasks). A refusal creates no socket.
4. After the TCP (and TLS) connection and BEFORE any byte of the HTTP request: the effective
   peer must be one of the candidates of that call. Otherwise the transport is closed.
Steps 2 and 4 hook aiohttp's private ``_wrap_create_connection`` (aiohttp pinned to 3.14.5);
a test fails if that hook stops being called.

- Hostname, Host header, SNI and TLS verification are aiohttp's: it connects to the resolved
  IP and keeps the URL host for SNI and hostname checks (system CA store, for the TRANSPORT
  only; signature trust remains the explicit bundle).
- No redirects (``allow_redirects=False``; any 3xx is a failure), no environment proxies
  (``trust_env=False``), no cookies.
- No compression (NET-R04): ``Accept-Encoding: identity`` is requested, ``auto_decompress``
  is off and any other ``Content-Encoding`` is refused. Nothing is ever inflated.
- Sizes (NET-R03, E5-REV-03): ``Content-Length`` is checked first, against the per-response
  limit and against what is left of the cumulative per-validation budget (refused unread).
  While streaming, every body chunk the stream delivers is counted in the RAW budget before
  anything else, including the chunk that causes a rejection; only kept bytes count as
  delivered (DECODED). Exhausting either budget is definitive for the validation: it refuses
  every new attempt, and it is checked again right before connecting, after any wait for the
  semaphore or the process slot (``_Budget.ensure_open``), without counting the attempt twice.
  Counted: HTTP body bytes as delivered by aiohttp (after chunked de-framing). Not counted, and
  not part of the guarantee: status line and headers (bounded by aiohttp's parser limits), chunk
  framing, TLS/TCP overhead, request bytes, DNS, and the read-ahead aiohttp buffers for a
  connection but never hands over (bounded per connection by its stream buffer; connections are
  closed after each response). Overshoot of the counters is bounded by one chunk per in-flight
  request.
- Time (NET-R05): one deadline per validation covers everything (waiting for the process
  slot and the per-validation semaphore, DNS, connect, TLS, read); each request also has its
  own timeout. Attempts are counted when they start, successful or not. The process-wide
  concurrency limit is ONE counter shared by every client, service and session of the process.
- Sessions and connections are always closed, including on cancellation.
"""

import asyncio
import contextvars
import ipaddress
import socket
import ssl
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from types import TracebackType
from typing import Any, Self

import aiohttp
from aiohttp.abc import AbstractResolver, ResolveResult

from signport_engine.network.policy import EgressDenied, EgressPolicy

Lookup = Callable[[str], Awaitable[list[str]]]
MIB = 1024 * 1024
_CHUNK = 64 * 1024  # largest body chunk handed over by the stream at once


class FetchFailed(Exception):
    """Evidence could not be obtained (network, policy, size, timeout, budget). Never a verdict."""


@dataclass(frozen=True)
class FetchLimits:
    request_timeout: float = 10.0
    total_timeout: float = 30.0
    concurrency: int = 4  # per validation
    max_requests: int = 20  # per validation (attempts)
    max_crl_bytes: int = 16 * MIB
    max_ocsp_bytes: int = 256 * 1024
    max_total_raw_bytes: int = 32 * MIB  # per validation, every response together
    max_total_decoded_bytes: int = 32 * MIB  # per validation; equals raw while compression is off
    process_concurrency: int = 16
    max_redirects: int = 0  # fixed: redirects are never followed

    def __post_init__(self) -> None:
        if self.max_redirects != 0:
            raise ValueError("redirects are never followed")
        if (
            min(self.request_timeout, self.total_timeout) <= 0
            or min(self.concurrency, self.max_requests, self.process_concurrency) < 1
        ):
            raise ValueError("invalid fetch limits")
        if min(self.max_total_raw_bytes, self.max_total_decoded_bytes) < 1:
            raise ValueError("invalid fetch limits")


class _ProcessSlots:
    """One counter for the whole process, whatever client, service or session asks."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = 0

    def try_acquire(self, limit: int) -> bool:
        with self._lock:
            if self.active >= limit:
                return False
            self.active += 1
            return True

    def release(self) -> None:
        with self._lock:
            self.active -= 1


PROCESS_SLOTS = _ProcessSlots()
# The host a connection attempt is for; inherited by the Happy Eyeballs racing tasks.
_CONNECT_HOST: contextvars.ContextVar[tuple[str, frozenset[str]] | None] = contextvars.ContextVar(
    "signport_connect_host", default=None
)


async def _system_lookup(host: str) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [str(info[4][0]) for info in infos]


def _canonical(address: str) -> str:
    """Canonical text of an address; a zone identifier is kept so the policy refuses it."""
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        raise EgressDenied("malformed address") from None


class GuardedResolver(AbstractResolver):
    """The only resolver used by the client. Records each resolution, per host."""

    def __init__(self, policy: EgressPolicy, *, timeout: float, lookup: Lookup | None = None) -> None:
        self._policy = policy
        self._timeout = timeout
        self._lookup = lookup or _system_lookup
        self.resolutions: dict[str, list[frozenset[str]]] = {}

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        try:
            async with asyncio.timeout(self._timeout):
                answers = await self._lookup(host)
        except TimeoutError:
            raise FetchFailed("DNS timeout") from None
        except OSError:
            raise FetchFailed("DNS failure") from None
        addresses = self._policy.check_addresses(answers)  # every answer, or nothing
        self.resolutions.setdefault(host.lower(), []).append(frozenset(str(a) for a in addresses))
        return [
            ResolveResult(
                hostname=host,
                host=str(a),
                port=port,
                family=socket.AF_INET6 if a.version == 6 else socket.AF_INET,
                proto=0,
                flags=socket.AI_NUMERICHOST,
            )
            for a in addresses
        ]

    async def close(self) -> None:
        return None


class GuardedConnector(aiohttp.TCPConnector):
    """Checks every candidate before connecting, every socket as it is created, and the
    effective peer before the request is sent (see the module docstring)."""

    def __init__(self, *, policy: EgressPolicy, resolver: GuardedResolver, **kwargs: Any) -> None:
        super().__init__(resolver=resolver, socket_factory=self._make_socket, **kwargs)
        self._policy = policy
        self._guarded_resolver = resolver

    def precheck(self, host: str, candidates: list[str]) -> frozenset[str]:
        """All candidates allowed and taken from ONE resolution of this host (or the literal)."""
        name = host.strip("[]").lower()
        wanted = frozenset(_canonical(c) for c in candidates)
        if not wanted:
            raise FetchFailed("no connection candidates")
        self._policy.check_addresses(sorted(wanted))
        try:
            literal = _canonical(name)
        except EgressDenied:
            literal = None
        if literal is not None and wanted == frozenset({literal}):
            return wanted  # an IP-literal URL, already checked by the URL policy
        if not any(wanted <= r for r in self._guarded_resolver.resolutions.get(name, [])):
            raise FetchFailed("connection candidate was not authorised by the resolver")
        return wanted

    def _make_socket(self, addr_info: Any) -> socket.socket:
        family, type_, proto, _, sockaddr = addr_info
        bound = _CONNECT_HOST.get()
        try:
            if bound is None:
                raise FetchFailed("connection attempt outside a guarded request")
            if family == socket.AF_INET6 and len(sockaddr) > 3 and sockaddr[3]:
                raise EgressDenied("zone identifiers are not allowed")
            address = _canonical(str(sockaddr[0]))
            self._policy.check_addresses([address])
            if address not in bound[1]:
                raise FetchFailed("socket target was not authorised for this request")
        except (FetchFailed, EgressDenied) as exc:
            raise ConnectionRefusedError(f"egress guard: {exc}") from None  # no socket created
        return socket.socket(family=family, type=type_, proto=proto)

    async def _wrap_create_connection(  # type: ignore[override]
        self, *args: Any, addr_infos: list[Any], req: Any, **kwargs: Any
    ) -> Any:
        host = str(req.url.raw_host or "")
        candidates = self.precheck(host, [str(info[4][0]) for info in addr_infos])
        token = _CONNECT_HOST.set((host, candidates))
        try:
            transport, protocol = await super()._wrap_create_connection(
                *args, addr_infos=addr_infos, req=req, **kwargs
            )
        finally:
            _CONNECT_HOST.reset(token)
        try:
            peer = transport.get_extra_info("peername")
            if not peer:
                raise FetchFailed("connection peer unknown")
            if _canonical(str(peer[0])) not in candidates:
                raise FetchFailed("connection peer was not authorised by the resolver")
        except BaseException:
            transport.close()
            raise
        return transport, protocol


@dataclass
class _Budget:
    """Per-validation budget. Only touched from the event loop thread and never across an
    ``await`` between check and update, so it is consistent under concurrent requests."""

    limits: FetchLimits
    deadline: float = field(default=0.0)
    used: int = 0
    raw: int = 0
    decoded: int = 0
    exhausted: str | None = None  # once set, definitive for this validation

    def __post_init__(self) -> None:
        self.deadline = time.monotonic() + self.limits.total_timeout

    def take(self) -> float:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise FetchFailed("validation fetch budget exhausted (time)")
        if self.used >= self.limits.max_requests:
            raise FetchFailed("validation fetch budget exhausted (requests)")
        self.ensure_open()  # no new attempt once a byte budget is exhausted
        self.used += 1  # an attempt counts whether or not it succeeds
        return remaining

    def ensure_open(self) -> None:
        """Checked again right before connecting: a request that waited (semaphore, process slot)
        while another one exhausted a byte budget never connects. Counts nothing."""
        if self.exhausted is None and self.raw >= self.limits.max_total_raw_bytes:
            self.exhausted = "validation fetch budget exhausted (bytes)"
        if self.exhausted is None and self.decoded >= self.limits.max_total_decoded_bytes:
            self.exhausted = "validation fetch budget exhausted (decoded bytes)"
        if self.exhausted is not None:
            raise FetchFailed(self.exhausted)

    def remaining_raw(self) -> int:
        return self.limits.max_total_raw_bytes - self.raw

    def count_raw(self, received: int) -> None:
        """Every body byte the stream delivered counts, INCLUDING a chunk that is then rejected."""
        self.raw += received
        if self.raw > self.limits.max_total_raw_bytes:
            self.exhausted = self.exhausted or "validation fetch budget exhausted (bytes)"
            raise FetchFailed("validation fetch budget exhausted (bytes)")

    def count_decoded(self, kept: int) -> None:
        if self.decoded + kept > self.limits.max_total_decoded_bytes:
            # The excess is rejected (never delivered), but the exhaustion is definitive.
            self.exhausted = self.exhausted or "validation fetch budget exhausted (decoded bytes)"
            raise FetchFailed("validation fetch budget exhausted (decoded bytes)")
        self.decoded += kept


class GuardedHttpClient:
    """Async context manager; one instance per validation (its budget is per validation)."""

    def __init__(
        self,
        policy: EgressPolicy | None = None,
        limits: FetchLimits | None = None,
        *,
        lookup: Lookup | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.policy = policy or EgressPolicy()
        self.limits = limits or FetchLimits()
        self._lookup = lookup
        self._ssl = ssl_context or ssl.create_default_context()
        self._session: aiohttp.ClientSession | None = None
        self._resolver: GuardedResolver | None = None
        self.budget = _Budget(self.limits)
        self._semaphore = asyncio.Semaphore(self.limits.concurrency)
        self.attempted_urls: list[str] = []  # in memory only; never logged or reported

    async def __aenter__(self) -> Self:
        self._resolver = GuardedResolver(
            self.policy, timeout=self.limits.request_timeout, lookup=self._lookup
        )
        connector = GuardedConnector(
            policy=self.policy,
            resolver=self._resolver,
            use_dns_cache=False,
            force_close=True,
            limit=self.limits.concurrency,
            ssl=self._ssl,
        )
        timeout = aiohttp.ClientTimeout(
            total=self.limits.request_timeout,
            connect=self.limits.request_timeout,
            sock_connect=self.limits.request_timeout,
            sock_read=self.limits.request_timeout,
        )
        self._session = aiohttp.ClientSession(
            connector=connector,
            trust_env=False,  # never HTTP(S)_PROXY / NO_PROXY / .netrc
            cookie_jar=aiohttp.DummyCookieJar(),
            auto_decompress=False,
            timeout=timeout,
            headers={"User-Agent": "SignPort-Engine", "Accept-Encoding": "identity"},
        )
        return self

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        session, self._session = self._session, None
        if session is not None:
            await asyncio.shield(session.close())

    @property
    def connector(self) -> GuardedConnector:
        assert self._session is not None  # noqa: S101
        connector = self._session.connector
        assert isinstance(connector, GuardedConnector)  # noqa: S101
        return connector

    async def _acquire_process_slot(self) -> None:
        while not PROCESS_SLOTS.try_acquire(self.limits.process_concurrency):
            await asyncio.sleep(0.01)  # bounded by the validation deadline around it

    async def fetch(
        self,
        url: str,
        *,
        max_bytes: int,
        method: str = "GET",
        body: bytes | None = None,
        content_type: str | None = None,
        accept: str | None = None,
    ) -> bytes:
        if self._session is None or self._resolver is None:
            raise RuntimeError("client not entered")
        try:
            self.policy.check_url(url)
        except EgressDenied as exc:
            raise FetchFailed(f"egress policy: {exc}") from None
        remaining = self.budget.take()
        self.attempted_urls.append(url)
        overall = asyncio.timeout(remaining)  # waits + DNS + connect + TLS + read
        try:
            async with overall:
                await self._acquire_process_slot()
                try:
                    async with self._semaphore, asyncio.timeout(self.limits.request_timeout):
                        self.budget.ensure_open()  # after every wait, before connecting
                        return await self._request(url, method, body, content_type, accept, max_bytes)
                finally:
                    PROCESS_SLOTS.release()
        except FetchFailed:
            raise
        except EgressDenied as exc:
            raise FetchFailed(f"egress policy: {exc}") from None
        except TimeoutError:
            if overall.expired():
                raise FetchFailed("validation fetch budget exhausted (time)") from None
            raise FetchFailed("timeout") from None
        except (aiohttp.ClientError, ssl.SSLError, OSError, ValueError) as exc:
            raise FetchFailed(f"transport: {type(exc).__name__}") from None

    async def _request(
        self,
        url: str,
        method: str,
        body: bytes | None,
        content_type: str | None,
        accept: str | None,
        max_bytes: int,
    ) -> bytes:
        assert self._session is not None  # noqa: S101
        headers = {k: v for k, v in (("Content-Type", content_type), ("Accept", accept)) if v}
        async with self._session.request(
            method, url, data=body, headers=headers, allow_redirects=False
        ) as resp:
            if resp.status != 200:
                raise FetchFailed(
                    f"HTTP status {resp.status}"
                    + (" (redirects are not followed)" if 300 <= resp.status < 400 else "")
                )
            encoding = (resp.headers.get("Content-Encoding") or "identity").strip().lower()
            if encoding != "identity":
                raise FetchFailed("unsupported content encoding (compression is disabled)")
            declared = resp.content_length
            if declared is not None and declared > max_bytes:
                raise FetchFailed("response too large (declared)")
            if declared is not None and declared > self.budget.remaining_raw():
                raise FetchFailed("validation fetch budget exhausted (bytes, declared)")  # unread
            out = bytearray()
            async for chunk in resp.content.iter_chunked(_CHUNK):
                self.budget.count_raw(len(chunk))  # counted first, even if it is then rejected
                if len(out) + len(chunk) > max_bytes:
                    raise FetchFailed("response too large")
                self.budget.count_decoded(len(chunk))
                out += chunk
            return bytes(out)
