# SPDX-License-Identifier: AGPL-3.0-or-later
"""Egress policy (E5c): which URLs may be fetched and which addresses may be connected to.

Threat model: CRL distribution points and OCSP URLs come from certificates, which are attacker
controlled. Without controls they would make the Engine an SSRF proxy (internal services, cloud
metadata at 169.254.169.254, loopback admin ports, LAN hosts) and a DNS-rebinding target.

Rules:
- URL: ``http`` or ``https`` only; no user info; host present, at most 253 characters and
  IDNA-normalisable; port 80/443 only (tests may widen it explicitly); at most 2048 bytes; no
  fragments. A host written as an IP literal is checked here, because aiohttp does not consult
  the resolver for literals. Legacy numeric forms (``2130706433``, ``0x7f.1``, ``127.1``) are
  refused outright.
- Address (NET-R01): an allowlist, not ``is_global`` alone.
  - IPv4: ``is_global`` AND outside an explicit list of special-purpose ranges (private, CGNAT,
    loopback, link-local, documentation, benchmarking, AS112, AMT, 6to4 relay, multicast,
    reserved, broadcast).
  - IPv6: native global unicast only, i.e. inside ``2000::/3`` AND outside the special ranges
    within it (IETF protocol assignments ``2001::/23`` including Teredo, 6to4 ``2002::/16``,
    documentation ``2001:db8::/32`` and ``3fff::/20``). Everything outside ``2000::/3`` is
    refused (unspecified, loopback, IPv4-compatible, NAT64 ``64:ff9b::/96`` and
    ``64:ff9b:1::/48``, discard-only, ULA, link/site-local, multicast, SRv6 ``5f00::/16``).
  - IPv4-mapped IPv6 (``::ffff:a.b.c.d``) is normalised and the IPv4 address is checked.
    IPv4-compatible, 6to4, Teredo and NAT64 forms are refused outright, never normalised.
  - Zone identifiers (``fe80::1%eth0``, a non-zero ``scope_id``) are refused.
  - Every address a name resolves to must be allowed (one bad answer rejects all).
  Limitation: network-specific NAT64 prefixes (RFC 6052 "NSP") cannot be recognised here;
  infrastructure egress filtering (P8) remains necessary as the outer layer.
"""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_URL_BYTES = 2048
_LEGACY_NUMERIC_HOST = re.compile(r"^(0x[0-9a-f]+|[0-9]+)(\.(0x[0-9a-f]+|[0-9]+)){0,3}$", re.IGNORECASE)

_V4_BLOCKED: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.IPv4Network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",  # CGNAT
        "127.0.0.0/8",
        "169.254.0.0/16",  # link-local, cloud metadata
        "172.16.0.0/12",
        "192.0.0.0/24",  # IETF protocol assignments
        "192.0.2.0/24",  # documentation
        "192.31.196.0/24",  # AS112
        "192.52.193.0/24",  # AMT
        "192.88.99.0/24",  # 6to4 relay anycast (deprecated)
        "192.168.0.0/16",
        "192.175.48.0/24",  # AS112 direct delegation
        "198.18.0.0/15",  # benchmarking
        "198.51.100.0/24",  # documentation
        "203.0.113.0/24",  # documentation
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved, broadcast
    )
)
_V6_GLOBAL_UNICAST = ipaddress.IPv6Network("2000::/3")
_V6_BLOCKED: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(n)
    for n in (
        "2001::/23",  # IETF protocol assignments: Teredo 2001::/32, benchmarking, ORCHID...
        "2001:db8::/32",  # documentation
        "2002::/16",  # 6to4
        "3fff::/20",  # documentation (RFC 9637)
    )
)
# Refused outright (outside 2000::/3 anyway; listed so the intent is explicit and tested).
TRANSLATION_PREFIXES: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.IPv6Network(n) for n in ("::/96", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32")
)


class EgressDenied(Exception):
    """A URL or an address is outside the egress policy. The message is safe to log."""


@dataclass(frozen=True)
class EgressPolicy:
    allowed_ports: frozenset[int] = frozenset({80, 443})
    # Test-only escape hatch for controlled local servers. Never configurable from the
    # environment; production code always uses the default (empty).
    extra_allowed_networks: tuple[IPNetwork, ...] = field(default=())

    def address_allowed(self, address: IPAddress) -> bool:
        if isinstance(address, ipaddress.IPv6Address):
            if address.scope_id:
                return False  # zone identifiers are never allowed
            if address.ipv4_mapped is not None:
                return self.address_allowed(address.ipv4_mapped)
        if any(address in net for net in self.extra_allowed_networks):
            return True
        if isinstance(address, ipaddress.IPv4Address):
            return bool(address.is_global) and not any(address in net for net in _V4_BLOCKED)
        return (
            address in _V6_GLOBAL_UNICAST
            and not any(address in net for net in _V6_BLOCKED)
            and bool(address.is_global)
        )

    def check_addresses(self, addresses: Iterable[str]) -> list[IPAddress]:
        """All of them must be allowed; an empty answer is refused."""
        parsed: list[IPAddress] = []
        for raw in addresses:
            try:
                parsed.append(ipaddress.ip_address(raw))  # a zone identifier stays and is refused
            except ValueError:
                raise EgressDenied("resolver returned a malformed address") from None
        if not parsed:
            raise EgressDenied("name did not resolve")
        if not all(self.address_allowed(a) for a in parsed):
            raise EgressDenied("name resolves to a forbidden address")
        return parsed

    def check_url(self, url: str) -> tuple[str, int, str]:
        """Return (scheme, port, normalised host) or raise EgressDenied."""
        if len(url.encode("utf-8", "surrogatepass")) > MAX_URL_BYTES:
            raise EgressDenied("URL too long")
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            raise EgressDenied("malformed URL") from None
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise EgressDenied("scheme not allowed")
        if parts.username is not None or parts.password is not None or "@" in parts.netloc:
            raise EgressDenied("credentials in URL")
        if parts.fragment:
            raise EgressDenied("fragment not allowed")
        host = parts.hostname
        if not host:
            raise EgressDenied("URL without host")
        effective_port = port if port is not None else (443 if scheme == "https" else 80)
        if effective_port not in self.allowed_ports:
            raise EgressDenied("port not allowed")
        try:
            literal: IPAddress | None = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            if not self.address_allowed(literal):
                raise EgressDenied("address not allowed")
            return scheme, effective_port, host
        if _LEGACY_NUMERIC_HOST.fullmatch(host):
            raise EgressDenied("non-canonical numeric host")
        try:
            normalised = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise EgressDenied("host is not a valid name") from None
        if len(normalised) > 253 or not all(
            0 < len(label) <= 63 for label in normalised.rstrip(".").split(".")
        ):
            raise EgressDenied("host is not a valid name")
        return scheme, effective_port, normalised
