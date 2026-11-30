# SPDX-License-Identifier: AGPL-3.0-or-later
"""E5c: egress policy (addresses and URLs). Pure logic, no network."""

import ipaddress

import pytest

from signport_engine.network.policy import TRANSLATION_PREFIXES, EgressDenied, EgressPolicy

POLICY = EgressPolicy()

FORBIDDEN = [
    "127.0.0.1",
    "127.255.255.254",
    "0.0.0.0",  # noqa: S104 - an address under test, not a bind
    "0.1.2.3",
    "10.1.2.3",
    "172.16.0.1",
    "192.168.1.1",
    "100.64.0.1",  # CGNAT
    "169.254.169.254",  # cloud metadata
    "192.0.0.8",
    "192.0.2.1",
    "198.18.0.1",
    "198.51.100.1",
    "203.0.113.1",
    "224.0.0.1",
    "239.255.255.250",
    "240.0.0.1",
    "255.255.255.255",
    "::",
    "::1",
    "fe80::1",
    "fc00::1",
    "fd12:3456::1",
    "ff02::1",
    "2001:db8::1",
    "100::1",
    "::ffff:127.0.0.1",  # IPv4-mapped
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:100.64.0.1",  # mapped CGNAT
    # NET-R01: translation / tunnelling forms are refused outright, even with a public IPv4
    "::127.0.0.1",  # deprecated IPv4-compatible
    "::8.8.8.8",
    "2002:7f00:1::1",  # 6to4 embedding 127.0.0.1
    "2002:808:808::1",  # 6to4 embedding 8.8.8.8
    "64:ff9b::a00:1",  # NAT64 embedding 10.0.0.1
    "64:ff9b::808:808",  # NAT64 embedding 8.8.8.8
    "64:ff9b:1::808:808",  # local-use NAT64
    "2001:0:4136:e378:8000:63bf:f5ff:fffe",  # Teredo whose client is 10.0.0.1
    "2001:0:4136:e378:8000:63bf:f7f7:f7f7",  # Teredo whose client is 8.8.8.8
    "2001:2::1",  # benchmarking
    "2001:20::1",  # ORCHIDv2
    "3fff::1",  # documentation (RFC 9637)
    "5f00::1",  # SRv6 SIDs
    "4000::1",  # outside 2000::/3
    "192.31.196.1",  # AS112
    "192.52.193.1",  # AMT
    "192.88.99.1",  # 6to4 relay
    "192.175.48.1",  # AS112
]
ALLOWED = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "2a00:1450:4001::1", "::ffff:8.8.8.8"]


@pytest.mark.parametrize("address", FORBIDDEN)
def test_forbidden_addresses(address: str) -> None:
    assert not POLICY.address_allowed(ipaddress.ip_address(address))


@pytest.mark.parametrize("address", ALLOWED)
def test_public_addresses(address: str) -> None:
    assert POLICY.address_allowed(ipaddress.ip_address(address))


def test_ipv4_mapped_is_normalised_and_translation_forms_are_refused() -> None:
    assert POLICY.address_allowed(ipaddress.ip_address("::ffff:8.8.8.8"))
    assert not POLICY.address_allowed(ipaddress.ip_address("::ffff:10.0.0.1"))
    for net in TRANSLATION_PREFIXES:  # whatever IPv4 they embed
        assert not POLICY.address_allowed(net[0x08080808 % net.num_addresses])


def test_translation_prefixes_are_blocked_explicitly_not_by_is_global() -> None:
    """NET-R01: the decision must not rest on ``is_global`` alone. Every translation prefix is
    either outside the 2000::/3 allowlist or inside the explicit blocklist."""
    from signport_engine.network import policy

    inside = policy._V6_GLOBAL_UNICAST  # pyright: ignore[reportPrivateUsage]
    blocked = policy._V6_BLOCKED  # pyright: ignore[reportPrivateUsage]
    for net in TRANSLATION_PREFIXES:
        assert not net.subnet_of(inside) or any(net.subnet_of(b) for b in blocked), net


def test_zone_identifiers_are_refused() -> None:
    assert not POLICY.address_allowed(ipaddress.ip_address("2606:4700:4700::1111%eth0"))
    with pytest.raises(EgressDenied):
        POLICY.check_addresses(["2606:4700:4700::1111%eth0"])
    with pytest.raises(EgressDenied):
        POLICY.check_url("http://[2606:4700:4700::1111%25eth0]/x.crl")


def test_is_global_alone_is_not_the_criterion() -> None:
    """Addresses ipaddress reports as global but which the policy still refuses."""
    for raw in ("2001:20::1", "192.31.196.1", "192.52.193.1", "192.175.48.1", "2001:3::1"):
        address = ipaddress.ip_address(raw)
        assert address.is_global, raw
        assert not POLICY.address_allowed(address), raw


def test_every_resolved_address_must_be_allowed() -> None:
    assert [str(a) for a in POLICY.check_addresses(["8.8.8.8", "1.1.1.1"])] == ["8.8.8.8", "1.1.1.1"]
    for answer in (["8.8.8.8", "10.0.0.1"], ["169.254.169.254"], [], ["not-an-ip"], ["::ffff:127.0.0.1"]):
        with pytest.raises(EgressDenied):
            POLICY.check_addresses(answer)


@pytest.mark.parametrize(
    "url",
    [
        "ftp://crl.example.com/x.crl",
        "file:///etc/passwd",
        "ldap://crl.example.com/cn=x",
        "gopher://crl.example.com/",
        "http://user:pass@crl.example.com/x.crl",
        "http://user@crl.example.com/x.crl",
        "http://crl.example.com:8080/x.crl",
        "https://crl.example.com:8443/x.crl",
        "http://crl.example.com:22/x.crl",
        "http://127.0.0.1/x.crl",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/x.crl",
        "http://[::ffff:127.0.0.1]/x.crl",
        "http://[fe80::1]/x.crl",
        "http://2130706433/x.crl",  # 127.0.0.1 as a decimal integer
        "http://0x7f.1/x.crl",
        "http://127.1/x.crl",
        "http://017700000001/x.crl",  # octal
        "http://crl.example.com/x.crl#frag",
        "http:///x.crl",
        "http://" + "a" * 64 + ".example.com/x.crl",  # label > 63
        "http://crl.example.com/" + "a" * 2100,
        "http://crl.example.com:99999/x.crl",
    ],
)
def test_forbidden_urls(url: str) -> None:
    with pytest.raises(EgressDenied):
        POLICY.check_url(url)


def test_allowed_urls_are_normalised() -> None:
    assert POLICY.check_url("http://CRL.Example.COM/x.crl") == ("http", 80, "crl.example.com")
    assert POLICY.check_url("https://crl.example.com/x.crl") == ("https", 443, "crl.example.com")
    assert POLICY.check_url("http://bücher.example/x.crl")[2] == "xn--bcher-kva.example"
    assert POLICY.check_url("http://8.8.8.8/x.crl")[2] == "8.8.8.8"


def test_test_networks_are_opt_in_only() -> None:
    lab = EgressPolicy(
        allowed_ports=frozenset({8443}), extra_allowed_networks=(ipaddress.ip_network("127.0.0.1/32"),)
    )
    assert lab.address_allowed(ipaddress.ip_address("127.0.0.1"))
    assert not lab.address_allowed(ipaddress.ip_address("2002:7f00:1::1"))  # no 6to4 detour
    assert not lab.address_allowed(ipaddress.ip_address("127.0.0.2"))
    assert not EgressPolicy().address_allowed(ipaddress.ip_address("127.0.0.1"))  # production default
