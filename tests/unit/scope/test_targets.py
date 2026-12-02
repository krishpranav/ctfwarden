"""Tests for parsing and matching individual scope entries."""

import ipaddress

import pytest

from ctfwarden.errors import ScopeError
from ctfwarden.scope.targets import (
    HostTarget,
    NetworkTarget,
    is_public_network,
    parse_scope_entry,
)


class TestParseNetworkEntries:
    def test_single_ipv4_becomes_host_network(self) -> None:
        assert parse_scope_entry("10.10.11.23") == NetworkTarget(
            ipaddress.ip_network("10.10.11.23/32")
        )

    def test_ipv4_cidr(self) -> None:
        assert parse_scope_entry("10.129.0.0/16") == NetworkTarget(
            ipaddress.ip_network("10.129.0.0/16")
        )

    def test_ipv4_with_port(self) -> None:
        assert parse_scope_entry("10.10.11.23:8080") == NetworkTarget(
            ipaddress.ip_network("10.10.11.23/32"), port=8080
        )

    def test_ipv6_address(self) -> None:
        assert parse_scope_entry("fd00::10") == NetworkTarget(ipaddress.ip_network("fd00::10/128"))

    def test_bracketed_ipv6_with_port(self) -> None:
        assert parse_scope_entry("[fd00::10]:443") == NetworkTarget(
            ipaddress.ip_network("fd00::10/128"), port=443
        )

    def test_surrounding_whitespace_is_ignored(self) -> None:
        assert parse_scope_entry("  10.10.11.23  ") == parse_scope_entry("10.10.11.23")


class TestParseHostEntries:
    def test_hostname_is_lowercased_and_trailing_dot_removed(self) -> None:
        assert parse_scope_entry("Box.HTB.") == HostTarget("box.htb")

    def test_wildcard_hostname(self) -> None:
        assert parse_scope_entry("*.corp.thm") == HostTarget("*.corp.thm")

    def test_hostname_with_port(self) -> None:
        assert parse_scope_entry("chall.example.org:31337") == HostTarget(
            "chall.example.org", port=31337
        )

    def test_single_label_hostname_is_allowed(self) -> None:
        assert parse_scope_entry("dc01") == HostTarget("dc01")


class TestRejectedEntries:
    @pytest.mark.parametrize(
        ("entry", "message_fragment"),
        [
            ("", "empty scope entry"),
            ("   ", "empty scope entry"),
            ("10.10.11.5/24", "host bits set"),
            ("10.0.0.0/8", "too broad"),
            ("fd00::/48", "too broad"),
            ("127.0.0.1", "never a valid target"),
            ("169.254.169.254", "never a valid target"),
            ("224.0.0.1", "never a valid target"),
            ("0.0.0.0", "never a valid target"),
            ("::1", "never a valid target"),
            ("::ffff:10.10.11.23", "never a valid target"),
            ("fe80::1", "never a valid target"),
            ("localhost", "never a valid target"),
            ("exa mple.com", "not a valid IP address, network or hostname"),
            ("*", "not a valid IP address, network or hostname"),
            ("foo.*.com", "not a valid IP address, network or hostname"),
            ("-bad.com", "not a valid IP address, network or hostname"),
            ("999.1.1.1", "not a valid IP address, network or hostname"),
            ("[fd00::10", "not a valid IP address, network or hostname"),
            ("*.htb", "wildcard must cover at least two labels"),
            ("10.10.11.23:0", "port must be between 1 and 65535"),
            ("10.10.11.23:70000", "port must be between 1 and 65535"),
            ("box.htb:http", "port must be between 1 and 65535"),
        ],
    )
    def test_invalid_entry_is_rejected_with_reason(self, entry: str, message_fragment: str) -> None:
        with pytest.raises(ScopeError, match=message_fragment):
            parse_scope_entry(entry)

    def test_scope_error_is_a_value_error_for_schema_validators(self) -> None:
        with pytest.raises(ValueError, match="empty scope entry"):
            parse_scope_entry("")


class TestIsPublicNetwork:
    @pytest.mark.parametrize(
        ("entry", "expected"),
        [
            ("10.10.11.23", False),
            ("172.17.0.0/16", False),
            ("192.168.56.10", False),
            ("100.64.1.1", False),
            ("fd00::10", False),
            ("8.8.8.8", True),
            ("2001:4860:4860::8888", True),
            ("172.32.0.1", True),
        ],
    )
    def test_classifies_private_and_public_ranges(self, entry: str, expected: bool) -> None:
        target = parse_scope_entry(entry)
        assert isinstance(target, NetworkTarget)
        assert is_public_network(target) is expected


class TestNetworkTargetCoverage:
    def test_covers_address_inside_network(self) -> None:
        target = parse_scope_entry("10.129.0.0/16")
        assert isinstance(target, NetworkTarget)
        assert target.covers_address(ipaddress.ip_address("10.129.4.7"))

    def test_does_not_cover_address_outside_network(self) -> None:
        target = parse_scope_entry("10.129.0.0/16")
        assert isinstance(target, NetworkTarget)
        assert not target.covers_address(ipaddress.ip_address("10.130.0.1"))

    def test_does_not_cover_other_ip_version(self) -> None:
        target = parse_scope_entry("10.129.0.0/16")
        assert isinstance(target, NetworkTarget)
        assert not target.covers_address(ipaddress.ip_address("fd00::1"))

    def test_port_restricted_target_rejects_other_port(self) -> None:
        target = parse_scope_entry("10.10.11.23:8080")
        assert isinstance(target, NetworkTarget)
        assert target.covers_address(ipaddress.ip_address("10.10.11.23"), port=8080)
        assert not target.covers_address(ipaddress.ip_address("10.10.11.23"), port=22)

    def test_unknown_port_is_left_to_the_gateway(self) -> None:
        target = parse_scope_entry("10.10.11.23:8080")
        assert isinstance(target, NetworkTarget)
        assert target.covers_address(ipaddress.ip_address("10.10.11.23"))

    def test_covers_subnet(self) -> None:
        target = parse_scope_entry("10.129.0.0/16")
        assert isinstance(target, NetworkTarget)
        assert target.covers_network(ipaddress.ip_network("10.129.8.0/24"))
        assert not target.covers_network(ipaddress.ip_network("10.128.0.0/15"))
        assert not target.covers_network(ipaddress.ip_network("fd00::/64"))


class TestHostTargetCoverage:
    def test_exact_host_match_is_case_insensitive(self) -> None:
        assert HostTarget("box.htb").covers_host("BOX.htb.")

    def test_exact_host_does_not_cover_subdomain(self) -> None:
        assert not HostTarget("box.htb").covers_host("dev.box.htb")

    def test_wildcard_covers_nested_subdomains(self) -> None:
        target = HostTarget("*.corp.thm")
        assert target.covers_host("dc01.corp.thm")
        assert target.covers_host("a.b.corp.thm")

    def test_wildcard_does_not_cover_apex_or_lookalike(self) -> None:
        target = HostTarget("*.corp.thm")
        assert not target.covers_host("corp.thm")
        assert not target.covers_host("evilcorp.thm")

    def test_port_restricted_host(self) -> None:
        target = HostTarget("chall.example.org", port=31337)
        assert target.covers_host("chall.example.org", port=31337)
        assert target.covers_host("chall.example.org")
        assert not target.covers_host("chall.example.org", port=22)
