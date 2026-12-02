"""Regression tests for scope-hardening findings from the Phase 1 code review."""

import ipaddress

import pytest

from ctfwarden.errors import ScopeError
from ctfwarden.scope.extract import ReferenceKind, extract_references
from ctfwarden.scope.targets import (
    HostTarget,
    NetworkTarget,
    is_local_hostname,
    is_public_host,
    parse_scope_entry,
)


class TestEmbeddedIpv4AndMetadataRanges:
    @pytest.mark.parametrize(
        "entry",
        [
            "64:ff9b::7f00:1",  # NAT64 well-known prefix -> 127.0.0.1
            "64:ff9b::a9fe:a9fe/128",  # NAT64 -> 169.254.169.254
            "64:ff9b:1::a9fe:a9fe",  # NAT64 local-use prefix
            "::7f00:1",  # IPv4-compatible -> 127.0.0.1
            "2002:7f00:1::1/128",  # 6to4 -> 127.0.0.1
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
            "fd00:ec2::254",  # AWS IPv6 instance metadata
            "100.100.100.200",  # Alibaba Cloud instance metadata
        ],
    )
    def test_is_rejected(self, entry: str) -> None:
        with pytest.raises(ScopeError, match="never a valid target"):
            parse_scope_entry(entry)


class TestNumericHostnames:
    @pytest.mark.parametrize(
        "entry", ["0x7f000001", "0x7f.0x1", "0xa9fea9fe", "2130706433", "0177.0.0.1"]
    )
    def test_legacy_ipv4_spellings_are_not_hostnames(self, entry: str) -> None:
        with pytest.raises(ScopeError, match="not a valid IP address, network or hostname"):
            parse_scope_entry(entry)


class TestLocalAndMetadataHostnames:
    @pytest.mark.parametrize(
        "entry",
        [
            "LOCALHOST.",
            "foo.localhost",
            "*.foo.localhost",
            "ip6-loopback",
            "metadata",
            "metadata.google.internal",
            "instance-data.ec2.internal",
        ],
    )
    def test_is_rejected(self, entry: str) -> None:
        with pytest.raises(ScopeError, match="never a valid target"):
            parse_scope_entry(entry)


class TestZoneIds:
    @pytest.mark.parametrize("entry", ["fd00::1%eth0", "fd00::1%eth0/128", "[fd00::1%eth0]:80"])
    def test_is_rejected(self, entry: str) -> None:
        with pytest.raises(ScopeError, match="not a valid IP address, network or hostname"):
            parse_scope_entry(entry)


class TestHostCandidateValidation:
    @pytest.mark.parametrize(
        "candidate",
        ["a..corp.thm", "a b.corp.thm", "\u212a.corp.thm", "\uff41.corp.thm", ""],
    )
    def test_malformed_or_non_ascii_candidates_are_not_covered(self, candidate: str) -> None:
        assert not HostTarget("*.corp.thm").covers_host(candidate)

    def test_trailing_root_dot_is_still_the_same_host(self) -> None:
        assert HostTarget("*.corp.thm").covers_host("a.corp.thm.")

    def test_non_ascii_scope_entry_is_rejected(self) -> None:
        with pytest.raises(ScopeError, match="not a valid IP address, network or hostname"):
            parse_scope_entry("\u212a.corp.thm")


class TestPublicHostnames:
    @pytest.mark.parametrize(
        ("entry", "expected"),
        [
            ("example.com", True),
            ("chall.example.org", True),
            ("*.event.ctfd.io", True),
            ("box.htb", False),
            ("*.corp.thm", False),
            ("dc01", False),
            ("ctf.example", False),
            ("web.lab", False),
        ],
    )
    def test_classifies_hostnames(self, entry: str, expected: bool) -> None:
        target = parse_scope_entry(entry)
        assert isinstance(target, HostTarget)
        assert is_public_host(target) is expected

    @pytest.mark.parametrize("entry", ["*.co.uk", "*.example.org", "*.ctfd.io"])
    def test_public_wildcards_must_be_specific(self, entry: str) -> None:
        with pytest.raises(ScopeError, match="at least three labels"):
            parse_scope_entry(entry)


Ref = tuple[ReferenceKind, str, int | None]


def refs(command: str) -> list[Ref]:
    return [(r.kind, r.value, r.port) for r in extract_references(command)]


class TestExtractorHardening:
    @pytest.mark.parametrize(
        ("command", "expected"),
        [
            ("curl http://2130706433/", [(ReferenceKind.ADDRESS, "127.0.0.1", None)]),
            ("curl http://127.1:8080/", [(ReferenceKind.ADDRESS, "127.0.0.1", 8080)]),
            ("curl http://0x7f.1/", [(ReferenceKind.ADDRESS, "127.0.0.1", None)]),
            ("ssh root@0xa9fea9fe", [(ReferenceKind.ADDRESS, "169.254.169.254", None)]),
            ("curl http://0177.0.0.1/", [(ReferenceKind.ADDRESS, "127.0.0.1", None)]),
        ],
    )
    def test_legacy_ipv4_spellings_in_urls_are_normalised(
        self, command: str, expected: list[Ref]
    ) -> None:
        assert refs(command) == expected

    @pytest.mark.parametrize(
        "command", ["curl http://1.2.3.4.5/", "curl http://0x100000000/", "curl http://256.1/"]
    )
    def test_invalid_legacy_spellings_are_ignored(self, command: str) -> None:
        assert refs(command) == []

    def test_unicode_lookalikes_are_not_matched_as_ascii(self) -> None:
        assert refs("curl http://\u212a.htb/ && ping \u212a.htb") == []

    def test_unicode_digits_are_not_ipv4(self) -> None:
        assert refs("ping \u0661\u0660.10.10.3") == []

    @pytest.mark.parametrize(
        "command",
        [
            "npm install lodash@4.17.21",
            "npx create-app@18",
            "go install example.invalid/tool@1.2",
            "echo ${arr[0]} ${arr[1.2]}",
            "python3 -c 'import sys; print(sys.argv[1])'",
        ],
    )
    def test_version_pins_and_subscripts_are_not_addresses(self, command: str) -> None:
        assert [r for r in refs(command) if r[0] is ReferenceKind.ADDRESS] == []

    def test_ipv4_mapped_ipv6_is_reported_in_ipv4_form(self) -> None:
        assert refs("curl http://[::ffff:10.10.11.5]:8080/") == [
            (ReferenceKind.ADDRESS, "10.10.11.5", 8080)
        ]


class TestTargetDisplay:
    @pytest.mark.parametrize(
        ("entry", "expected"),
        [
            ("10.10.10.3", "10.10.10.3"),
            ("fd00::10", "fd00::10"),
            ("10.10.10.3:8080", "10.10.10.3:8080"),
            ("[fd00::10]:443", "[fd00::10]:443"),
            ("10.129.0.0/16", "10.129.0.0/16"),
            ("box.htb", "box.htb"),
            ("chall.example.org:31337", "chall.example.org:31337"),
        ],
    )
    def test_str_is_a_readable_entry(self, entry: str, expected: str) -> None:
        assert str(parse_scope_entry(entry)) == expected

    def test_port_restricted_network_is_readable(self) -> None:
        target = NetworkTarget(ipaddress.ip_network("10.129.0.0/16"), port=80)
        assert str(target) == "10.129.0.0/16 port 80"


class TestInvalidPrefixes:
    def test_scope_entry_with_impossible_prefix_is_rejected(self) -> None:
        with pytest.raises(ScopeError, match="not a valid IP address, network or hostname"):
            parse_scope_entry("10.10.10.0/33")

    def test_command_with_impossible_prefix_has_no_network_reference(self) -> None:
        assert refs("ping 10.10.10.0/40") == []


class TestLocalHostnames:
    @pytest.mark.parametrize(
        "name",
        ["localhost", "app.localhost", "ip6-localhost", "ip6-loopback", "localhost.localdomain"],
    )
    def test_is_local(self, name: str) -> None:
        assert is_local_hostname(name)

    @pytest.mark.parametrize("name", ["metadata.google.internal", "box.htb", "localhost.htb"])
    def test_is_not_local(self, name: str) -> None:
        assert not is_local_hostname(name)
