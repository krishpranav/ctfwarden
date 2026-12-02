"""Tests for the Scope aggregate that answers in/out-of-scope questions."""

import ipaddress

import pytest

from ctfwarden.errors import ScopeError
from ctfwarden.scope.matcher import Scope


@pytest.fixture
def scope() -> Scope:
    return Scope.from_entries(
        ["10.10.11.23", "10.129.0.0/16", "box.htb", "*.corp.thm", "chall.example.org:31337"]
    )


class TestScopeConstruction:
    def test_empty_scope_is_rejected(self) -> None:
        with pytest.raises(ScopeError, match="at least one target"):
            Scope.from_entries([])

    def test_invalid_entry_reports_its_position(self) -> None:
        with pytest.raises(ScopeError, match=r"scope entry #2"):
            Scope.from_entries(["10.10.11.23", "127.0.0.1"])

    def test_networks_and_hosts_are_partitioned(self, scope: Scope) -> None:
        assert len(scope.networks) == 2
        assert len(scope.hosts) == 3

    def test_scope_is_immutable(self, scope: Scope) -> None:
        with pytest.raises(AttributeError):
            scope.targets = ()  # type: ignore[misc]


class TestScopeQueries:
    def test_allows_declared_address(self, scope: Scope) -> None:
        assert scope.allows_address(ipaddress.ip_address("10.10.11.23"))

    def test_allows_address_inside_declared_network(self, scope: Scope) -> None:
        assert scope.allows_address(ipaddress.ip_address("10.129.200.1"))

    def test_rejects_undeclared_address(self, scope: Scope) -> None:
        assert not scope.allows_address(ipaddress.ip_address("10.10.11.24"))

    def test_allows_network_inside_scope(self, scope: Scope) -> None:
        assert scope.allows_network(ipaddress.ip_network("10.129.4.0/24"))

    def test_rejects_network_wider_than_scope(self, scope: Scope) -> None:
        assert not scope.allows_network(ipaddress.ip_network("10.10.11.0/24"))

    def test_allows_declared_and_wildcard_hosts(self, scope: Scope) -> None:
        assert scope.allows_host("box.htb")
        assert scope.allows_host("ws02.corp.thm")

    def test_rejects_undeclared_host(self, scope: Scope) -> None:
        assert not scope.allows_host("other.htb")

    def test_respects_host_port_restriction(self, scope: Scope) -> None:
        assert scope.allows_host("chall.example.org", port=31337)
        assert not scope.allows_host("chall.example.org", port=8080)

    def test_host_tlds_lists_scope_host_suffixes(self, scope: Scope) -> None:
        assert scope.host_tlds == frozenset({"htb", "thm", "org"})
