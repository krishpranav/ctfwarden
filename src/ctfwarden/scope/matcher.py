"""The Scope aggregate: answers whether an address, network or host is in scope."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from ctfwarden.errors import ScopeError
from ctfwarden.scope.targets import (
    HostTarget,
    IPAddress,
    IPNetwork,
    NetworkTarget,
    ScopeTarget,
    parse_scope_entry,
)


def _parse_indexed(index: int, entry: str) -> ScopeTarget:
    try:
        return parse_scope_entry(entry)
    except ScopeError as error:
        raise ScopeError(f"scope entry #{index}: {error}") from error


@dataclass(frozen=True, slots=True)
class Scope:
    """An immutable, non-empty set of declared engagement targets."""

    targets: tuple[ScopeTarget, ...]

    def __post_init__(self) -> None:
        if not self.targets:
            raise ScopeError("scope must declare at least one target")

    @classmethod
    def from_entries(cls, entries: Iterable[str]) -> Scope:
        return cls(tuple(_parse_indexed(i, entry) for i, entry in enumerate(entries, start=1)))

    @property
    def networks(self) -> tuple[NetworkTarget, ...]:
        return tuple(t for t in self.targets if isinstance(t, NetworkTarget))

    @property
    def hosts(self) -> tuple[HostTarget, ...]:
        return tuple(t for t in self.targets if isinstance(t, HostTarget))

    @property
    def host_tlds(self) -> frozenset[str]:
        """Final labels of declared hostnames, used to widen bare-hostname detection."""
        return frozenset(host.tld for host in self.hosts)

    def allows_address(self, address: IPAddress, port: int | None = None) -> bool:
        return any(network.covers_address(address, port) for network in self.networks)

    def allows_network(self, network: IPNetwork) -> bool:
        return any(target.covers_network(network) for target in self.networks)

    def allows_host(self, host: str, port: int | None = None) -> bool:
        return any(target.covers_host(host, port) for target in self.hosts)
