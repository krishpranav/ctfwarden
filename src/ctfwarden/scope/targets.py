"""Parse and represent individual engagement scope entries.

A scope entry is one of:

- an IP address or CIDR network, optionally with a port:
  ``10.10.11.23``, ``10.129.0.0/16``, ``10.10.11.23:8080``, ``[fd00::10]:443``
- a hostname, optionally with a leading wildcard and/or a port:
  ``box.htb``, ``*.corp.thm``, ``chall.example.org:31337``

Entries that can only ever reach the local machine or a cloud metadata service are
rejected in every spelling we know of: IPv4 ranges, IPv6 forms that embed IPv4
(mapped, compatible, NAT64, 6to4, Teredo), legacy numeric hostnames such as
``0x7f000001``, and ``*.localhost`` / metadata hostnames.

Port semantics: a port-restricted entry rejects references that name a *different* port.
A reference without a port is accepted here because ports often appear as separate command
arguments; the sandbox gateway enforces ports exactly.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import TypeAlias

from ctfwarden.errors import ScopeError

IPAddress: TypeAlias = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork: TypeAlias = ipaddress.IPv4Network | ipaddress.IPv6Network

MIN_IPV4_PREFIX = 16
"""Broadest IPv4 network one scope entry may declare (/16 = 65,536 addresses)."""
MIN_IPV6_PREFIX = 64
"""Broadest IPv6 network one scope entry may declare."""
MIN_PORT = 1
MAX_PORT = 65535
MAX_HOSTNAME_LENGTH = 253
WILDCARD_PREFIX = "*."
MIN_WILDCARD_LABELS = 2
"""A wildcard must cover at least two labels (``*.corp.thm``)."""
MIN_PUBLIC_WILDCARD_LABELS = 3
"""A wildcard over a public domain must be more specific (``*.event.ctfd.io``)."""

LAB_TLDS: frozenset[str] = frozenset(
    {
        "htb", "thm", "local", "lan", "internal", "corp", "home", "lab", "ctf",
        "test", "example", "invalid", "localdomain",
    }
)  # fmt: skip
"""Pseudo-TLDs used by lab platforms or reserved for private use (RFC 2606, 6761, 6762)."""

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOSTNAME_RE = re.compile(rf"{_LABEL}(?:\.{_LABEL})*", re.ASCII)
_NUMERIC_LABEL_RE = re.compile(r"0x[0-9a-f]*|[0-9]+", re.ASCII)

_FORBIDDEN_NETWORKS: tuple[tuple[IPNetwork, str], ...] = tuple(
    (ipaddress.ip_network(cidr), label)
    for cidr, label in (
        ("0.0.0.0/8", "this-host"),
        ("127.0.0.0/8", "loopback"),
        ("169.254.0.0/16", "link-local / cloud metadata"),
        ("100.100.100.200/32", "cloud metadata"),
        ("224.0.0.0/4", "multicast"),
        ("240.0.0.0/4", "reserved"),
        ("::/128", "unspecified"),
        ("::1/128", "loopback"),
        ("::/96", "IPv4-compatible; use the IPv4 form"),
        ("::ffff:0:0/96", "IPv4-mapped; use the IPv4 form"),
        ("64:ff9b::/96", "NAT64; use the IPv4 form"),
        ("64:ff9b:1::/48", "NAT64; use the IPv4 form"),
        ("2001::/32", "Teredo; use the IPv4 form"),
        ("2002::/16", "6to4; use the IPv4 form"),
        ("fd00:ec2::254/128", "cloud metadata"),
        ("fe80::/10", "link-local"),
        ("ff00::/8", "multicast"),
    )
)
_LOCAL_HOSTNAMES = frozenset(
    {"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}
)
_LOCAL_HOSTNAME_SUFFIX = ".localhost"
_METADATA_HOSTNAMES = frozenset(
    {"metadata", "metadata.google.internal", "instance-data", "instance-data.ec2.internal"}
)

_NON_PUBLIC_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)


def _port_allows(declared: int | None, requested: int | None) -> bool:
    return declared is None or requested is None or declared == requested


def _subnet_of(inner: IPNetwork, outer: IPNetwork) -> bool:
    if isinstance(inner, ipaddress.IPv4Network) and isinstance(outer, ipaddress.IPv4Network):
        return inner.subnet_of(outer)
    if isinstance(inner, ipaddress.IPv6Network) and isinstance(outer, ipaddress.IPv6Network):
        return inner.subnet_of(outer)
    return False


def _overlaps(first: IPNetwork, second: IPNetwork) -> bool:
    if isinstance(first, ipaddress.IPv4Network) and isinstance(second, ipaddress.IPv4Network):
        return first.overlaps(second)
    if isinstance(first, ipaddress.IPv6Network) and isinstance(second, ipaddress.IPv6Network):
        return first.overlaps(second)
    return False


def normalize_hostname(host: str) -> str:
    """Lower-case an ASCII hostname and drop one trailing root dot.

    Non-ASCII input returns ``""`` (never a valid hostname): Unicode case folding would
    otherwise turn look-alikes such as the Kelvin sign into ASCII letters.
    """
    name = host.strip()
    if not name.isascii():
        return ""
    return name.lower().removesuffix(".")


def is_valid_hostname(name: str) -> bool:
    """True for an RFC 1123 hostname whose final label is not numeric (``1``, ``0x7f``).

    Numeric final labels are rejected because resolvers treat such names as legacy IPv4
    spellings (``0x7f000001`` and ``127.1`` both mean 127.0.0.1).
    """
    if not name or len(name) > MAX_HOSTNAME_LENGTH:
        return False
    if _HOSTNAME_RE.fullmatch(name) is None:
        return False
    return _NUMERIC_LABEL_RE.fullmatch(name.rsplit(".", 1)[-1]) is None


def is_local_hostname(name: str) -> bool:
    """True for names that always resolve to the local machine (RFC 6761 ``.localhost``)."""
    return name in _LOCAL_HOSTNAMES or name.endswith(_LOCAL_HOSTNAME_SUFFIX)


def is_forbidden_hostname(name: str) -> bool:
    """True for names that resolve to the local machine or a cloud metadata service."""
    return is_local_hostname(name) or name in _METADATA_HOSTNAMES


@dataclass(frozen=True, slots=True)
class NetworkTarget:
    """An IP network (a single address is a /32 or /128), optionally port-restricted."""

    network: IPNetwork
    port: int | None = None

    def covers_address(self, address: IPAddress, port: int | None = None) -> bool:
        if address.version != self.network.version:
            return False
        return address in self.network and _port_allows(self.port, port)

    def covers_network(self, network: IPNetwork) -> bool:
        return _subnet_of(network, self.network)

    def __str__(self) -> str:
        if self.network.num_addresses != 1:
            return str(self.network) if self.port is None else f"{self.network} port {self.port}"
        host = str(self.network.network_address)
        if self.port is None:
            return host
        return f"[{host}]:{self.port}" if self.network.version == 6 else f"{host}:{self.port}"


@dataclass(frozen=True, slots=True)
class HostTarget:
    """A normalized hostname pattern (exact, or ``*.`` wildcard), optionally port-restricted.

    Build instances with :func:`parse_scope_entry`, which validates and normalizes the pattern.
    """

    pattern: str
    port: int | None = None

    @property
    def is_wildcard(self) -> bool:
        return self.pattern.startswith(WILDCARD_PREFIX)

    @property
    def base(self) -> str:
        """The pattern without its wildcard prefix."""
        return self.pattern.removeprefix(WILDCARD_PREFIX)

    @property
    def tld(self) -> str:
        return self.pattern.rsplit(".", 1)[-1]

    def covers_host(self, host: str, port: int | None = None) -> bool:
        if not _port_allows(self.port, port):
            return False
        candidate = normalize_hostname(host)
        if not is_valid_hostname(candidate):
            return False
        if self.is_wildcard:
            suffix = "." + self.base
            return candidate.endswith(suffix) and len(candidate) > len(suffix)
        return candidate == self.pattern

    def __str__(self) -> str:
        return self.pattern if self.port is None else f"{self.pattern}:{self.port}"


ScopeTarget: TypeAlias = NetworkTarget | HostTarget


def is_public_network(target: NetworkTarget) -> bool:
    """True when the network is outside RFC 1918, CGNAT (100.64/10) and IPv6 ULA space."""
    return not any(_subnet_of(target.network, private) for private in _NON_PUBLIC_NETWORKS)


def is_public_host(target: HostTarget) -> bool:
    """True unless the name is single-label or ends in a lab / reserved pseudo-TLD."""
    if "." not in target.base:
        return False
    return target.tld not in LAB_TLDS


def is_public_target(target: ScopeTarget) -> bool:
    """True when declaring the target needs an explicit ``allow_public`` justification."""
    if isinstance(target, NetworkTarget):
        return is_public_network(target)
    return is_public_host(target)


def parse_scope_entry(raw: str) -> ScopeTarget:
    """Parse one scope entry, raising :class:`ScopeError` with a user-facing reason."""
    entry = raw.strip()
    if not entry:
        raise ScopeError("empty scope entry")
    if "%" in entry:  # IPv6 zone ids are interface-local and never a lab target
        raise _invalid(entry)
    host, port = _split_host_port(entry)
    network = _parse_network(host, entry)
    if network is not None:
        _ensure_network_allowed(network, entry)
        return NetworkTarget(network, port)
    return HostTarget(_parse_hostname(host, entry), port)


def _invalid(entry: str) -> ScopeError:
    return ScopeError(f"{entry!r} is not a valid IP address, network or hostname")


def _parse_port(text: str, entry: str) -> int:
    if text.isascii() and text.isdigit() and MIN_PORT <= int(text) <= MAX_PORT:
        return int(text)
    raise ScopeError(f"{entry!r}: port must be between {MIN_PORT} and {MAX_PORT}")


def _split_host_port(entry: str) -> tuple[str, int | None]:
    if entry.startswith("["):
        host, closed, rest = entry[1:].partition("]")
        if not closed or (rest and not rest.startswith(":")):
            raise _invalid(entry)
        return host, (_parse_port(rest[1:], entry) if rest else None)
    if entry.count(":") == 1:
        host, _, port_text = entry.partition(":")
        return host, _parse_port(port_text, entry)
    return entry, None


def _parse_network(host: str, entry: str) -> IPNetwork | None:
    try:
        return ipaddress.ip_network(host, strict=True)
    except ValueError as error:
        if "has host bits set" in str(error):
            suggestion = ipaddress.ip_network(host, strict=False)
            raise ScopeError(f"{entry!r} has host bits set; did you mean {suggestion}?") from error
        if "/" in host:
            raise _invalid(entry) from error
        return None


def _ensure_network_allowed(network: IPNetwork, entry: str) -> None:
    minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
    if network.prefixlen < minimum:
        raise ScopeError(f"{entry!r} is too broad; declare /{minimum} or narrower networks")
    for forbidden, label in _FORBIDDEN_NETWORKS:
        if _overlaps(network, forbidden):
            raise ScopeError(
                f"{entry!r} overlaps {forbidden} ({label}), which is never a valid target"
            )


def _parse_hostname(host: str, entry: str) -> str:
    name = normalize_hostname(host)
    is_wildcard = name.startswith(WILDCARD_PREFIX)
    base = name.removeprefix(WILDCARD_PREFIX) if is_wildcard else name
    if is_forbidden_hostname(base):
        raise ScopeError(
            f"{entry!r} refers to the local machine or a cloud metadata service, which is "
            "never a valid target"
        )
    if not is_valid_hostname(base):
        raise _invalid(entry)
    if is_wildcard:
        _ensure_wildcard_is_specific(base, entry)
    return name


def _ensure_wildcard_is_specific(base: str, entry: str) -> None:
    labels = base.count(".") + 1
    if labels < MIN_WILDCARD_LABELS:
        raise ScopeError(f"{entry!r}: wildcard must cover at least two labels (e.g. *.corp.thm)")
    if base.rsplit(".", 1)[-1] not in LAB_TLDS and labels < MIN_PUBLIC_WILDCARD_LABELS:
        raise ScopeError(
            f"{entry!r}: a wildcard over a public domain must name at least three labels "
            "(e.g. *.event.ctfd.io); otherwise list the hosts explicitly"
        )
