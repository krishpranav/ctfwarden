"""Extract network target references (addresses, networks, hostnames) from command text.

This powers the advisory client-hook layer (L3). It favours few false denials over
completeness: bare hostnames are reported only when their final label is a well-known or
lab pseudo-TLD, or one supplied via ``extra_tlds`` (typically the scope's own TLDs).
Anything missed here is still blocked by the sandbox gateway, the enforcement boundary.

Patterns run in priority order; each pass masks the text it matched so weaker patterns
never re-interpret it (e.g. the host inside a URL is not also reported as a bare name).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum

from ctfwarden.scope.targets import (
    LAB_TLDS,
    MAX_PORT,
    MIN_PORT,
    IPAddress,
    is_valid_hostname,
    normalize_hostname,
)


class ReferenceKind(StrEnum):
    ADDRESS = "address"
    NETWORK = "network"
    HOST = "host"


@dataclass(frozen=True, slots=True)
class TargetReference:
    """A network target mentioned in a command. ``raw`` is the matched text, for messages."""

    kind: ReferenceKind
    value: str
    port: int | None
    raw: str


HIGH_SIGNAL_TLDS: frozenset[str] = frozenset(
    {
        # generic / sponsored
        "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io", "dev", "app",
        "ai", "xyz", "cloud", "online", "site", "tech", "me", "tv", "co",
        # common ccTLDs, excluding ones that collide with file extensions (py, sh, md, so, rs,
        # pl, js, ts, cc, ps, pm, mk, in)
        "us", "uk", "de", "fr", "ru", "cn", "jp", "br", "nl", "eu", "ca", "au", "es", "it",
        "ch", "se", "no", "kr", "sg",
    }
) | LAB_TLDS  # fmt: skip

_FLAGS = re.IGNORECASE | re.ASCII
"""Hostnames are ASCII; without re.ASCII, IGNORECASE folds look-alikes such as U+212A."""

_DOTTED_NAME = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"

_URL_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]{1,15}://"
    r"(?:[^\s/@'\"`]*@)?"
    r"(?P<host>\[[0-9a-f:.]+\]|[^\s/:'\"`?#\[\]]+)"
    r"(?::(?P<port>\d{1,5}))?",
    _FLAGS,
)
_BRACKETED_V6_RE = re.compile(r"\[(?P<host>[0-9a-f:.]+)\](?::(?P<port>\d{1,5}))?", _FLAGS)
_USER_AT_HOST_RE = re.compile(
    r"(?<![\w.%+-])[\w.%+-]+@(?P<host>[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)", _FLAGS
)
_HOST_PORT_RE = re.compile(
    rf"(?<![\w.@/:-])(?P<host>{_DOTTED_NAME}):(?P<port>\d{{1,5}})(?![\w.:])", _FLAGS
)
_IPV4_RE = re.compile(
    r"(?<![\w.])(?<![<>=!~]=)(?P<host>\d{1,3}(?:\.\d{1,3}){3})(?:/(?P<prefix>\d{1,2}))?(?![\w.])",
    re.ASCII,
)
_IPV6_RE = re.compile(
    r"(?<![\w:.])(?P<host>(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(?:/(?P<prefix>\d{1,3}))?(?![\w:.])",
    _FLAGS,
)
_BARE_HOST_RE = re.compile(rf"(?<![\w.@/:%+-])(?P<host>{_DOTTED_NAME})\.?(?![\w-])", _FLAGS)

_Builder = Callable[[re.Match[str]], TargetReference | None]
_AddressParser = Callable[[str], IPAddress | None]

_LEGACY_PART_BITS: dict[int, tuple[int, ...]] = {1: (32,), 2: (8, 24), 3: (8, 8, 16), 4: (8,) * 4}
"""Bit widths of each part in BSD ``inet_aton`` spellings (``127.1`` is 127 then 24 bits)."""
_LEGACY_PART_RE = re.compile(r"0x[0-9a-f]*|0[0-7]*|[1-9][0-9]*", _FLAGS)
_RADIX_PREFIX_RE = re.compile(r"(?:^|\.)0[0-9x]", _FLAGS)


def _port(text: str | None) -> int | None:
    if text is None:
        return None
    value = int(text)
    return value if MIN_PORT <= value <= MAX_PORT else None


def _parse_address(text: str) -> IPAddress | None:
    """Parse a canonical IP address; IPv4-mapped IPv6 is reported in its IPv4 form."""
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _legacy_part(text: str) -> int | None:
    if _LEGACY_PART_RE.fullmatch(text) is None:
        return None
    if text[:2].lower() == "0x":
        return int(text[2:] or "0", 16)
    return int(text, 8) if text.startswith("0") else int(text)


def _parse_legacy_ipv4(text: str) -> ipaddress.IPv4Address | None:
    """Parse BSD ``inet_aton`` spellings that resolvers still accept.

    Examples: ``2130706433``, ``127.1``, ``0x7f.1`` and ``0177.0.0.1`` are all 127.0.0.1.
    """
    parts = text.split(".")
    widths = _LEGACY_PART_BITS.get(len(parts))
    if widths is None:
        return None
    value = 0
    for part, bits in zip(parts, widths, strict=True):
        number = _legacy_part(part)
        if number is None or number >= 1 << bits:
            return None
        value = (value << bits) | number
    return ipaddress.IPv4Address(value)


def _url_address(text: str) -> IPAddress | None:
    """URL hosts are unambiguous, so legacy numeric spellings are decoded too."""
    address = _parse_address(text)
    return address if address is not None else _parse_legacy_ipv4(text)


def _login_address(text: str) -> IPAddress | None:
    """``user@host``: decode legacy spellings only with a hex/octal hint (not ``pkg@4.17.21``)."""
    address = _parse_address(text)
    if address is None and _RADIX_PREFIX_RE.search(text) is not None:
        return _parse_legacy_ipv4(text)
    return address


def _no_address(_text: str) -> IPAddress | None:
    """Bare-name pass: IP-shaped tokens reaching it were deliberately skipped (``pkg==1.2.3.4``)."""
    return None


def _host_reference(
    host: str,
    port: int | None,
    raw: str,
    tlds: frozenset[str] | None,
    parse_address: _AddressParser = _parse_address,
) -> TargetReference | None:
    """Classify a host token as an address or hostname reference.

    ``tlds=None`` skips the TLD filter (strong syntactic context such as a URL).
    """
    candidate = host.strip("[]")
    address = parse_address(candidate)
    if address is not None:
        return TargetReference(ReferenceKind.ADDRESS, str(address), port, raw)
    name = normalize_hostname(candidate)
    if not is_valid_hostname(name):
        return None
    if tlds is not None and name.rsplit(".", 1)[-1] not in tlds:
        return None
    return TargetReference(ReferenceKind.HOST, name, port, raw)


def _ip_reference(host: str, prefix: str | None, raw: str) -> TargetReference | None:
    if prefix is None:
        address = _parse_address(host)
        if address is None:
            return None
        return TargetReference(ReferenceKind.ADDRESS, str(address), None, raw)
    try:
        network = ipaddress.ip_network(f"{host}/{prefix}", strict=False)
    except ValueError:
        return None
    return TargetReference(ReferenceKind.NETWORK, str(network), None, raw)


def _passes(tlds: frozenset[str]) -> tuple[tuple[re.Pattern[str], _Builder], ...]:
    return (
        (
            _URL_RE,
            lambda m: _host_reference(m["host"], _port(m["port"]), m[0], None, _url_address),
        ),
        (_BRACKETED_V6_RE, lambda m: _host_reference(m["host"], _port(m["port"]), m[0], None)),
        (_USER_AT_HOST_RE, lambda m: _host_reference(m["host"], None, m[0], None, _login_address)),
        (_HOST_PORT_RE, lambda m: _host_reference(m["host"], _port(m["port"]), m[0], tlds)),
        (_IPV4_RE, lambda m: _ip_reference(m["host"], m["prefix"], m[0])),
        (_IPV6_RE, lambda m: _ip_reference(m["host"], m["prefix"], m[0])),
        (
            _BARE_HOST_RE,
            lambda m: _host_reference(m["host"], None, m[0], tlds, _no_address),
        ),
    )


def _mask(match: re.Match[str]) -> str:
    return " " * len(match[0])


def _dedupe(references: Iterable[TargetReference]) -> tuple[TargetReference, ...]:
    unique: dict[tuple[ReferenceKind, str, int | None], TargetReference] = {}
    for reference in references:
        unique.setdefault((reference.kind, reference.value, reference.port), reference)
    return tuple(unique.values())


def extract_references(
    command: str, *, extra_tlds: frozenset[str] = frozenset()
) -> tuple[TargetReference, ...]:
    """Return target references in command order, without duplicates."""
    tlds = HIGH_SIGNAL_TLDS | frozenset(tld.lower() for tld in extra_tlds)
    text = command
    hits: tuple[tuple[int, TargetReference], ...] = ()
    for pattern, build in _passes(tlds):
        built = ((m.start(), build(m)) for m in pattern.finditer(text))
        hits += tuple((start, ref) for start, ref in built if ref is not None)
        text = pattern.sub(_mask, text)
    return _dedupe(ref for _, ref in sorted(hits, key=lambda hit: hit[0]))
