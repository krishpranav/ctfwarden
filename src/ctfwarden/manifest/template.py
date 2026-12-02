"""Render a new, validated ``engagement.toml``."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime

from ctfwarden.manifest.load import parse_manifest
from ctfwarden.manifest.profiles import PlatformProfile, get_profile


def _toml_string(value: str) -> str:
    """Quote a TOML basic string. JSON string escapes are a valid subset of TOML's."""
    return json.dumps(value, ensure_ascii=True)


def _toml_array(values: Sequence[str]) -> str:
    return "[" + ", ".join(_toml_string(value) for value in values) + "]"


def _rules_url_line(profile: PlatformProfile, rules_url: str | None) -> str:
    if rules_url:
        return f"rules_url = {_toml_string(rules_url)}"
    requirement = "required for this platform" if profile.requires_rules_url else "optional"
    return f'# rules_url = "https://..."   # link to the rules permitting AI agents ({requirement})'


def _public_lines(public_reason: str | None) -> tuple[str, ...]:
    if public_reason is None:
        return (
            "allow_public = false",
            '# public_reason = "..."   # required when allow_public = true',
        )
    return ("allow_public = true", f"public_reason = {_toml_string(public_reason)}")


def render_manifest(
    *,
    name: str,
    platform: str,
    targets: Sequence[str],
    acknowledged_by: str,
    acknowledged_at: datetime,
    rules_url: str | None = None,
    mode: str = "solve",
    public_reason: str | None = None,
) -> str:
    """Return manifest text, raising :class:`ManifestError` if the inputs are invalid."""
    profile = get_profile(platform)
    lines = (
        "# ctfwarden engagement manifest. Keep it out of version control: it describes a live",
        "# engagement. Validate changes with `ctfw validate`.",
        "version = 1",
        "",
        "[engagement]",
        f"name = {_toml_string(name)}",
        f"platform = {_toml_string(platform)}   # {profile.display_name}",
        f"mode = {_toml_string(mode)}   # solve | coach (coach = hints only, no target traffic)",
        "# expires_at = 2026-12-31T23:59:59Z   # optional hard stop for target traffic",
        "",
        "[attestation]",
        f"# Platform rules: {profile.rules_hint}",
        "# Setting these to true is your statement that both are true.",
        "authorized = true     # I am authorized to test every target listed under [scope]",
        "ai_permitted = true   # The platform/event rules permit AI agents for this engagement",
        f"acknowledged_by = {_toml_string(acknowledged_by)}",
        f"acknowledged_at = {acknowledged_at.replace(microsecond=0).isoformat()}",
        _rules_url_line(profile, rules_url),
        "",
        "[scope]",
        "# IPs, CIDRs (/16 or narrower), hostnames, *.wildcards; optional :port",
        f"targets = {_toml_array(targets)}",
        *_public_lines(public_reason),
        "",
        "[network]",
        '# vpn_config = "/path/to/lab.ovpn"',
        "",
        "[flags]",
        "# formats = ['HTB\\{[^\\s{}]+\\}']   # regexes; replace the platform defaults",
    )
    text = "\n".join(lines) + "\n"
    parse_manifest(text, source="generated manifest")
    return text
