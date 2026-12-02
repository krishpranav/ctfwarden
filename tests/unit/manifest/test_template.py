"""Tests for rendering a new engagement.toml."""

from datetime import UTC, datetime
from typing import Any

import pytest

from ctfwarden.errors import ManifestError
from ctfwarden.manifest.load import parse_manifest
from ctfwarden.manifest.profiles import get_profile
from ctfwarden.manifest.template import render_manifest

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def render(**overrides: Any) -> str:
    arguments: dict[str, Any] = {
        "name": "lame",
        "platform": "htb-labs",
        "targets": ("10.10.10.3",),
        "acknowledged_by": "alice",
        "acknowledged_at": NOW,
    }
    return render_manifest(**(arguments | overrides))


def test_rendered_manifest_round_trips() -> None:
    manifest = parse_manifest(render())
    assert manifest.engagement.name == "lame"
    assert manifest.engagement.platform == "htb-labs"
    assert manifest.scope.targets == ("10.10.10.3",)
    assert manifest.attestation.acknowledged_at == NOW


def test_special_characters_are_escaped() -> None:
    awkward = 'alice "the auditor" \\ o\'brien ü'
    assert parse_manifest(render(acknowledged_by=awkward)).attestation.acknowledged_by == awkward


def test_multiple_targets() -> None:
    targets = ("10.10.10.3", "*.corp.thm", "chall.ctf.example:31337")
    assert parse_manifest(render(targets=targets)).scope.targets == targets


def test_rules_url_is_written_for_event_platforms() -> None:
    text = render(platform="ctfd-event", rules_url="https://ctf.example.org/rules")
    assert str(parse_manifest(text).attestation.rules_url) == "https://ctf.example.org/rules"


def test_coach_mode() -> None:
    assert parse_manifest(render(mode="coach")).engagement.mode == "coach"


def test_public_targets_with_reason() -> None:
    reason = "CTFd event hosts challenges on public infrastructure"
    manifest = parse_manifest(render(targets=("203.0.113.10",), public_reason=reason))
    assert manifest.scope.allow_public
    assert manifest.scope.public_reason == reason


def test_includes_platform_rules_hint() -> None:
    assert get_profile("htb-labs").rules_hint in render()


def test_invalid_input_raises_manifest_error() -> None:
    with pytest.raises(ManifestError, match="never a valid target"):
        render(targets=("127.0.0.1",))


def test_naive_timestamp_raises_manifest_error() -> None:
    with pytest.raises(ManifestError, match="acknowledged_at"):
        render(acknowledged_at=datetime(2026, 12, 2, 12, 0))
