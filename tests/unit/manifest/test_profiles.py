"""Tests for the platform profile registry."""

import re
from typing import get_args

import pytest

from ctfwarden.errors import ManifestError
from ctfwarden.manifest.profiles import (
    PROFILES,
    PlatformId,
    PlatformProfile,
    WriteupPolicy,
    get_profile,
)


def matches_any(profile: PlatformProfile, text: str) -> bool:
    return any(re.search(pattern, text) for pattern in profile.flag_formats)


def test_platform_id_literal_matches_registry() -> None:
    assert set(get_args(PlatformId)) == set(PROFILES)


@pytest.mark.parametrize("profile", PROFILES.values(), ids=lambda p: p.id)
def test_every_profile_has_compilable_flag_formats(profile: PlatformProfile) -> None:
    assert profile.flag_formats
    for pattern in profile.flag_formats:
        re.compile(pattern)


@pytest.mark.parametrize("profile", PROFILES.values(), ids=lambda p: p.id)
def test_every_profile_explains_its_rules(profile: PlatformProfile) -> None:
    assert profile.display_name
    assert len(profile.rules_hint) > 20


def test_htb_labs_matches_braced_and_hex_flags() -> None:
    profile = get_profile("htb-labs")
    assert matches_any(profile, "HTB{s0m3_fl4g}")
    assert matches_any(profile, "0123456789abcdef0123456789abcdef")
    assert not matches_any(profile, "HTB{}")


def test_generic_format_matches_common_shapes() -> None:
    profile = get_profile("ctfd-event")
    assert matches_any(profile, "picoCTF{x0r_1s_fun}")
    assert matches_any(profile, "flag{abc}")
    assert not matches_any(profile, "{abc}")


@pytest.mark.parametrize(
    ("platform", "required"),
    [
        ("htb-labs", False),
        ("htb-ctf-event", True),
        ("thm-room", False),
        ("ctfd-event", True),
        ("local-lab", False),
    ],
)
def test_event_profiles_require_rules_url(platform: str, required: bool) -> None:
    assert get_profile(platform).requires_rules_url is required


def test_htb_labs_writeups_stay_private_until_retired() -> None:
    assert get_profile("htb-labs").writeup_policy is WriteupPolicy.PRIVATE_UNTIL_RETIRED


def test_unknown_profile_raises_manifest_error() -> None:
    with pytest.raises(ManifestError, match="unknown platform 'hackerrank'"):
        get_profile("hackerrank")


def test_registry_is_read_only() -> None:
    with pytest.raises(TypeError):
        PROFILES["x"] = get_profile("local-lab")  # type: ignore[index]
