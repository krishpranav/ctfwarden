"""Platform profiles: per-platform flag formats, writeup policy and rules guidance."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Literal

from ctfwarden.errors import ManifestError

PlatformId = Literal["htb-labs", "htb-ctf-event", "thm-room", "ctfd-event", "local-lab"]


class WriteupPolicy(StrEnum):
    """When a writeup may leave the private engagement workspace."""

    PRIVATE_UNTIL_RETIRED = "private-until-retired"
    PRIVATE_UNTIL_EVENT_ENDS = "private-until-event-ends"
    CHECK_PLATFORM_RULES = "check-platform-rules"
    UNRESTRICTED = "unrestricted"


_BRACED_BODY = r"\{[^\s{}]{1,200}\}"
GENERIC_FLAG_FORMAT = rf"\b[A-Za-z0-9_]{{2,32}}{_BRACED_BODY}"
HEX32_FLAG_FORMAT = r"\b[0-9a-f]{32}\b"


@dataclass(frozen=True, slots=True)
class PlatformProfile:
    id: PlatformId
    display_name: str
    flag_formats: tuple[str, ...]
    writeup_policy: WriteupPolicy
    requires_rules_url: bool
    rules_hint: str


_ALL_PROFILES = (
    PlatformProfile(
        id="htb-labs",
        display_name="Hack The Box Labs (machines and challenges)",
        flag_formats=(rf"HTB{_BRACED_BODY}", HEX32_FLAG_FORMAT),
        writeup_policy=WriteupPolicy.PRIVATE_UNTIL_RETIRED,
        requires_rules_url=False,
        rules_hint=(
            "Follow the Hack The Box Terms of Service: attack only the machine assigned to you "
            "and never publish writeups or flags for active content."
        ),
    ),
    PlatformProfile(
        id="htb-ctf-event",
        display_name="Hack The Box CTF event",
        flag_formats=(rf"HTB{_BRACED_BODY}",),
        writeup_policy=WriteupPolicy.PRIVATE_UNTIL_EVENT_ENDS,
        requires_rules_url=True,
        rules_hint=(
            "Confirm the event rules permit AI agents before starting; HTB organizers enable "
            "AI/MCP access per event."
        ),
    ),
    PlatformProfile(
        id="thm-room",
        display_name="TryHackMe room",
        flag_formats=(rf"THM{_BRACED_BODY}",),
        writeup_policy=WriteupPolicy.CHECK_PLATFORM_RULES,
        requires_rules_url=False,
        rules_hint=(
            "TryHackMe's Acceptable Use Policy limits tools and techniques to the machines "
            "assigned to you; check the room's rules before publishing a writeup."
        ),
    ),
    PlatformProfile(
        id="ctfd-event",
        display_name="CTFd-hosted event",
        flag_formats=(GENERIC_FLAG_FORMAT,),
        writeup_policy=WriteupPolicy.PRIVATE_UNTIL_EVENT_ENDS,
        requires_rules_url=True,
        rules_hint=(
            "Many CTF events restrict or ban LLM use; link the rules that permit AI agents and "
            "respect the event's writeup embargo."
        ),
    ),
    PlatformProfile(
        id="local-lab",
        display_name="Local lab you control",
        flag_formats=(GENERIC_FLAG_FORMAT,),
        writeup_policy=WriteupPolicy.UNRESTRICTED,
        requires_rules_url=False,
        rules_hint=(
            "Only target machines you own or are explicitly authorized to test, such as "
            "containers or VMs you started yourself."
        ),
    ),
)

PROFILES: Mapping[str, PlatformProfile] = MappingProxyType({p.id: p for p in _ALL_PROFILES})


def get_profile(platform_id: str) -> PlatformProfile:
    """Look up a platform profile, raising :class:`ManifestError` for unknown ids."""
    try:
        return PROFILES[platform_id]
    except KeyError:
        choices = ", ".join(PROFILES)
        raise ManifestError(f"unknown platform {platform_id!r}; choose one of: {choices}") from None
