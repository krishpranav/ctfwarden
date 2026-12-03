"""Value types shared by the guard engine and the client adapters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from ctfwarden.manifest.models import EngagementMode, Manifest
from ctfwarden.scope import Scope
from ctfwarden.scope.targets import IPAddress

DECISION_KIND = "guard.decision"
"""Evidence record kind for one guard decision (see ``ctfwarden.guard.run``)."""


class ToolKind(StrEnum):
    SHELL = "shell"
    """Runs a command line."""
    FETCH = "fetch"
    """Fetches URLs from the client process."""
    OTHER = "other"
    """Reads, edits, search and everything else that does not reach the network itself."""


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A client tool call reduced to what the guard checks: the command line, URL or prompt."""

    kind: ToolKind
    text: str = ""


class Verdict(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True, slots=True)
class Decision:
    verdict: Verdict
    reason: str = ""

    @classmethod
    def deny(cls, reason: str) -> Decision:
        return cls(Verdict.DENY, reason)


ALLOW = Decision(Verdict.ALLOW)


@dataclass(frozen=True, slots=True)
class GuardPolicy:
    """Everything a decision depends on, snapshotted for one tool call."""

    scope: Scope
    mode: EngagementMode = "solve"
    expires_at: datetime | None = None
    kill_reason: str | None = None
    local_addresses: frozenset[IPAddress] = frozenset()

    @classmethod
    def from_manifest(
        cls,
        manifest: Manifest,
        *,
        kill_reason: str | None,
        local_addresses: frozenset[IPAddress],
    ) -> GuardPolicy:
        return cls(
            scope=manifest.to_scope(),
            mode=manifest.engagement.mode,
            expires_at=manifest.engagement.expires_at,
            kill_reason=kill_reason,
            local_addresses=local_addresses,
        )
