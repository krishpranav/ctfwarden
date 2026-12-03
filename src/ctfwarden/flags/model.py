"""Flag ledger value types and evidence record kinds.

A flag's status is derived from the records about it, strongest proof first:

- ``rejected`` / ``verified-platform``: the operator's latest decision (``ctfw flag reject`` or
  ``ctfw flag confirm``) after checking the platform. Agents cannot record these.
- ``verified-replay``: the operator re-ran a recorded command and its output held the flag.
- ``artifact-matched``: at claim time, a file in the engagement directory held the flag; its
  SHA-256 is sealed in the claim record. Not a verification: the agent can write any file.
- ``unverified``: claimed, and matching the engagement's flag formats, but not yet proven.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

CLAIM_KIND = "flag.claim"
CONFIRM_KIND = "flag.confirm"
REJECT_KIND = "flag.reject"
REPLAY_KIND = "flag.replay"
FLAG_KINDS = frozenset({CLAIM_KIND, CONFIRM_KIND, REJECT_KIND, REPLAY_KIND})


class FlagStatus(StrEnum):
    UNVERIFIED = "unverified"
    ARTIFACT_MATCHED = "artifact-matched"
    VERIFIED_REPLAY = "verified-replay"
    VERIFIED_PLATFORM = "verified-platform"
    REJECTED = "rejected"


class ReplayOutcome(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not-found"
    FAILED = "failed"
    TIMED_OUT = "timed-out"


@dataclass(frozen=True, slots=True)
class Artifact:
    path: str
    """Relative to the engagement directory, with ``/`` separators."""
    sha256: str


@dataclass(frozen=True, slots=True)
class FlagEntry:
    id: str
    """``F1``, ``F2``, ... in claim order."""
    seq: int
    """Evidence record number of the claim; operator and replay records refer to it."""
    claimed_at: str
    value: str
    challenge: str
    method: str
    evidence: tuple[int, ...]
    artifact: Artifact | None
    status: FlagStatus
    note: str = ""
    """The operator's confirmation note or rejection reason."""
    replay: ReplayOutcome | None = None
    """Outcome of the latest replay, if any."""
