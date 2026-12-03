"""``guard.decision`` evidence records, one per shell or fetch call checked during an engagement.

The writer clips logged text by its stored (JSON-escaped) size, so a record always fits the
evidence log whatever characters a command contains. Readers parse records strictly: a
malformed decision is reported as a broken log rather than miscounted or mistaken for an allow.
"""

from __future__ import annotations

from dataclasses import dataclass

from ctfwarden.errors import EvidenceError
from ctfwarden.evidence import EvidenceRecord, clip_stored
from ctfwarden.guard.model import DECISION_KIND, Decision, ToolCall, ToolKind, Verdict

MAX_LOGGED_TEXT = 8000
"""Stored characters of a command line or fetch argument kept in a record."""
MAX_LOGGED_REASON = 2000
"""Stored characters of a deny reason kept in a record."""
_FIELDS = frozenset({"client", "tool", "verdict", "text", "truncated"})


@dataclass(frozen=True, slots=True)
class LoggedDecision:
    seq: int
    at: str
    client: str
    tool: ToolKind
    verdict: Verdict
    text: str
    truncated: bool
    """True when ``text`` is only the start of what the agent sent."""
    reason: str
    """Why the call was denied; empty for an allow."""


def decision_data(client: str, call: ToolCall, decision: Decision) -> dict[str, object]:
    """The record data for ``decision`` on ``call``."""
    text = clip_stored(call.text, MAX_LOGGED_TEXT)
    data: dict[str, object] = {
        "client": client,
        "tool": call.kind.value,
        "verdict": decision.verdict.value,
        "text": text,
        "truncated": text != call.text,
    }
    if decision.verdict is Verdict.DENY:
        data["reason"] = clip_stored(decision.reason, MAX_LOGGED_REASON)
    return data


def logged_decision(record: EvidenceRecord) -> LoggedDecision:
    """Read a decision record back; raises :class:`EvidenceError` if it is malformed."""
    try:
        return _parse(record)
    except (TypeError, ValueError) as error:
        raise EvidenceError(
            f"evidence record {record.seq} is not a valid guard decision: {error}"
        ) from error


def _parse(record: EvidenceRecord) -> LoggedDecision:
    if record.kind != DECISION_KIND:
        raise ValueError(f"kind is {record.kind!r}")
    data = record.data
    if not isinstance(data.get("verdict"), str):
        raise TypeError("verdict must be text")
    verdict = Verdict(data["verdict"])
    expected = _FIELDS | ({"reason"} if verdict is Verdict.DENY else set())
    if set(data) != expected:
        raise ValueError(f"fields are {sorted(data)}, expected {sorted(expected)}")
    client, text, reason = data["client"], data["text"], data.get("reason", "")
    if not (isinstance(client, str) and isinstance(text, str) and isinstance(reason, str)):
        raise TypeError("client, text and reason must be text")
    if not isinstance(data["truncated"], bool):
        raise TypeError("truncated must be true or false")
    return LoggedDecision(
        seq=record.seq,
        at=record.at,
        client=client,
        tool=ToolKind(data["tool"]),
        verdict=verdict,
        text=text,
        truncated=data["truncated"],
        reason=reason,
    )
