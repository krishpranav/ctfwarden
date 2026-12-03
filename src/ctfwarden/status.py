"""Engagement status and the resume brief, derived from the evidence log.

The brief is what a fresh agent session (or the operator) reads to pick up an engagement: the
scope, the latest checkpoint, the flags so far, and recent denials so they are not retried.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from ctfwarden.checkpoints import Checkpoint, latest_checkpoint
from ctfwarden.evidence import GENESIS, EvidenceRecord
from ctfwarden.flags import FlagEntry, ledger
from ctfwarden.guard.log import logged_decision
from ctfwarden.guard.messages import PREFIX
from ctfwarden.guard.model import DECISION_KIND, Verdict
from ctfwarden.manifest import Manifest

MAX_RECENT_DENIALS = 3
MAX_BRIEF_TEXT_CHARS = 160
HEAD_DISPLAY_CHARS = 16


@dataclass(frozen=True, slots=True)
class Denial:
    seq: int
    text: str
    reason: str


@dataclass(frozen=True, slots=True)
class EngagementStatus:
    records: int
    head: str
    checkpoint: Checkpoint | None
    flags: tuple[FlagEntry, ...]
    allowed: int
    denied: int
    recent_denials: tuple[Denial, ...]
    """Most recent first."""


def engagement_status(records: Sequence[EvidenceRecord]) -> EngagementStatus:
    decisions = [logged_decision(record) for record in records if record.kind == DECISION_KIND]
    denials = [decision for decision in decisions if decision.verdict is Verdict.DENY]
    recent = tuple(
        Denial(seq=denial.seq, text=denial.text, reason=denial.reason)
        for denial in reversed(denials[-MAX_RECENT_DENIALS:])
    )
    return EngagementStatus(
        records=len(records),
        head=records[-1].digest if records else GENESIS,
        checkpoint=latest_checkpoint(records),
        flags=ledger(records),
        allowed=len(decisions) - len(denials),
        denied=len(denials),
        recent_denials=recent,
    )


def render_brief(manifest: Manifest, status: EngagementStatus, kill_reason: str | None) -> str:
    sections = (
        _engagement_section(manifest, kill_reason),
        _checkpoint_section(status.checkpoint),
        _flags_section(status.flags),
        _guard_section(status),
        f"Evidence: {status.records} records, head {status.head[:HEAD_DISPLAY_CHARS]}",
    )
    return "\n\n".join(sections)


def _engagement_section(manifest: Manifest, kill_reason: str | None) -> str:
    engagement = manifest.engagement
    expires = engagement.expires_at.isoformat() if engagement.expires_at else "never"
    kill = "not engaged" if kill_reason is None else f"ENGAGED ({kill_reason})"
    return "\n".join(
        (
            f"Engagement: {engagement.name} ({engagement.platform}, mode: {engagement.mode})",
            f"Scope: {', '.join(manifest.scope.targets)}",
            f"Expires: {expires}",
            f"Kill switch: {kill}",
        )
    )


def _checkpoint_section(checkpoint: Checkpoint | None) -> str:
    if checkpoint is None:
        return "No checkpoint saved yet."
    lines = [
        f"Stage: {checkpoint.stage} (checkpoint #{checkpoint.seq} at {checkpoint.at})",
        "Summary:",
        *(f"  {line}" for line in checkpoint.summary.splitlines()),
    ]
    if checkpoint.next_steps:
        lines += ["Next steps:", *(f"  - {step}" for step in checkpoint.next_steps)]
    return "\n".join(lines)


def _flags_section(flags: Sequence[FlagEntry]) -> str:
    if not flags:
        return "Flags: none claimed"
    # One per line with the status ahead of the agent's text, which cannot then forge a flag.
    return "\n".join(["Flags:", *(f"  - {f.id} [{f.status}] {f.challenge}" for f in flags)])


def _guard_section(status: EngagementStatus) -> str:
    lines = [f"Guard: {status.allowed} allowed, {status.denied} denied"]
    if status.recent_denials:
        lines.append("Recent denials (do not retry these in another form):")
        lines += [
            f"  - {_short(denial.text)} ({_short(denial.reason.removeprefix(PREFIX))})"
            for denial in status.recent_denials
        ]
    return "\n".join(lines)


def _short(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= MAX_BRIEF_TEXT_CHARS else flat[: MAX_BRIEF_TEXT_CHARS - 3] + "..."
