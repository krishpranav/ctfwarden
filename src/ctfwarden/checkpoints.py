"""Checkpoints: the agent's saved progress, so a fresh session can resume where it stopped.

Each checkpoint is a ``checkpoint`` evidence record ``{"stage", "summary", "next_steps"}`` and
the latest one in the chain is the current state. Suggested stages for a machine are recon,
access, escalation and done; a jeopardy challenge can use its category (web, crypto, pwn).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime

from ctfwarden.errors import EvidenceError, RecordError
from ctfwarden.evidence import EvidenceRecord
from ctfwarden.fields import clean_text
from ctfwarden.workspace import Workspace

CHECKPOINT_KIND = "checkpoint"
STAGE_PATTERN = re.compile(r"[a-z][a-z0-9-]{0,31}")
MAX_SUMMARY_CHARS = 2000
MAX_NEXT_STEPS = 8
MAX_STEP_CHARS = 200
_FIELDS = frozenset({"stage", "summary", "next_steps"})


@dataclass(frozen=True, slots=True)
class Checkpoint:
    stage: str
    summary: str
    next_steps: tuple[str, ...]
    seq: int
    at: str


def save_checkpoint(
    workspace: Workspace, *, stage: object, summary: object, next_steps: object, now: datetime
) -> Checkpoint:
    stage_text, summary_text, steps = _validated(stage, summary, next_steps)
    data = {"stage": stage_text, "summary": summary_text, "next_steps": list(steps)}
    return _from_record(workspace.record(CHECKPOINT_KIND, data, now=now))


def latest_checkpoint(records: Sequence[EvidenceRecord]) -> Checkpoint | None:
    for record in reversed(records):
        if record.kind == CHECKPOINT_KIND:
            return _from_record(record)
    return None


def _validated(
    stage: object, summary: object, next_steps: object
) -> tuple[str, str, tuple[str, ...]]:
    stage_text = clean_text(stage, "stage", max_chars=32)
    if STAGE_PATTERN.fullmatch(stage_text) is None:
        raise RecordError(
            "stage must be a lowercase slug such as recon, access or escalation "
            f"(got {stage_text!r})"
        )
    summary_text = clean_text(summary, "summary", max_chars=MAX_SUMMARY_CHARS, multiline=True)
    if not isinstance(next_steps, list | tuple):
        raise RecordError("next steps must be a list of text")
    if len(next_steps) > MAX_NEXT_STEPS:
        raise RecordError(f"too many next steps ({len(next_steps)}, limit {MAX_NEXT_STEPS})")
    steps = tuple(clean_text(step, "next step", max_chars=MAX_STEP_CHARS) for step in next_steps)
    return stage_text, summary_text, steps


def _from_record(record: EvidenceRecord) -> Checkpoint:
    try:
        if set(record.data) != _FIELDS:
            raise RecordError(f"fields are {sorted(record.data)}")
        stage, summary, steps = _validated(
            record.data["stage"], record.data["summary"], record.data["next_steps"]
        )
    except RecordError as error:
        raise EvidenceError(
            f"evidence record {record.seq} is not a valid checkpoint: {error}"
        ) from error
    return Checkpoint(stage=stage, summary=summary, next_steps=steps, seq=record.seq, at=record.at)
