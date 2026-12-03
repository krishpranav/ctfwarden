"""Rebuild the flag ledger from the evidence log.

Records were validated when written, but the log is only tamper-evident, not tamper-proof, so
every flag record is checked again here and a malformed one is reported, never skipped.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from ctfwarden.errors import EvidenceError, RecordError
from ctfwarden.evidence import EvidenceRecord
from ctfwarden.flags.model import (
    CLAIM_KIND,
    CONFIRM_KIND,
    FLAG_KINDS,
    REJECT_KIND,
    Artifact,
    FlagEntry,
    FlagStatus,
    ReplayOutcome,
)

_SHA256 = re.compile(r"[0-9a-f]{64}")
_CLAIM_FIELDS = frozenset({"value", "challenge", "method", "evidence", "artifact"})
_REPLAY_FIELDS = frozenset(
    {"claim", "record", "outcome", "exit_code", "output_sha256", "output_bytes"}
)


@dataclass(frozen=True, slots=True)
class _Progress:
    decision: str | None = None
    note: str = ""
    replayed: bool = False
    replay: ReplayOutcome | None = None


def ledger(records: Sequence[EvidenceRecord]) -> tuple[FlagEntry, ...]:
    """All flags in claim order; a repeated claim of the same value is ignored."""
    claims: dict[int, FlagEntry] = {}
    progress: dict[int, _Progress] = {}
    for record in records:
        if record.kind not in FLAG_KINDS:
            continue
        try:
            _apply(record, claims, progress)
        except (RecordError, KeyError, ValueError) as error:
            raise EvidenceError(
                f"evidence record {record.seq} is not a valid {record.kind} record: {error}"
            ) from error
    return tuple(_finish(entry, progress[seq]) for seq, entry in claims.items())


def find_flag(entries: Sequence[FlagEntry], flag_id: str) -> FlagEntry:
    wanted = flag_id.strip().upper()
    for entry in entries:
        if entry.id == wanted:
            return entry
    raise RecordError(f"no flag {wanted}; see `ctfw flag list`")


def _apply(
    record: EvidenceRecord, claims: dict[int, FlagEntry], progress: dict[int, _Progress]
) -> None:
    data = record.data
    if record.kind == CLAIM_KIND:
        entry = _claim(record, f"F{len(claims) + 1}")
        if all(existing.value != entry.value for existing in claims.values()):
            claims[record.seq] = entry
            progress[record.seq] = _Progress()
        return
    claim = _number(data, "claim")
    if claim not in claims:
        raise RecordError(f"refers to claim #{claim}, which is not a flag claim")
    progress[claim] = _progress(record.kind, data, progress[claim])


def _progress(kind: str, data: Mapping[str, Any], current: _Progress) -> _Progress:
    if kind == CONFIRM_KIND:
        _fields(data, {"claim", "note"})
        return replace(current, decision=kind, note=_text(data, "note"))
    if kind == REJECT_KIND:
        _fields(data, {"claim", "reason"})
        return replace(current, decision=kind, note=_text(data, "reason"))
    _fields(data, _REPLAY_FIELDS)
    _number(data, "record")
    outcome = ReplayOutcome(_text(data, "outcome"))
    return replace(
        current, replay=outcome, replayed=current.replayed or outcome is ReplayOutcome.FOUND
    )


def _claim(record: EvidenceRecord, flag_id: str) -> FlagEntry:
    data = record.data
    _fields(data, _CLAIM_FIELDS)
    evidence = data["evidence"]
    if not isinstance(evidence, list):
        raise RecordError("'evidence' must be a list")
    return FlagEntry(
        id=flag_id,
        seq=record.seq,
        claimed_at=record.at,
        value=_text(data, "value"),
        challenge=_text(data, "challenge"),
        method=_text(data, "method"),
        evidence=tuple(_number({"evidence": item}, "evidence") for item in evidence),
        artifact=_artifact(data["artifact"]),
        status=FlagStatus.UNVERIFIED,
    )


def _artifact(value: object) -> Artifact | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise RecordError("'artifact' must be an object or null")
    _fields(value, {"path", "sha256"})
    digest = _text(value, "sha256")
    if _SHA256.fullmatch(digest) is None:
        raise RecordError("'artifact.sha256' is not a SHA-256 digest")
    return Artifact(path=_text(value, "path"), sha256=digest)


def _finish(entry: FlagEntry, progress: _Progress) -> FlagEntry:
    if progress.decision == REJECT_KIND:
        status = FlagStatus.REJECTED
    elif progress.decision == CONFIRM_KIND:
        status = FlagStatus.VERIFIED_PLATFORM
    elif progress.replayed:
        status = FlagStatus.VERIFIED_REPLAY
    elif entry.artifact is not None:
        status = FlagStatus.ARTIFACT_MATCHED
    else:
        status = FlagStatus.UNVERIFIED
    return replace(entry, status=status, note=progress.note, replay=progress.replay)


def _fields(data: Mapping[str, Any], expected: set[str] | frozenset[str]) -> None:
    if set(data) != set(expected):
        raise RecordError(f"fields are {sorted(data)}, expected {sorted(expected)}")


def _text(data: Mapping[str, Any], key: str) -> str:
    value = data[key]
    if not isinstance(value, str):
        raise RecordError(f"'{key}' must be text")
    return value


def _number(data: Mapping[str, Any], key: str) -> int:
    value = data[key]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RecordError(f"'{key}' must be a record number")
    return value
