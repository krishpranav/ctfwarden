"""Record flag claims (agent) and platform decisions (operator)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import datetime
from pathlib import PurePosixPath

from ctfwarden.errors import RecordError
from ctfwarden.evidence import EvidenceRecord
from ctfwarden.fields import clean_text
from ctfwarden.files import read_file_beneath
from ctfwarden.flags.ledger import find_flag, ledger
from ctfwarden.flags.model import CLAIM_KIND, CONFIRM_KIND, REJECT_KIND, Artifact, FlagEntry
from ctfwarden.guard.log import logged_decision
from ctfwarden.guard.model import DECISION_KIND, Verdict
from ctfwarden.manifest import Manifest
from ctfwarden.workspace import Workspace

MAX_FLAG_CHARS = 512
MAX_CHALLENGE_CHARS = 64
MAX_METHOD_CHARS = 500
MAX_NOTE_CHARS = 500
MAX_EVIDENCE_REFS = 16
MAX_ARTIFACT_BYTES = 1024 * 1024
MAX_ARTIFACT_PATH_CHARS = 1024


def claim_flag(
    workspace: Workspace,
    manifest: Manifest,
    *,
    value: object,
    challenge: object,
    method: object,
    evidence: Sequence[object] = (),
    artifact: object = None,
    now: datetime,
) -> FlagEntry:
    """Record a flag the agent found. Claiming the same value again returns the first claim."""
    flag = _flag_value(value, manifest)
    data = {
        "value": flag,
        "challenge": clean_text(challenge, "challenge", max_chars=MAX_CHALLENGE_CHARS),
        "method": clean_text(method, "method", max_chars=MAX_METHOD_CHARS, multiline=True),
    }
    records = workspace.evidence_log().records()
    existing = [entry for entry in ledger(records) if entry.value == flag]
    if existing:
        return existing[0]
    proof = None if artifact is None else _artifact(workspace, artifact, flag)
    workspace.record(
        CLAIM_KIND,
        {
            **data,
            "evidence": list(_evidence_refs(evidence, records)),
            "artifact": None if proof is None else {"path": proof.path, "sha256": proof.sha256},
        },
        now=now,
    )
    return _by_value(workspace, flag)


def confirm_flag(workspace: Workspace, flag_id: str, *, note: object, now: datetime) -> FlagEntry:
    """Operator only: the platform accepted the flag."""
    text = clean_text(note, "note", max_chars=MAX_NOTE_CHARS, required=False)
    return _decide(workspace, flag_id, CONFIRM_KIND, {"note": text}, now)


def reject_flag(workspace: Workspace, flag_id: str, *, reason: object, now: datetime) -> FlagEntry:
    """Operator only: the platform refused the flag, or it is wrong."""
    text = clean_text(reason, "reason", max_chars=MAX_NOTE_CHARS)
    return _decide(workspace, flag_id, REJECT_KIND, {"reason": text}, now)


def _decide(
    workspace: Workspace, flag_id: str, kind: str, fields: dict[str, str], now: datetime
) -> FlagEntry:
    entry = find_flag(ledger(workspace.evidence_log().records()), flag_id)
    workspace.record(kind, {"claim": entry.seq, **fields}, now=now, operator=True)
    return find_flag(ledger(workspace.evidence_log().records()), entry.id)


def _by_value(workspace: Workspace, flag: str) -> FlagEntry:
    entries = ledger(workspace.evidence_log().records())
    return next(entry for entry in entries if entry.value == flag)


def _flag_value(value: object, manifest: Manifest) -> str:
    flag = clean_text(value, "flag", max_chars=MAX_FLAG_CHARS)
    patterns = manifest.flag_patterns()
    if not any(pattern.fullmatch(flag) for pattern in patterns):
        formats = ", ".join(pattern.pattern for pattern in patterns)
        raise RecordError(f"flag does not match this engagement's flag formats: {formats}")
    return flag


def _evidence_refs(
    evidence: Sequence[object], records: Sequence[EvidenceRecord]
) -> tuple[int, ...]:
    if isinstance(evidence, str | bytes) or not isinstance(evidence, Sequence):
        raise RecordError("evidence must be a list of evidence record numbers")
    if len(evidence) > MAX_EVIDENCE_REFS:
        raise RecordError(
            f"too many evidence references ({len(evidence)}, limit {MAX_EVIDENCE_REFS})"
        )
    return tuple(dict.fromkeys(_allowed_decision(ref, records) for ref in evidence))


def _allowed_decision(ref: object, records: Sequence[EvidenceRecord]) -> int:
    if isinstance(ref, bool) or not isinstance(ref, int) or not 0 <= ref < len(records):
        raise RecordError(f"no evidence record #{ref}")
    record = records[ref]
    if record.kind != DECISION_KIND:
        raise RecordError(f"evidence record #{ref} is not a guard decision")
    if logged_decision(record).verdict is not Verdict.ALLOW:
        raise RecordError(f"evidence record #{ref} was not allowed by the guard")
    return ref


def _artifact(workspace: Workspace, artifact: object, flag: str) -> Artifact:
    named = clean_text(artifact, "artifact", max_chars=MAX_ARTIFACT_PATH_CHARS)
    relative = PurePosixPath(named)
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise RecordError(
            f"artifact {named!r} must be a file inside the engagement directory, given relative "
            "to it"
        )
    try:
        content = read_file_beneath(
            workspace.root,
            relative,
            max_bytes=MAX_ARTIFACT_BYTES,
            off_limits=workspace.state_dir,
        )
    except OSError as error:
        raise RecordError(f"cannot read artifact {named!r}: {error.strerror or error}") from error
    if flag.encode("utf-8") not in content:
        raise RecordError(f"artifact {named!r} does not contain the flag")
    return Artifact(path=relative.as_posix(), sha256=hashlib.sha256(content).hexdigest())
