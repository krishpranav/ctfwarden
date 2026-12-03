"""The tools ctfwarden offers agents over MCP.

Agents can read the engagement and its progress, list their own recorded commands (so they can
cite them), save checkpoints, and claim flags. Operator actions (confirming, rejecting or
replaying flags; the kill switch) are deliberately not offered.

Every call loads the manifest and evidence afresh, so edits, the kill switch and records made
by hooks are seen immediately.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from ctfwarden.checkpoints import save_checkpoint
from ctfwarden.flags import FlagEntry, claim_flag, ledger
from ctfwarden.guard.log import logged_decision
from ctfwarden.guard.model import DECISION_KIND
from ctfwarden.manifest import Manifest, load_manifest, resolve_manifest_path
from ctfwarden.mcpserver.protocol import ToolFailure, ToolResult
from ctfwarden.status import EngagementStatus, engagement_status, render_brief
from ctfwarden.workspace import Workspace

DEFAULT_ACTIVITY_LIMIT = 20
MAX_ACTIVITY_LIMIT = 50
MAX_ACTIVITY_TEXT_CHARS = 500

INSTRUCTIONS = (
    "ctfwarden keeps this engagement inside its authorized scope and records what happens. "
    "Call engagement_info first for the scope, mode and flag formats, and engagement_status "
    "when resuming. Save a checkpoint after every milestone. When you find a flag, claim it "
    "with claim_flag, citing the record numbers of the commands that revealed it (see "
    "recent_activity) and, if you saved their output to a file, that file as the artifact. "
    "Only the operator can confirm a flag."
)


@dataclass(frozen=True, slots=True)
class EngagementSource:
    """Where the engagement comes from; resolved again on every call."""

    manifest: Path | None
    cwd: Path
    environ: Mapping[str, str]
    clock: Callable[[], datetime]

    def open(self) -> tuple[Manifest, Workspace]:
        path = resolve_manifest_path(self.manifest, cwd=self.cwd, environ=self.environ)
        return load_manifest(path), Workspace.for_manifest(path)


Arguments = Mapping[str, Any]


def _check_arguments(
    arguments: Arguments, *, required: Sequence[str] = (), optional: Sequence[str] = ()
) -> None:
    unexpected = sorted(set(arguments) - set(required) - set(optional))
    if unexpected:
        raise ToolFailure(f"unexpected argument: {', '.join(unexpected)}")
    missing = [name for name in required if name not in arguments]
    if missing:
        raise ToolFailure(f"missing required argument: {', '.join(missing)}")


def _json_result(data: Mapping[str, Any]) -> ToolResult:
    return ToolResult(text=json.dumps(data, indent=2, ensure_ascii=False), data=data)


def _flag_data(entry: FlagEntry) -> dict[str, Any]:
    artifact = entry.artifact
    return {
        "id": entry.id,
        "status": entry.status.value,
        "challenge": entry.challenge,
        "value": entry.value,
        "method": entry.method,
        "claimed_at": entry.claimed_at,
        "evidence": list(entry.evidence),
        "artifact": None
        if artifact is None
        else {"path": artifact.path, "sha256": artifact.sha256},
        "note": entry.note,
        "replay": None if entry.replay is None else entry.replay.value,
    }


def engagement_info(source: EngagementSource, arguments: Arguments) -> ToolResult:
    _check_arguments(arguments)
    manifest, workspace = source.open()
    engagement = manifest.engagement
    return _json_result(
        {
            "name": engagement.name,
            "platform": engagement.platform,
            "mode": engagement.mode,
            "expires_at": engagement.expires_at.isoformat() if engagement.expires_at else None,
            "expired": manifest.is_expired(source.clock()),
            "scope": list(manifest.scope.targets),
            "flag_formats": [pattern.pattern for pattern in manifest.flag_patterns()],
            "writeup_policy": manifest.profile.writeup_policy.value,
            "rules": manifest.profile.rules_hint,
            "kill_switch": workspace.kill_switch_reason(),
        }
    )


def _status_data(status: EngagementStatus, kill_reason: str | None) -> dict[str, Any]:
    checkpoint = status.checkpoint
    return {
        "checkpoint": None
        if checkpoint is None
        else {
            "stage": checkpoint.stage,
            "summary": checkpoint.summary,
            "next_steps": list(checkpoint.next_steps),
            "record": checkpoint.seq,
            "at": checkpoint.at,
        },
        "flags": [
            {"id": flag.id, "challenge": flag.challenge, "status": flag.status.value}
            for flag in status.flags
        ],
        "guard": {"allowed": status.allowed, "denied": status.denied},
        "evidence": {"records": status.records, "head": status.head},
        "kill_switch": kill_reason,
    }


def engagement_status_tool(source: EngagementSource, arguments: Arguments) -> ToolResult:
    _check_arguments(arguments)
    manifest, workspace = source.open()
    status = engagement_status(workspace.evidence_log().records())
    kill_reason = workspace.kill_switch_reason()
    return ToolResult(
        text=render_brief(manifest, status, kill_reason), data=_status_data(status, kill_reason)
    )


def _activity_limit(arguments: Arguments) -> int:
    limit = arguments.get("limit", DEFAULT_ACTIVITY_LIMIT)
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_ACTIVITY_LIMIT
    ):
        raise ToolFailure(f"limit must be a whole number from 1 to {MAX_ACTIVITY_LIMIT}")
    return limit


def recent_activity(source: EngagementSource, arguments: Arguments) -> ToolResult:
    _check_arguments(arguments, optional=("limit",))
    limit = _activity_limit(arguments)
    _, workspace = source.open()
    records = workspace.evidence_log().records()
    decisions = [logged_decision(record) for record in records if record.kind == DECISION_KIND]
    entries = []
    for decision in reversed(decisions[-limit:]):
        entry = {
            "record": decision.seq,
            "at": decision.at,
            "tool": decision.tool.value,
            "verdict": decision.verdict.value,
            "text": decision.text[:MAX_ACTIVITY_TEXT_CHARS],
        }
        if decision.reason:
            entry["reason"] = decision.reason
        entries.append(entry)
    return _json_result({"records": entries})


def save_checkpoint_tool(source: EngagementSource, arguments: Arguments) -> ToolResult:
    _check_arguments(arguments, required=("stage", "summary"), optional=("next_steps",))
    _, workspace = source.open()
    checkpoint = save_checkpoint(
        workspace,
        stage=arguments["stage"],
        summary=arguments["summary"],
        next_steps=arguments.get("next_steps", []),
        now=source.clock(),
    )
    return _json_result({"record": checkpoint.seq, "stage": checkpoint.stage})


def claim_flag_tool(source: EngagementSource, arguments: Arguments) -> ToolResult:
    _check_arguments(
        arguments, required=("value", "challenge", "method"), optional=("evidence", "artifact")
    )
    manifest, workspace = source.open()
    entry = claim_flag(
        workspace,
        manifest,
        value=arguments["value"],
        challenge=arguments["challenge"],
        method=arguments["method"],
        evidence=arguments.get("evidence", []),
        artifact=arguments.get("artifact"),
        now=source.clock(),
    )
    data = _flag_data(entry)
    summary = (
        f"{entry.id} ({entry.challenge}) is {entry.status}. Do not submit it to the platform "
        "yourself; the operator confirms flags."
    )
    return ToolResult(text=f"{summary}\n\n{json.dumps(data, indent=2)}", data=data)


def list_flags(source: EngagementSource, arguments: Arguments) -> ToolResult:
    _check_arguments(arguments)
    _, workspace = source.open()
    flags = ledger(workspace.evidence_log().records())
    return _json_result({"flags": [_flag_data(entry) for entry in flags]})
