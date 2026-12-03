"""``guard.decision`` records: always small enough to log, and read back strictly."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.errors import EvidenceError
from ctfwarden.evidence import stored_length
from ctfwarden.guard import CLIENTS
from ctfwarden.guard.log import (
    MAX_LOGGED_REASON,
    MAX_LOGGED_TEXT,
    LoggedDecision,
    decision_data,
    logged_decision,
)
from ctfwarden.guard.model import Decision, ToolCall, ToolKind, Verdict
from ctfwarden.guard.run import run_guard
from ctfwarden.status import engagement_status
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
ASTRAL = "\U0001f600"
ALLOW = Decision(Verdict.ALLOW, "")


@pytest.fixture
def workspace(manifest_file: Path) -> Workspace:
    return Workspace.for_manifest(manifest_file)


def test_long_non_ascii_commands_are_clipped_to_fit(workspace: Workspace) -> None:
    command = "echo " + ASTRAL * 5000
    data = decision_data("claude", ToolCall(ToolKind.SHELL, command), ALLOW)
    assert data["truncated"] is True
    assert isinstance(data["text"], str)
    assert stored_length(data["text"]) <= MAX_LOGGED_TEXT
    assert command.startswith(data["text"])
    workspace.record("guard.decision", data, now=NOW)


def test_long_deny_reasons_are_clipped() -> None:
    denied = Decision(Verdict.DENY, ASTRAL * 5000)
    data = decision_data("codex", ToolCall(ToolKind.FETCH, "http://x.htb/"), denied)
    assert isinstance(data["reason"], str)
    assert stored_length(data["reason"]) <= MAX_LOGGED_REASON
    assert data["truncated"] is False


def test_the_guard_allows_long_non_ascii_commands(workspace: Workspace) -> None:
    payload = {"tool_name": "Bash", "tool_input": {"command": "echo " + ASTRAL * 1500}}
    response = run_guard(
        CLIENTS["claude"],
        json.dumps(payload),
        manifest=None,
        environ={},
        cwd=workspace.root,
        now=NOW,
    )
    assert response.stdout == ""
    (record,) = workspace.evidence_log().records()
    assert record.data["truncated"] is True


def test_records_read_back_as_written(workspace: Workspace) -> None:
    denied = Decision(Verdict.DENY, "out of scope")
    data = decision_data("gemini", ToolCall(ToolKind.SHELL, "nmap 1.1.1.1"), denied)
    record = workspace.record("guard.decision", data, now=NOW)
    assert logged_decision(record) == LoggedDecision(
        seq=0,
        at=NOW.isoformat(),
        client="gemini",
        tool=ToolKind.SHELL,
        verdict=Verdict.DENY,
        text="nmap 1.1.1.1",
        truncated=False,
        reason="out of scope",
    )


VALID = {"client": "claude", "tool": "shell", "verdict": "allow", "text": "id", "truncated": False}


@pytest.mark.parametrize(
    "data",
    [
        {**VALID, "verdict": "maybe"},
        {k: v for k, v in VALID.items() if k != "verdict"},
        {**VALID, "tool": "teleport"},
        {**VALID, "text": 7},
        {**VALID, "truncated": "no"},
        {**VALID, "client": None},
        {**VALID, "reason": "allowed with a reason"},
        {**VALID, "verdict": "deny"},
        {**VALID, "verdict": "deny", "reason": 3},
        {**VALID, "extra": 1},
    ],
)
def test_malformed_records_break_the_log(workspace: Workspace, data: dict[str, object]) -> None:
    record = workspace.record("guard.decision", data, now=NOW)
    with pytest.raises(EvidenceError, match="record 0 is not a valid guard decision"):
        logged_decision(record)
    with pytest.raises(EvidenceError, match="not a valid guard decision"):
        engagement_status(workspace.evidence_log().records())


def test_other_kinds_are_not_decisions(workspace: Workspace) -> None:
    record = workspace.record("note", {}, now=NOW)
    with pytest.raises(EvidenceError, match="kind is 'note'"):
        logged_decision(record)
