"""Every shell or fetch decision inside an engagement lands in the evidence log.

The log is part of the guarantee: a decision that cannot be recorded is not allowed.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ctfwarden.evidence import EvidenceRecord
from ctfwarden.guard.clients import CLIENTS
from ctfwarden.guard.log import MAX_LOGGED_TEXT
from ctfwarden.guard.run import run_guard
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


def shell(command: str) -> dict[str, Any]:
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def decide(payload: dict[str, Any], cwd: Path, client: str = "claude") -> str:
    response = run_guard(
        CLIENTS[client], json.dumps(payload), manifest=None, environ={}, cwd=cwd, now=NOW
    )
    return response.stdout


def logged(engagement: Path) -> tuple[EvidenceRecord, ...]:
    return Workspace(engagement).evidence_log().records()


@pytest.fixture
def engagement(manifest_file: Path) -> Path:
    return manifest_file.parent


def test_allowed_shell_call_is_recorded(engagement: Path) -> None:
    assert decide(shell("nmap -sV 10.10.10.3"), engagement) == ""
    (record,) = logged(engagement)
    assert record.kind == "guard.decision"
    assert record.at == NOW.isoformat()
    assert dict(record.data) == {
        "client": "claude",
        "tool": "shell",
        "verdict": "allow",
        "text": "nmap -sV 10.10.10.3",
        "truncated": False,
    }


def test_denied_call_is_recorded_with_its_reason(engagement: Path) -> None:
    stdout = decide(shell("curl http://10.10.10.99/"), engagement)
    reason = json.loads(stdout)["hookSpecificOutput"]["permissionDecisionReason"]
    (record,) = logged(engagement)
    assert record.data["verdict"] == "deny"
    assert record.data["reason"] == reason


def test_fetch_calls_are_recorded_as_fetch(engagement: Path) -> None:
    payload = {"tool": "webfetch", "args": {"url": "http://box.htb/"}}
    decide(payload, engagement, client="opencode")
    (record,) = logged(engagement)
    assert (record.data["client"], record.data["tool"]) == ("opencode", "fetch")


def test_other_tools_are_not_recorded(engagement: Path) -> None:
    decide({"tool_name": "Read", "tool_input": {"file_path": "/etc/hosts"}}, engagement)
    assert logged(engagement) == ()


def test_outside_an_engagement_nothing_is_written(tmp_path: Path) -> None:
    assert decide(shell("ls"), tmp_path) == ""
    assert not (tmp_path / ".ctf").exists()


def test_long_commands_are_truncated(engagement: Path) -> None:
    decide(shell("echo " + "a" * (MAX_LOGGED_TEXT * 2)), engagement)
    (record,) = logged(engagement)
    assert len(record.data["text"]) == MAX_LOGGED_TEXT
    assert record.data["truncated"] is True


def test_unrecordable_allow_becomes_a_deny(engagement: Path) -> None:
    state = Workspace(engagement).ensure_state_dir()
    (state / "evidence.jsonl").write_text("{not a record\n", encoding="utf-8")
    reason = json.loads(decide(shell("nmap 10.10.10.3"), engagement))["hookSpecificOutput"][
        "permissionDecisionReason"
    ]
    assert "evidence log" in reason
    assert "ctfw evidence verify" in reason


def test_unrecordable_deny_keeps_its_own_reason(engagement: Path) -> None:
    state = Workspace(engagement).ensure_state_dir()
    (state / "evidence.jsonl").write_text("{not a record\n", encoding="utf-8")
    stdout = decide(shell("nmap 10.10.10.99"), engagement)
    assert "outside the engagement scope" in stdout
