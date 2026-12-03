"""Engagement status and the resume brief derived from the evidence log."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.checkpoints import save_checkpoint
from ctfwarden.evidence import GENESIS
from ctfwarden.flags import claim_flag
from ctfwarden.manifest import Manifest, load_manifest
from ctfwarden.status import (
    MAX_BRIEF_TEXT_CHARS,
    MAX_RECENT_DENIALS,
    engagement_status,
    render_brief,
)
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


@pytest.fixture
def manifest(manifest_file: Path) -> Manifest:
    return load_manifest(manifest_file)


@pytest.fixture
def workspace(manifest_file: Path) -> Workspace:
    return Workspace.for_manifest(manifest_file)


def decision(workspace: Workspace, text: str, verdict: str, reason: str = "") -> None:
    data: dict[str, object] = {
        "client": "codex",
        "tool": "shell",
        "verdict": verdict,
        "text": text,
        "truncated": False,
    }
    if reason:
        data["reason"] = reason
    workspace.record("guard.decision", data, now=NOW)


def test_empty_engagement(workspace: Workspace) -> None:
    status = engagement_status(workspace.evidence_log().records())
    assert (status.records, status.head, status.checkpoint, status.flags) == (0, GENESIS, None, ())
    assert (status.allowed, status.denied, status.recent_denials) == (0, 0, ())


def test_counts_and_recent_denials(workspace: Workspace) -> None:
    decision(workspace, "nmap 10.10.10.3", "allow")
    for n in range(MAX_RECENT_DENIALS + 2):
        decision(workspace, f"curl http://10.10.10.{90 + n}/", "deny", f"reason {n}")
    status = engagement_status(workspace.evidence_log().records())
    assert (status.allowed, status.denied) == (1, MAX_RECENT_DENIALS + 2)
    assert [denial.reason for denial in status.recent_denials] == [
        f"reason {n}" for n in range(MAX_RECENT_DENIALS + 1, 1, -1)
    ]
    assert status.head == workspace.evidence_log().head()


def test_brief_has_everything_needed_to_resume(workspace: Workspace, manifest: Manifest) -> None:
    save_checkpoint(
        workspace,
        stage="access",
        summary="Web shell as www-data via upload form.",
        next_steps=["enumerate sudo rights", "check cron jobs"],
        now=NOW,
    )
    claim_flag(workspace, manifest, value="HTB{us3r}", challenge="user", method="cat", now=NOW)
    decision(workspace, "curl http://10.10.10.99/", "deny", "10.10.10.99 is outside the scope")
    brief = render_brief(manifest, engagement_status(workspace.evidence_log().records()), None)
    for expected in (
        "lame (htb-labs, mode: solve)",
        "10.10.10.3, box.htb",
        "Kill switch: not engaged",
        "Stage: access",
        "Web shell as www-data via upload form.",
        "- enumerate sudo rights",
        "  - F1 [unverified] user",
        "0 allowed, 1 denied",
        "curl http://10.10.10.99/ (10.10.10.99 is outside the scope)",
    ):
        assert expected in brief


def test_brief_for_a_fresh_engagement(workspace: Workspace, manifest: Manifest) -> None:
    brief = render_brief(manifest, engagement_status(()), "operator stop")
    assert "Kill switch: ENGAGED (operator stop)" in brief
    assert "No checkpoint saved yet." in brief
    assert "Flags: none claimed" in brief


def test_brief_without_next_steps(workspace: Workspace, manifest: Manifest) -> None:
    save_checkpoint(workspace, stage="done", summary="Rooted.", next_steps=[], now=NOW)
    brief = render_brief(manifest, engagement_status(workspace.evidence_log().records()), None)
    assert "Stage: done" in brief
    assert "Next steps" not in brief


def test_long_denials_are_shortened(workspace: Workspace, manifest: Manifest) -> None:
    decision(workspace, "curl " + "a" * 500, "deny", "ctfwarden: blocked: too far")
    brief = render_brief(manifest, engagement_status(workspace.evidence_log().records()), None)
    assert "(too far)" in brief
    assert "a" * MAX_BRIEF_TEXT_CHARS not in brief
