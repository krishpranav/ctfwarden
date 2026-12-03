"""Checkpoints: the agent's saved progress, so a fresh session can resume where it stopped."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.checkpoints import (
    MAX_NEXT_STEPS,
    MAX_STEP_CHARS,
    MAX_SUMMARY_CHARS,
    Checkpoint,
    latest_checkpoint,
    save_checkpoint,
)
from ctfwarden.errors import EvidenceError, RecordError
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
LATER = datetime(2026, 12, 2, 13, 30, tzinfo=UTC)


@pytest.fixture
def workspace(tmp_path: Path) -> Workspace:
    return Workspace(tmp_path)


def latest(workspace: Workspace) -> Checkpoint | None:
    return latest_checkpoint(workspace.evidence_log().records())


def test_no_checkpoint_yet(workspace: Workspace) -> None:
    assert latest(workspace) is None


def test_latest_checkpoint_wins(workspace: Workspace) -> None:
    save_checkpoint(
        workspace, stage="recon", summary="Ports 22, 80 open.", next_steps=["map the site"], now=NOW
    )
    saved = save_checkpoint(
        workspace, stage="access", summary="Shell as www-data.", next_steps=[], now=LATER
    )
    assert saved == Checkpoint(
        stage="access", summary="Shell as www-data.", next_steps=(), seq=1, at=LATER.isoformat()
    )
    assert latest(Workspace(workspace.root)) == saved  # a new session reads the same state


def test_text_is_trimmed_and_multiline_summaries_are_kept(workspace: Workspace) -> None:
    saved = save_checkpoint(
        workspace, stage=" recon ", summary="  line one\nline two  ", next_steps=[" a "], now=NOW
    )
    assert (saved.stage, saved.summary, saved.next_steps) == ("recon", "line one\nline two", ("a",))


@pytest.mark.parametrize(
    ("stage", "summary", "next_steps", "problem"),
    [
        ("Recon", "ok", [], "stage"),
        ("", "ok", [], "stage"),
        ("has space", "ok", [], "stage"),
        ("x" * 33, "ok", [], "stage"),
        ("recon", "   ", [], "summary"),
        ("recon", "x" * (MAX_SUMMARY_CHARS + 1), [], "summary"),
        ("recon", "bell\x07", [], "summary"),
        ("recon", "ok", ["step"] * (MAX_NEXT_STEPS + 1), "next steps"),
        ("recon", "ok", ["x" * (MAX_STEP_CHARS + 1)], "next step"),
        ("recon", "ok", ["two\nlines"], "next step"),
        ("recon", "ok", [""], "next step"),
    ],
)
def test_invalid_checkpoints_are_refused(
    workspace: Workspace, stage: str, summary: str, next_steps: list[str], problem: str
) -> None:
    with pytest.raises(RecordError, match=problem):
        save_checkpoint(workspace, stage=stage, summary=summary, next_steps=next_steps, now=NOW)
    assert not workspace.evidence_path.exists()


def test_malformed_checkpoint_record_is_reported(workspace: Workspace) -> None:
    workspace.record("checkpoint", {"stage": 7}, now=NOW)
    with pytest.raises(EvidenceError, match="record 0"):
        latest(workspace)


def test_next_steps_must_be_a_list(workspace: Workspace) -> None:
    with pytest.raises(RecordError, match="next steps must be a list"):
        save_checkpoint(workspace, stage="recon", summary="ok", next_steps="step", now=NOW)
