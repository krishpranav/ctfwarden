"""Record and log size limits: measured as stored, so any text the fields allow still fits."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.checkpoints import MAX_NEXT_STEPS, MAX_STEP_CHARS, MAX_SUMMARY_CHARS, save_checkpoint
from ctfwarden.errors import EvidenceError
from ctfwarden.evidence import EvidenceLog, clip_stored, stored_length
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
ASTRAL = "\U0001f600"


@pytest.mark.parametrize(
    ("text", "length"),
    [("a", 1), ('"', 2), ("\n", 2), ("é", 6), (ASTRAL, 12), ("ab" + ASTRAL, 14)],
)
def test_stored_length_counts_escapes(text: str, length: int) -> None:
    assert stored_length(text) == length


@pytest.mark.parametrize(
    ("text", "limit", "clipped"),
    [
        ("short", 100, "short"),
        ("abc", 2, "ab"),
        (ASTRAL * 2, 12, ASTRAL),
        (ASTRAL, 11, ""),
        ("a\nb", 2, "a"),
    ],
)
def test_clip_stored_keeps_the_longest_fitting_prefix(text: str, limit: int, clipped: str) -> None:
    assert clip_stored(text, limit) == clipped


def test_the_largest_checkpoint_fits(manifest_file: Path) -> None:
    workspace = Workspace.for_manifest(manifest_file)
    checkpoint = save_checkpoint(
        workspace,
        stage="recon",
        summary=ASTRAL * MAX_SUMMARY_CHARS,
        next_steps=[ASTRAL * MAX_STEP_CHARS] * MAX_NEXT_STEPS,
        now=NOW,
    )
    assert checkpoint.summary == ASTRAL * MAX_SUMMARY_CHARS


def test_a_full_log_refuses_appends(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ctfwarden.evidence.MAX_LOG_BYTES", 600)
    monkeypatch.setattr("ctfwarden.evidence.OPERATOR_RESERVE_BYTES", 0)
    log = EvidenceLog(tmp_path / "evidence.jsonl")
    log.append("note", {}, now=NOW)
    log.append("note", {}, now=NOW)
    with pytest.raises(EvidenceError, match="evidence log is full"):
        fill(log)
    assert log.verify().ok


def test_operator_records_keep_headroom_in_a_full_log(
    manifest_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("ctfwarden.evidence.MAX_LOG_BYTES", 2000)
    monkeypatch.setattr("ctfwarden.evidence.OPERATOR_RESERVE_BYTES", 1000)
    workspace = Workspace.for_manifest(manifest_file)
    workspace.ensure_state_dir()
    with pytest.raises(EvidenceError, match="evidence log is full"):
        fill(workspace.evidence_log())
    record = workspace.record("kill.engage", {"reason": "stop"}, now=NOW, operator=True)
    assert record.kind == "kill.engage"


def fill(log: EvidenceLog) -> None:
    for _ in range(10):
        log.append("note", {}, now=NOW)


def test_an_oversized_log_is_not_read(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("ctfwarden.evidence.MAX_LOG_BYTES", 100)
    path = tmp_path / "evidence.jsonl"
    path.write_text("x" * 101, encoding="ascii")
    with pytest.raises(EvidenceError, match="larger than 100 bytes"):
        EvidenceLog(path).records()
