"""Engagement workspace state: kill switch and the sandbox's local network addresses."""

import ipaddress
import json
import os
import stat
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.errors import StateError
from ctfwarden.workspace import STATE_DIR_MODE, Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


@pytest.fixture
def workspace(tmp_path: Path) -> Workspace:
    return Workspace.for_manifest(tmp_path / "engagement.toml")


class TestPaths:
    def test_state_lives_next_to_the_manifest(self, tmp_path: Path, workspace: Workspace) -> None:
        assert workspace.root == tmp_path.resolve()
        assert workspace.state_dir == tmp_path.resolve() / ".ctf"


class TestKillSwitch:
    def test_is_released_by_default(self, workspace: Workspace) -> None:
        assert workspace.kill_switch_reason() is None

    def test_engage_records_reason_in_private_state_dir(self, workspace: Workspace) -> None:
        workspace.engage_kill_switch("scope question", now=NOW)

        assert workspace.kill_switch_reason() == "scope question"
        assert stat.S_IMODE(workspace.state_dir.stat().st_mode) == STATE_DIR_MODE
        assert stat.S_IMODE(workspace.kill_switch_path.stat().st_mode) == 0o600
        record = json.loads(workspace.kill_switch_path.read_text(encoding="utf-8"))
        assert record == {"engaged_at": "2026-12-02T12:00:00+00:00", "reason": "scope question"}

    def test_engage_twice_keeps_latest_reason(self, workspace: Workspace) -> None:
        workspace.engage_kill_switch("first", now=NOW)
        workspace.engage_kill_switch("second", now=NOW)
        assert workspace.kill_switch_reason() == "second"

    def test_release_reports_whether_it_was_engaged(self, workspace: Workspace) -> None:
        assert workspace.release_kill_switch() is False
        workspace.engage_kill_switch("stop", now=NOW)
        assert workspace.release_kill_switch() is True
        assert workspace.kill_switch_reason() is None

    @pytest.mark.parametrize("content", ["not json", "[]", '{"reason": 7}', ""])
    def test_unreadable_record_still_counts_as_engaged(
        self, workspace: Workspace, content: str
    ) -> None:
        workspace.state_dir.mkdir()
        workspace.kill_switch_path.write_text(content, encoding="utf-8")
        assert workspace.kill_switch_reason() == "no reason recorded"

    def test_dangling_symlink_counts_as_engaged(self, workspace: Workspace) -> None:
        workspace.state_dir.mkdir()
        workspace.kill_switch_path.symlink_to(workspace.state_dir / "missing")
        assert workspace.kill_switch_reason() == "no reason recorded"

    def test_long_reasons_are_truncated(self, workspace: Workspace) -> None:
        workspace.engage_kill_switch("x" * 1000, now=NOW)
        reason = workspace.kill_switch_reason()
        assert reason is not None
        assert len(reason) <= 200


class TestLocalAddresses:
    def test_none_before_the_sandbox_is_up(self, workspace: Workspace) -> None:
        assert workspace.local_addresses() == frozenset()

    def test_reads_addresses_written_by_the_sandbox(self, workspace: Workspace) -> None:
        workspace.state_dir.mkdir()
        workspace.network_state_path.write_text(
            json.dumps({"local_addresses": ["10.10.14.5", "fd00::5"]}), encoding="utf-8"
        )
        assert workspace.local_addresses() == {
            ipaddress.ip_address("10.10.14.5"),
            ipaddress.ip_address("fd00::5"),
        }

    @pytest.mark.parametrize(
        "content",
        ["not json", "[]", '{"local_addresses": "10.10.14.5"}', '{"local_addresses": ["nope"]}'],
    )
    def test_invalid_state_is_an_error_not_silently_empty(
        self, workspace: Workspace, content: str
    ) -> None:
        workspace.state_dir.mkdir()
        workspace.network_state_path.write_text(content, encoding="utf-8")
        with pytest.raises(StateError, match=r"network\.json"):
            workspace.local_addresses()


def test_state_dir_creation_failure_is_reported(tmp_path: Path) -> None:
    not_a_directory = tmp_path / "file"
    not_a_directory.write_text("", encoding="utf-8")
    with pytest.raises(StateError, match="cannot create"):
        Workspace(not_a_directory).engage_kill_switch("stop", now=NOW)


class TestHostileState:
    def test_fifo_kill_switch_counts_as_engaged(self, workspace: Workspace) -> None:
        workspace.state_dir.mkdir()
        os.mkfifo(workspace.kill_switch_path)
        assert workspace.kill_switch_reason() == "no reason recorded"

    def test_public_local_address_is_rejected(self, workspace: Workspace) -> None:
        workspace.state_dir.mkdir()
        workspace.network_state_path.write_text(
            json.dumps({"local_addresses": ["10.10.14.5", "1.1.1.1"]}), encoding="utf-8"
        )
        with pytest.raises(StateError, match=r"must be private, got 1\.1\.1\.1"):
            workspace.local_addresses()

    def test_dangling_network_state_symlink_is_an_error(self, workspace: Workspace) -> None:
        workspace.state_dir.mkdir()
        workspace.network_state_path.symlink_to(workspace.state_dir / "missing")
        with pytest.raises(StateError, match=r"network\.json"):
            workspace.local_addresses()


class TestEvidence:
    def test_evidence_lives_in_the_state_dir(self, workspace: Workspace) -> None:
        assert workspace.evidence_path == workspace.state_dir / "evidence.jsonl"
        assert workspace.evidence_log().path == workspace.evidence_path

    def test_record_creates_the_state_dir_and_appends(self, workspace: Workspace) -> None:
        record = workspace.record("note", {"n": 1}, now=NOW)
        assert stat.S_IMODE(workspace.state_dir.stat().st_mode) == 0o700
        assert workspace.evidence_log().records() == (record,)
