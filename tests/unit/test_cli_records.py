"""``ctfw status``, ``ctfw evidence verify`` and ``ctfw flag ...``: the operator's view."""

import io
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.cli import EXIT_ERROR, EXIT_OK, main
from ctfwarden.flags import CommandRun, FlagStatus, claim_flag, ledger
from ctfwarden.manifest import load_manifest
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
FLAG = "HTB{cl1_fl4g}"
COMMAND = "ssh user@10.10.10.3 cat user.txt"


class FakeTerminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def engagement(manifest_file: Path, monkeypatch: pytest.MonkeyPatch) -> Workspace:
    monkeypatch.chdir(manifest_file.parent)
    monkeypatch.delenv("CTFWARDEN_MANIFEST", raising=False)
    return Workspace.for_manifest(manifest_file)


def ctfw(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    *args: str,
    typed: str | None = None,
) -> tuple[int, str, str]:
    terminal = FakeTerminal(typed) if typed is not None else io.StringIO("")
    monkeypatch.setattr(sys, "stdin", terminal)
    monkeypatch.setattr("ctfwarden.cli.common.confirmation_code", lambda subject: subject)
    code = main(list(args))
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def with_claim(workspace: Workspace, *, command: str = COMMAND) -> None:
    data = {"client": "claude", "tool": "shell", "verdict": "allow", "text": command}
    seq = workspace.record("guard.decision", {**data, "truncated": False}, now=NOW).seq
    manifest = load_manifest(workspace.root / "engagement.toml")
    claim_flag(
        workspace, manifest, value=FLAG, challenge="user", method="ssh", evidence=[seq], now=NOW
    )


def status_of(workspace: Workspace) -> FlagStatus:
    (entry,) = ledger(workspace.evidence_log().records())
    return entry.status


class TestStatus:
    def test_prints_the_resume_brief(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        code, out, _ = ctfw(capsys, monkeypatch, "status")
        assert code == EXIT_OK
        assert "Engagement: lame (htb-labs, mode: solve)" in out
        assert "No checkpoint saved yet." in out


class TestEvidenceVerify:
    def test_intact_log(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        engagement.record("note", {}, now=NOW)
        code, out, _ = ctfw(capsys, monkeypatch, "evidence", "verify")
        assert code == EXIT_OK
        assert f"evidence log ok: 1 record(s), head {engagement.evidence_log().head()}" in out

    def test_broken_log_fails(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        engagement.ensure_state_dir()
        engagement.evidence_path.write_text("garbage\n", encoding="utf-8")
        code, _, err = ctfw(capsys, monkeypatch, "evidence", "verify")
        assert code == EXIT_ERROR
        assert "evidence log is BROKEN: line 1" in err

    def test_anchor_detects_truncation(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        engagement.record("note", {"n": 1}, now=NOW)
        engagement.record("note", {"n": 2}, now=NOW)
        anchor = engagement.evidence_log().head()
        first_line = engagement.evidence_path.read_text(encoding="utf-8").splitlines()[0]
        engagement.evidence_path.write_text(first_line + "\n", encoding="utf-8")
        code, _, err = ctfw(capsys, monkeypatch, "evidence", "verify", "--anchor", anchor)
        assert code == EXIT_ERROR
        assert "anchor" in err

    def test_malformed_anchor_is_a_usage_error(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        code, _, err = ctfw(capsys, monkeypatch, "evidence", "verify", "--anchor", "abc")
        assert code == EXIT_ERROR
        assert "64 hex" in err

    def test_empty_log(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        code, out, _ = ctfw(capsys, monkeypatch, "evidence", "verify")
        assert (code, out.strip()) == (EXIT_OK, "no evidence recorded yet")


class TestFlagCommands:
    def test_list(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        assert ctfw(capsys, monkeypatch, "flag", "list")[1].strip() == "no flags claimed"
        with_claim(engagement)
        _, out, _ = ctfw(capsys, monkeypatch, "flag", "list")
        for expected in ("F1", "unverified", FLAG, "user", "evidence #0"):
            assert expected in out

    @pytest.mark.parametrize(
        "args", [("confirm", "F1"), ("reject", "F1", "--reason", "wrong"), ("replay", "F1")]
    )
    def test_operator_actions_need_an_interactive_terminal(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
        args: tuple[str, ...],
    ) -> None:
        with_claim(engagement)
        code, _, err = ctfw(capsys, monkeypatch, "flag", *args)
        assert code == EXIT_ERROR
        assert "interactive terminal" in err
        assert status_of(engagement) is FlagStatus.UNVERIFIED

    def test_confirm_after_typing_the_id(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        code, out, _ = ctfw(
            capsys, monkeypatch, "flag", "confirm", "F1", "--note", "ok", typed="F1\n"
        )
        assert code == EXIT_OK
        assert "F1 is now verified-platform" in out
        assert status_of(engagement) is FlagStatus.VERIFIED_PLATFORM

    def test_wrong_answer_cancels(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        code, _, err = ctfw(
            capsys, monkeypatch, "flag", "reject", "F1", "--reason", "x", typed="y\n"
        )
        assert code == EXIT_ERROR
        assert "cancelled" in err
        assert status_of(engagement) is FlagStatus.UNVERIFIED

    def test_reject(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        code, out, _ = ctfw(
            capsys, monkeypatch, "flag", "reject", "f1", "--reason", "typo", typed="F1\n"
        )
        assert (code, status_of(engagement)) == (EXIT_OK, FlagStatus.REJECTED)
        assert "F1 is now rejected" in out

    def test_replay_shows_the_command_then_runs_it(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        ran: list[str] = []

        def fake_run(command: str, cwd: Path, timeout: float) -> CommandRun:
            ran.append(command)
            return CommandRun(0, FLAG.encode(), False)

        monkeypatch.setattr("ctfwarden.cli.records.run_shell", fake_run)
        code, out, err = ctfw(capsys, monkeypatch, "flag", "replay", "F1", typed="F1\n")
        assert code == EXIT_OK
        assert COMMAND in err  # shown before asking
        assert ran == [COMMAND]
        assert "found the flag: F1 is now verified-replay" in out

    def test_replay_that_misses_the_flag_fails(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        monkeypatch.setattr(
            "ctfwarden.cli.records.run_shell", lambda *_: CommandRun(1, b"denied", False)
        )
        code, out, _ = ctfw(capsys, monkeypatch, "flag", "replay", "F1", typed="F1\n")
        assert code == EXIT_ERROR
        assert "failed (exit 1)" in out

    def test_refused_replay_never_prompts(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        engagement.engage_kill_switch("stop", now=NOW)
        code, _, err = ctfw(capsys, monkeypatch, "flag", "replay", "F1", typed="F1\n")
        assert code == EXIT_ERROR
        assert "replay refused" in err
        assert "Type F1" not in err

    def test_replay_warns_about_what_it_will_run(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement, command="cd loot\npython3 exploit.py")
        monkeypatch.setattr("ctfwarden.cli.records.run_shell", lambda *_: CommandRun(0, b"", False))
        _, _, err = ctfw(capsys, monkeypatch, "flag", "replay", "F1", typed="F1\n")
        for expected in (
            "on THIS machine with your privileges",
            "all 2 line(s)",
            "  $ cd loot\n  > python3 exploit.py",
            "names no in-scope target",
        ):
            assert expected in err

    def test_typing_only_the_flag_id_is_not_enough(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        with_claim(engagement)
        monkeypatch.setattr(sys, "stdin", FakeTerminal("F1\n"))
        assert main(["flag", "confirm", "F1"]) == EXIT_ERROR
        err = capsys.readouterr().err
        assert re.search(r"Type F1-[0-9a-f]{4} to continue", err)
        assert "cancelled" in err
        assert status_of(engagement) is FlagStatus.UNVERIFIED


class TestKillSwitchIsRecorded:
    def test_engage_and_release(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ctfw(capsys, monkeypatch, "kill", "--reason", "lunch")
        ctfw(capsys, monkeypatch, "resume")
        ctfw(capsys, monkeypatch, "resume")  # not engaged: nothing to record
        records = engagement.evidence_log().records()
        assert [(r.kind, dict(r.data)) for r in records] == [
            ("kill.engage", {"reason": "lunch"}),
            ("kill.release", {}),
        ]

    def test_kill_still_engages_when_the_log_is_broken(
        self,
        engagement: Workspace,
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        engagement.ensure_state_dir()
        engagement.evidence_path.write_text("{broken\n", encoding="utf-8")
        code, _, err = ctfw(capsys, monkeypatch, "kill")
        assert code == EXIT_OK
        assert engagement.kill_switch_reason() is not None
        assert "warning: the kill switch is engaged but could not be recorded" in err


def test_list_shows_proof_details(
    engagement: Workspace, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (engagement.root / "user.txt").write_text(FLAG, encoding="utf-8")
    manifest = load_manifest(engagement.root / "engagement.toml")
    claim_flag(
        engagement,
        manifest,
        value=FLAG,
        challenge="user",
        method="cat",
        artifact="user.txt",
        now=NOW,
    )
    ctfw(capsys, monkeypatch, "flag", "confirm", "F1", "--note", "accepted", typed="F1\n")
    _, out, _ = ctfw(capsys, monkeypatch, "flag", "list")
    for expected in ("verified-platform", "artifact user.txt (sha256 ", "note: accepted"):
        assert expected in out


def test_replay_timeout_must_be_positive(
    engagement: Workspace, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(SystemExit):
        ctfw(capsys, monkeypatch, "flag", "replay", "F1", "--timeout", "0")
    assert "positive number of seconds" in capsys.readouterr().err


def test_replay_timeout_is_reported(
    engagement: Workspace, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    with_claim(engagement)
    monkeypatch.setattr("ctfwarden.cli.records.run_shell", lambda *_: CommandRun(None, b"", True))
    code, out, _ = ctfw(
        capsys, monkeypatch, "flag", "replay", "F1", "--timeout", "2.5", typed="F1\n"
    )
    assert code == EXIT_ERROR
    assert "timed out after 2.5s; F1 stays unverified" in out
    _, listing, _ = ctfw(capsys, monkeypatch, "flag", "list")
    assert "last replay timed-out" in listing
