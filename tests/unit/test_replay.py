"""verified-replay: the operator re-runs the command that produced a flag and checks its output."""

import os
import shlex
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.errors import RecordError
from ctfwarden.flags import (
    MAX_REPLAY_OUTPUT_BYTES,
    REPLAY_ENVIRONMENT,
    CommandRun,
    FlagStatus,
    ReplayOutcome,
    claim_flag,
    execute_replay,
    ledger,
    plan_replay,
    reject_flag,
    run_shell,
)
from ctfwarden.manifest import Manifest, load_manifest
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
FLAG = "HTB{r3pl4yed}"
COMMAND = "ssh user@10.10.10.3 cat user.txt"


@pytest.fixture
def manifest(manifest_file: Path) -> Manifest:
    return load_manifest(manifest_file)


@pytest.fixture
def workspace(manifest_file: Path) -> Workspace:
    return Workspace.for_manifest(manifest_file)


def decision(
    workspace: Workspace, text: str, *, tool: str = "shell", truncated: bool = False
) -> int:
    data = {
        "client": "claude",
        "tool": tool,
        "verdict": "allow",
        "text": text,
        "truncated": truncated,
    }
    return workspace.record("guard.decision", data, now=NOW).seq


def claimed(workspace: Workspace, manifest: Manifest, evidence: list[int]) -> None:
    claim_flag(
        workspace, manifest, value=FLAG, challenge="user", method="ssh", evidence=evidence, now=NOW
    )


def runner_returning(run: CommandRun, calls: list[str] | None = None):  # type: ignore[no-untyped-def]
    def runner(command: str, cwd: Path, timeout: float) -> CommandRun:
        if calls is not None:
            calls.append(command)
        return run

    return runner


class TestPlan:
    def test_defaults_to_the_last_shell_command(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        first = decision(workspace, "nmap 10.10.10.3")
        last = decision(workspace, COMMAND)
        claimed(workspace, manifest, [first, last])
        plan = plan_replay(workspace, manifest, "F1", record=None, now=NOW)
        assert (plan.entry.id, plan.record, plan.command) == ("F1", last, COMMAND)

    def test_explicit_record_must_belong_to_the_claim(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        used = decision(workspace, COMMAND)
        other = decision(workspace, "id")
        claimed(workspace, manifest, [used])
        with pytest.raises(RecordError, match=f"#{other} is not evidence for F1"):
            plan_replay(workspace, manifest, "F1", record=other, now=NOW)

    def test_explicit_record_is_used(self, workspace: Workspace, manifest: Manifest) -> None:
        first = decision(workspace, COMMAND)
        later = decision(workspace, "id")
        claimed(workspace, manifest, [first, later])
        assert plan_replay(workspace, manifest, "F1", record=first, now=NOW).command == COMMAND

    def test_explicit_fetch_record_is_not_a_command(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        fetched = decision(workspace, "http://box.htb/", tool="fetch")
        claimed(workspace, manifest, [fetched])
        with pytest.raises(RecordError, match="not a shell command"):
            plan_replay(workspace, manifest, "F1", record=fetched, now=NOW)

    def test_blank_command_cannot_be_replayed(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, "   ")])
        with pytest.raises(RecordError, match="no command text"):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)

    def test_claim_without_commands_cannot_be_replayed(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, "http://box.htb/", tool="fetch")])
        with pytest.raises(RecordError, match="no recorded shell command"):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)

    def test_truncated_commands_cannot_be_replayed(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, COMMAND, truncated=True)])
        with pytest.raises(RecordError, match="truncated"):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)

    def test_command_is_checked_against_the_current_scope(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, "curl http://10.10.10.99/flag")])
        with pytest.raises(RecordError, match=r"replay refused.*outside the engagement scope"):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)

    def test_skips_commands_that_cannot_be_replayed(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        good = decision(workspace, COMMAND)
        cut = decision(workspace, "ssh user@10.10.10.3 cat " + "x" * 50, truncated=True)
        claimed(workspace, manifest, [good, cut])
        assert plan_replay(workspace, manifest, "F1", record=None, now=NOW).record == good

    def test_reports_the_newest_problem_when_nothing_is_replayable(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        blank = decision(workspace, "  ")
        cut = decision(workspace, COMMAND, truncated=True)
        claimed(workspace, manifest, [blank, cut])
        with pytest.raises(RecordError, match=f"#{cut} was truncated"):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)

    @pytest.mark.parametrize(
        ("command", "problem"),
        [
            ("ssh user@10.10.10.3 cat user.txt\x1b[1A\rls", "control or invisible characters"),
            ("ssh user@10.10.10.3 cat \u202euser.txt", "control or invisible characters"),
            (f"ssh user@10.10.10.3 echo {FLAG}", "contains the flag itself"),
            ("ssh user@10.10.10.3 cat\u00a0user.txt", "control or invisible characters"),
        ],
    )
    def test_disguised_or_self_proving_commands_are_refused(
        self, workspace: Workspace, manifest: Manifest, command: str, problem: str
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, command)])
        with pytest.raises(RecordError, match=problem):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)

    @pytest.mark.parametrize(
        ("command", "names_target"),
        [(COMMAND, True), ("python3 exploit.py", False), ("curl http://box.htb/x", True)],
    )
    def test_plan_says_whether_the_command_names_a_target(
        self, workspace: Workspace, manifest: Manifest, command: str, names_target: bool
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, command)])
        plan = plan_replay(workspace, manifest, "F1", record=None, now=NOW)
        assert plan.names_target is names_target

    def test_kill_switch_blocks_replay(self, workspace: Workspace, manifest: Manifest) -> None:
        claimed(workspace, manifest, [decision(workspace, COMMAND)])
        workspace.engage_kill_switch("stop", now=NOW)
        with pytest.raises(RecordError, match="kill switch"):
            plan_replay(workspace, manifest, "F1", record=None, now=NOW)


class TestExecute:
    @pytest.mark.parametrize(
        ("run", "outcome", "status"),
        [
            (CommandRun(0, f"x {FLAG} y".encode(), False), ReplayOutcome.FOUND, "verified-replay"),
            (CommandRun(1, FLAG.encode(), False), ReplayOutcome.FOUND, "verified-replay"),
            (CommandRun(0, b"nothing", False), ReplayOutcome.NOT_FOUND, "unverified"),
            (CommandRun(2, b"error", False), ReplayOutcome.FAILED, "unverified"),
            (CommandRun(None, FLAG.encode(), True), ReplayOutcome.FOUND, "verified-replay"),
            (CommandRun(None, b"partial", True), ReplayOutcome.TIMED_OUT, "unverified"),
        ],
    )
    def test_outcome_and_status(
        self,
        workspace: Workspace,
        manifest: Manifest,
        run: CommandRun,
        outcome: ReplayOutcome,
        status: str,
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, COMMAND)])
        plan = plan_replay(workspace, manifest, "F1", record=None, now=NOW)
        calls: list[str] = []
        result = execute_replay(
            workspace, plan, runner=runner_returning(run, calls), timeout=5, now=NOW
        )
        assert calls == [COMMAND]
        assert (result.outcome, result.exit_code) == (outcome, run.exit_code)
        assert result.entry.status == FlagStatus(status)
        assert ledger(workspace.evidence_log().records()) == (result.entry,)

    def test_rejection_outranks_a_successful_replay(
        self, workspace: Workspace, manifest: Manifest
    ) -> None:
        claimed(workspace, manifest, [decision(workspace, COMMAND)])
        plan = plan_replay(workspace, manifest, "F1", record=None, now=NOW)
        found = runner_returning(CommandRun(0, FLAG.encode(), False))
        execute_replay(workspace, plan, runner=found, timeout=5, now=NOW)
        assert reject_flag(workspace, "F1", reason="wrong box", now=NOW).status is (
            FlagStatus.REJECTED
        )


class TestRunShell:
    def test_captures_output_and_exit_code(self, tmp_path: Path) -> None:
        run = run_shell("pwd; echo oops >&2; exit 3", tmp_path, 10)
        assert run == CommandRun(3, f"{os.path.realpath(tmp_path)}\noops\n".encode(), False)

    def test_times_out_and_kills_the_whole_process_group(self, tmp_path: Path) -> None:
        pidfile = tmp_path / "pid"
        run = run_shell(f"sleep 30 & echo $! > {pidfile}; wait", tmp_path, 0.5)
        assert run.timed_out
        assert run.exit_code is None
        assert eventually_gone(int(pidfile.read_text()))

    def test_background_processes_do_not_outlive_a_finished_replay(self, tmp_path: Path) -> None:
        pidfile = tmp_path / "pid"
        run = run_shell(f"sleep 30 & echo $! > {pidfile}", tmp_path, 10)
        assert run.exit_code == 0
        assert eventually_gone(int(pidfile.read_text()))

    def test_environment_is_reduced_to_the_basics(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("CTFW_TEST_SECRET", "s3cr3t-token")
        monkeypatch.setenv("PATH", os.environ.get("PATH", "/usr/bin:/bin"))
        output = run_shell("env", tmp_path, 10).output
        assert b"s3cr3t-token" not in output
        assert b"PATH=" in output
        assert set(REPLAY_ENVIRONMENT) >= {"PATH", "HOME"}

    def test_closing_output_early_still_waits_for_the_exit_code(self, tmp_path: Path) -> None:
        run = run_shell("exec >/dev/null 2>&1; sleep 0.2; exit 4", tmp_path, 10)
        assert (run.exit_code, run.timed_out) == (4, False)

    def test_closing_output_then_hanging_times_out(self, tmp_path: Path) -> None:
        run = run_shell("exec >/dev/null 2>&1; sleep 30", tmp_path, 0.5)
        assert (run.exit_code, run.timed_out) == (None, True)

    def test_a_background_writer_does_not_hold_up_a_finished_replay(self, tmp_path: Path) -> None:
        started = time.monotonic()
        run = run_shell("yes & echo started", tmp_path, 20)
        assert (run.exit_code, run.timed_out) == (0, False)
        assert len(run.output) <= MAX_REPLAY_OUTPUT_BYTES
        assert time.monotonic() - started < 10

    def test_draining_after_the_shell_exits_is_bounded(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("ctfwarden.flags.replay._MAX_DRAIN_READS", 0)
        run = run_shell("yes & sleep 0.1", tmp_path, 20)
        assert (run.exit_code, run.timed_out) == (0, False)

    def test_a_failed_start_leaks_no_descriptors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("ctfwarden.flags.replay.SHELL", str(tmp_path / "missing-shell"))
        before = open_descriptors()
        with pytest.raises(FileNotFoundError):
            run_shell("true", tmp_path, 5)
        assert open_descriptors() == before

    def test_output_is_capped(self, tmp_path: Path) -> None:
        script = f"import sys; sys.stdout.write('a' * {MAX_REPLAY_OUTPUT_BYTES * 2})"
        run = run_shell(f"{shlex.quote(sys.executable)} -c {shlex.quote(script)}", tmp_path, 30)
        assert len(run.output) == MAX_REPLAY_OUTPUT_BYTES


def open_descriptors() -> int:
    return sum(1 for _ in Path("/dev/fd").iterdir())


GONE_POLLS = 100
GONE_POLL_SECONDS = 0.05


def eventually_gone(pid: int) -> bool:
    for _ in range(GONE_POLLS):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(GONE_POLL_SECONDS)
    return False
