"""``ctfw guard`` (hook entry point) and the ``ctfw kill`` / ``ctfw resume`` switch."""

import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ctfwarden import __version__
from ctfwarden.cli import EXIT_OK, main
from ctfwarden.guard.run import MAX_PAYLOAD_CHARS


def claude_payload(command: str, cwd: Path) -> str:
    return json.dumps(
        {
            "hook_event_name": "PreToolUse",
            "tool_name": "Bash",
            "tool_input": {"command": command},
            "cwd": str(cwd),
        }
    )


def run_guard_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    stdin: str,
    *extra: str,
) -> tuple[int, str]:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    code = main(["guard", "--client", "claude", *extra])
    return code, capsys.readouterr().out


def decision_of(stdout: str) -> str:
    return str(json.loads(stdout)["hookSpecificOutput"]["permissionDecision"])


@pytest.fixture
def engagement(manifest_file: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(manifest_file.parent)
    return manifest_file.parent


class TestGuardCommand:
    def test_allows_in_scope_command_silently(
        self, engagement: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        payload = claude_payload("nmap 10.10.10.3", engagement)
        assert run_guard_cli(monkeypatch, capsys, payload) == (EXIT_OK, "")

    def test_denies_out_of_scope_command(
        self, engagement: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, out = run_guard_cli(monkeypatch, capsys, claude_payload("nmap 10.9.9.9", engagement))
        assert code == EXIT_OK
        assert decision_of(out) == "deny"

    def test_explicit_manifest_option_is_used(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        payload = claude_payload("nmap 10.10.10.3", tmp_path)
        missing = str(tmp_path / "missing.toml")
        _, out = run_guard_cli(monkeypatch, capsys, payload, "--manifest", missing)
        assert decision_of(out) == "deny"

    def test_oversized_payload_is_denied(
        self, engagement: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        payload = claude_payload("echo " + "a" * MAX_PAYLOAD_CHARS, engagement)
        _, out = run_guard_cli(monkeypatch, capsys, payload)
        assert decision_of(out) == "deny"
        assert "too large" in out


class TestKillSwitchCommands:
    def test_kill_then_resume_round_trip(
        self, engagement: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["kill", "--reason", "checking scope with the user"]) == EXIT_OK
        assert "kill switch engaged" in capsys.readouterr().out

        _, out = run_guard_cli(monkeypatch, capsys, claude_payload("nmap 10.10.10.3", engagement))
        assert "checking scope with the user" in out

        assert main(["resume"]) == EXIT_OK
        assert "kill switch released" in capsys.readouterr().out
        assert run_guard_cli(
            monkeypatch, capsys, claude_payload("nmap 10.10.10.3", engagement)
        ) == (
            EXIT_OK,
            "",
        )

    def test_kill_has_a_default_reason(
        self, engagement: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        main(["kill"])
        capsys.readouterr()
        assert (engagement / ".ctf" / "kill").exists()
        assert "engaged with `ctfw kill`" in (engagement / ".ctf" / "kill").read_text("utf-8")

    def test_resume_when_not_engaged_is_harmless(
        self, engagement: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["resume"]) == EXIT_OK
        assert "was not engaged" in capsys.readouterr().out

    def test_kill_works_without_a_valid_manifest(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        (tmp_path / "engagement.toml").write_text("not toml [", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        assert main(["kill"]) == EXIT_OK
        assert (tmp_path / ".ctf" / "kill").exists()


def test_module_entry_point_runs_the_cli() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "ctfwarden", "--version"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert __version__ in result.stdout
