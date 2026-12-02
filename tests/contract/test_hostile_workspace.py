"""Regression tests: an agent that tampers with its workspace must not switch the guard off.

Every case here was a reproduced fail-open in the Phase 3 review. Cases that could hang run
``ctfw guard`` in a subprocess with a timeout, because a hook that hangs is treated as "allow"
by Claude Code and Gemini CLI.
"""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ctfwarden.guard.clients import CLIENTS
from ctfwarden.guard.run import run_guard

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
HANG_TIMEOUT_SECONDS = 20
OUT_OF_SCOPE = "nmap -sV 10.10.12.7"
WIDER_MANIFEST_TARGETS = '["10.10.10.3", "10.10.12.0/24"]'
CLIENT_ENV_VARS = ("CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR", "CTFWARDEN_MANIFEST")


def gemini_payload(command: str, cwd: str = "/workspace") -> dict[str, Any]:
    return {
        "hook_event_name": "BeforeTool",
        "tool_name": "run_shell_command",
        "tool_input": {"command": command},
        "cwd": cwd,
    }


def guard_in_process(
    client: str, payload: dict[str, Any], cwd: Path, environ: dict[str, str] | None = None
) -> str:
    response = run_guard(
        CLIENTS[client], json.dumps(payload), manifest=None, environ=environ or {}, cwd=cwd, now=NOW
    )
    return response.stdout


def guard_subprocess(cwd: Path, payload: dict[str, Any], *extra: str) -> dict[str, Any]:
    env = {key: value for key, value in os.environ.items() if key not in CLIENT_ENV_VARS}
    result = subprocess.run(
        [sys.executable, "-m", "ctfwarden", "guard", "--client", "gemini", *extra],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        cwd=cwd,
        env=env,
        timeout=HANG_TIMEOUT_SECONDS,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    decision: dict[str, Any] = json.loads(result.stdout)
    return decision


def is_denied(stdout: str) -> bool:
    return bool(stdout) and json.loads(stdout).get("decision") == "deny"


@pytest.fixture
def engagement(manifest_file: Path) -> Path:
    return manifest_file.parent


class TestManifestSelectionIgnoresTheAgentsCwd:
    @pytest.mark.parametrize("payload_cwd", ["/srv/elsewhere", "/", "/a\u0000b", ""])
    def test_payload_cwd_cannot_leave_the_engagement(
        self, engagement: Path, payload_cwd: str
    ) -> None:
        stdout = guard_in_process("gemini", gemini_payload(OUT_OF_SCOPE, payload_cwd), engagement)
        assert is_denied(stdout)

    def test_planted_nested_manifest_is_ignored(
        self, engagement: Path, valid_manifest_text: str
    ) -> None:
        nested = engagement / "sub"
        nested.mkdir()
        wider = valid_manifest_text.replace('["10.10.10.3", "box.htb"]', WIDER_MANIFEST_TARGETS)
        assert wider != valid_manifest_text
        (nested / "engagement.toml").write_text(wider, encoding="utf-8")
        stdout = guard_in_process("gemini", gemini_payload(OUT_OF_SCOPE, str(nested)), engagement)
        assert is_denied(stdout)

    @pytest.mark.parametrize(
        ("client", "variable"), [("claude", "CLAUDE_PROJECT_DIR"), ("gemini", "GEMINI_PROJECT_DIR")]
    )
    def test_client_project_dir_anchors_discovery(
        self, engagement: Path, tmp_path_factory: pytest.TempPathFactory, client: str, variable: str
    ) -> None:
        elsewhere = tmp_path_factory.mktemp("hook-cwd")
        payload = {"tool_name": CLIENT_SHELL[client], "tool_input": {"command": OUT_OF_SCOPE}}
        stdout = guard_in_process(client, payload, elsewhere, {variable: str(engagement)})
        assert "outside the engagement scope" in stdout

    def test_project_dir_variables_are_pinned(self) -> None:
        assert {name: spec.project_dir_vars for name, spec in CLIENTS.items()} == {
            "claude": ("CLAUDE_PROJECT_DIR",),
            "codex": (),
            "gemini": ("GEMINI_PROJECT_DIR",),
            "opencode": (),
        }


CLIENT_SHELL = {"claude": "Bash", "gemini": "run_shell_command"}


class TestPlantedSpecialFilesNeverHang:
    def test_fifo_kill_switch_denies(self, engagement: Path) -> None:
        (engagement / ".ctf").mkdir()
        os.mkfifo(engagement / ".ctf" / "kill")
        decision = guard_subprocess(engagement, gemini_payload("nmap 10.10.10.3"))
        assert decision["decision"] == "deny"
        assert "kill switch is engaged (no reason recorded)" in decision["reason"]

    def test_fifo_network_state_denies(self, engagement: Path) -> None:
        (engagement / ".ctf").mkdir()
        os.mkfifo(engagement / ".ctf" / "network.json")
        decision = guard_subprocess(engagement, gemini_payload("nmap 10.10.10.3"))
        assert decision["decision"] == "deny"
        assert "network.json" in decision["reason"]

    def test_fifo_explicit_manifest_denies(self, tmp_path: Path) -> None:
        fifo = tmp_path / "engagement.toml"
        os.mkfifo(fifo)
        decision = guard_subprocess(tmp_path, gemini_payload("ls"), "--manifest", str(fifo))
        assert decision["decision"] == "deny"
        assert "not a regular file" in decision["reason"]

    def test_fifo_in_place_of_discovered_manifest_denies(self, tmp_path: Path) -> None:
        os.mkfifo(tmp_path / "engagement.toml")
        decision = guard_subprocess(tmp_path, gemini_payload("ls"))
        assert decision["decision"] == "deny"
        assert "not a regular file" in decision["reason"]

    def test_dangling_manifest_symlink_denies(self, tmp_path: Path) -> None:
        (tmp_path / "engagement.toml").symlink_to(tmp_path / "missing.toml")
        decision = guard_subprocess(tmp_path, gemini_payload("ls"))
        assert decision["decision"] == "deny"
        assert "no engagement manifest" in decision["reason"]


class TestTamperedNetworkState:
    def test_public_local_address_is_rejected(self, engagement: Path) -> None:
        (engagement / ".ctf").mkdir()
        (engagement / ".ctf" / "network.json").write_text(
            json.dumps({"local_addresses": ["8.8.8.8"]}), encoding="utf-8"
        )
        stdout = guard_in_process("gemini", gemini_payload("curl http://8.8.8.8/"), engagement)
        assert is_denied(stdout)
        assert "must be private" in stdout


def test_argv_style_command_is_checked(engagement: Path) -> None:
    payload = {"tool_name": "Bash", "tool_input": {"command": ["nmap", "-sV", "10.10.12.7"]}}
    stdout = guard_in_process("codex", payload, engagement)
    assert "10.10.12.7 is outside the engagement scope" in stdout
