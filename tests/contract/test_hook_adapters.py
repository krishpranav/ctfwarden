"""Contract tests: each client's real hook payload shape in, its exact decision shape out.

Payloads come from ``tests/fixtures/hook-payloads/<client>/``; the expected output shapes are
the ones verified in ``docs/capability-matrix.md``. A shape change here is a breaking change
for that client and must be re-verified against the client before updating the test.
"""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ctfwarden.guard.clients import CLIENTS, ClientSpec
from ctfwarden.guard.run import HookResponse, guard_stream, run_guard
from ctfwarden.workspace import Workspace

FIXTURES = Path(__file__).parent.parent / "fixtures" / "hook-payloads"
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
IN_SCOPE = "nmap -sV 10.10.10.3"
OUT_OF_SCOPE = "nmap -sV 10.10.10.99"

SHELL_FIXTURES = {
    "claude": "claude/pre_tool_use_bash.json",
    "codex": "codex/pre_tool_use_bash.json",
    "gemini": "gemini/before_tool_shell.json",
    "opencode": "opencode/tool_execute_before_bash.json",
}
NON_NETWORK_FIXTURES = {
    "claude": "claude/pre_tool_use_read.json",
    "codex": "codex/pre_tool_use_apply_patch.json",
    "gemini": "gemini/before_tool_read_file.json",
    "opencode": "opencode/tool_execute_before_read.json",
}
FETCH_PAYLOADS: dict[str, dict[str, Any]] = {
    "claude": {"tool_name": "WebFetch", "tool_input": {"url": "{url}", "prompt": "Summarise"}},
    "gemini": {"tool_name": "web_fetch", "tool_input": {"prompt": "Summarise {url} please"}},
    "opencode": {"tool": "webfetch", "args": {"url": "{url}", "format": "markdown"}},
}
CLIENT_NAMES = sorted(SHELL_FIXTURES)


def load_fixture(relative: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / relative).read_text(encoding="utf-8"))
    return data


def shell_payload(client: str, command: str, cwd: Path) -> dict[str, Any]:
    payload = load_fixture(SHELL_FIXTURES[client])
    spec = CLIENTS[client]
    arguments = {**payload[spec.input_key], "command": command}
    return {**payload, spec.input_key: arguments, "cwd": str(cwd)}


def fetch_payload(client: str, url: str, cwd: Path) -> dict[str, Any]:
    text = json.dumps(FETCH_PAYLOADS[client]).replace("{url}", url)
    payload: dict[str, Any] = json.loads(text)
    return {**payload, "cwd": str(cwd)}


def guard(
    client: str,
    payload: object,
    cwd: Path,
    *,
    manifest: Path | None = None,
    environ: dict[str, str] | None = None,
) -> HookResponse:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    return run_guard(
        CLIENTS[client], raw, manifest=manifest, environ=environ or {}, cwd=cwd, now=NOW
    )


def assert_allowed(client: str, response: HookResponse) -> None:
    assert response.exit_code == 0
    if client in ("claude", "codex"):
        assert response.stdout == ""  # no decision: the client's own permission flow applies
    elif client == "gemini":
        assert json.loads(response.stdout) == {}
    else:
        assert json.loads(response.stdout) == {"decision": "allow"}


def denial_reason(client: str, response: HookResponse) -> str:
    assert response.exit_code == 0
    payload = json.loads(response.stdout)
    if client in ("claude", "codex"):
        assert payload.keys() == {"hookSpecificOutput"}
        inner = payload["hookSpecificOutput"]
        assert inner.keys() == {"hookEventName", "permissionDecision", "permissionDecisionReason"}
        assert inner["hookEventName"] == "PreToolUse"
        assert inner["permissionDecision"] == "deny"
        text = inner["permissionDecisionReason"]
    else:
        assert payload.keys() == {"decision", "reason"}
        assert payload["decision"] == "deny"
        text = payload["reason"]
    assert isinstance(text, str)
    assert text.startswith("ctfwarden: ")
    return text


@pytest.fixture
def engagement(manifest_file: Path) -> Path:
    return manifest_file.parent


def test_specs_pin_the_verified_tool_names() -> None:
    assert {name: dict(spec.shell_tools) for name, spec in CLIENTS.items()} == {
        "claude": {"Bash": "command"},
        "codex": {"Bash": "command"},
        "gemini": {"run_shell_command": "command"},
        "opencode": {"bash": "command"},
    }
    assert {name: dict(spec.fetch_tools) for name, spec in CLIENTS.items()} == {
        "claude": {"WebFetch": "url"},
        "codex": {},
        "gemini": {"web_fetch": "prompt"},
        "opencode": {"webfetch": "url"},
    }


@pytest.mark.parametrize("client", CLIENT_NAMES)
class TestEveryClient:
    def test_in_scope_command_is_allowed(self, client: str, engagement: Path) -> None:
        payload = shell_payload(client, IN_SCOPE, engagement)
        assert_allowed(client, guard(client, payload, engagement))

    def test_out_of_scope_command_is_denied(self, client: str, engagement: Path) -> None:
        response = guard(client, shell_payload(client, OUT_OF_SCOPE, engagement), engagement)
        assert "10.10.10.99 is outside the engagement scope" in denial_reason(client, response)

    def test_non_network_tools_are_allowed(self, client: str, engagement: Path) -> None:
        payload = {**load_fixture(NON_NETWORK_FIXTURES[client]), "cwd": str(engagement)}
        assert_allowed(client, guard(client, payload, engagement))

    def test_guard_follows_the_agent_into_subdirectories(
        self, client: str, engagement: Path
    ) -> None:
        nested = engagement / "loot" / "web"
        nested.mkdir(parents=True)
        response = guard(client, shell_payload(client, OUT_OF_SCOPE, nested), nested)
        assert "outside the engagement scope" in denial_reason(client, response)

    @pytest.mark.parametrize("raw", ["not json", "[]", '{"tool_name": 7}', '{"tool": 7}'])
    def test_unreadable_payload_fails_closed(self, client: str, engagement: Path, raw: str) -> None:
        assert "payload" in denial_reason(client, guard(client, raw, engagement))

    def test_shell_call_without_a_command_fails_closed(self, client: str, engagement: Path) -> None:
        payload = shell_payload(client, IN_SCOPE, engagement)
        broken = {**payload, CLIENTS[client].input_key: {}}
        assert "command" in denial_reason(client, guard(client, broken, engagement))

    def test_workspace_without_manifest_is_not_guarded(self, client: str, tmp_path: Path) -> None:
        payload = shell_payload(client, OUT_OF_SCOPE, tmp_path)
        assert_allowed(client, guard(client, payload, tmp_path))

    def test_explicit_manifest_that_is_missing_fails_closed(
        self, client: str, tmp_path: Path
    ) -> None:
        payload = shell_payload(client, IN_SCOPE, tmp_path)
        response = guard(client, payload, tmp_path, manifest=tmp_path / "gone.toml")
        assert "no engagement manifest" in denial_reason(client, response)

    def test_manifest_from_environment_that_is_missing_fails_closed(
        self, client: str, tmp_path: Path
    ) -> None:
        payload = shell_payload(client, IN_SCOPE, tmp_path)
        environ = {"CTFWARDEN_MANIFEST": str(tmp_path / "gone.toml")}
        response = guard(client, payload, tmp_path, environ=environ)
        assert "no engagement manifest" in denial_reason(client, response)

    def test_invalid_manifest_fails_closed(self, client: str, tmp_path: Path) -> None:
        (tmp_path / "engagement.toml").write_text("version = 1\n", encoding="utf-8")
        response = guard(client, shell_payload(client, IN_SCOPE, tmp_path), tmp_path)
        assert "ctfw validate" in denial_reason(client, response)

    def test_kill_switch_blocks_even_in_scope_commands(self, client: str, engagement: Path) -> None:
        Workspace.for_manifest(engagement / "engagement.toml").engage_kill_switch("pause", now=NOW)
        response = guard(client, shell_payload(client, IN_SCOPE, engagement), engagement)
        assert "kill switch is engaged (pause)" in denial_reason(client, response)


@pytest.mark.parametrize("client", sorted(FETCH_PAYLOADS))
class TestFetchTools:
    def test_in_scope_fetch_is_allowed(self, client: str, engagement: Path) -> None:
        payload = fetch_payload(client, "http://box.htb/robots.txt", engagement)
        assert_allowed(client, guard(client, payload, engagement))

    def test_out_of_scope_fetch_is_denied(self, client: str, engagement: Path) -> None:
        payload = fetch_payload(client, "https://example.com/", engagement)
        assert "example.com" in denial_reason(client, guard(client, payload, engagement))


def test_unexpected_failure_still_produces_a_denial(
    engagement: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr("ctfwarden.guard.run.evaluate", explode)
    response = guard("gemini", shell_payload("gemini", IN_SCOPE, engagement), engagement)
    assert "guard failed (RuntimeError: boom)" in denial_reason("gemini", response)


def test_reason_survives_non_ascii_commands(engagement: Path) -> None:
    payload = shell_payload("claude", "echo été && nmap 10.10.10.99", engagement)
    response = guard("claude", payload, engagement)
    assert response.stdout.isascii()
    assert "10.10.10.99" in denial_reason("claude", response)


def test_client_registry_is_exactly_the_supported_clients() -> None:
    assert sorted(CLIENTS) == CLIENT_NAMES
    assert all(isinstance(spec, ClientSpec) for spec in CLIENTS.values())


class _UndecodableStdin:
    def read(self, _size: int = -1) -> str:
        raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")


def test_undecodable_stdin_fails_closed(engagement: Path) -> None:
    response = guard_stream(
        CLIENTS["codex"],
        _UndecodableStdin(),  # type: ignore[arg-type]
        manifest=None,
        environ={},
        cwd=engagement,
        now=NOW,
    )
    assert "stdin is unreadable" in denial_reason("codex", response)
