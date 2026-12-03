"""ctfwarden's MCP tools, exercised through the server as a client would call them."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ctfwarden.mcpserver import EngagementSource, build_server
from ctfwarden.mcpserver.protocol import Server
from ctfwarden.mcpserver.tools import MAX_ACTIVITY_LIMIT
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
FLAG = "HTB{mcp_fl4g}"
AGENT_TOOLS = [
    "engagement_info",
    "engagement_status",
    "recent_activity",
    "save_checkpoint",
    "claim_flag",
    "list_flags",
]


def make_server(manifest: Path | None, cwd: Path) -> Server:
    return build_server(EngagementSource(manifest=manifest, cwd=cwd, environ={}, clock=lambda: NOW))


@pytest.fixture
def workspace(manifest_file: Path) -> Workspace:
    return Workspace.for_manifest(manifest_file)


@pytest.fixture
def server(manifest_file: Path) -> Server:
    return make_server(None, manifest_file.parent)


def call(server: Server, tool: str, **arguments: object) -> dict[str, Any]:
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    response = server.handle(message)
    assert response is not None
    result: dict[str, Any] = response["result"]
    return result


def data(server: Server, tool: str, **arguments: object) -> dict[str, Any]:
    result = call(server, tool, **arguments)
    assert result["isError"] is False, result["content"][0]["text"]
    structured: dict[str, Any] = result["structuredContent"]
    return structured


def failure(server: Server, tool: str, **arguments: object) -> str:
    result = call(server, tool, **arguments)
    assert result["isError"] is True
    text: str = result["content"][0]["text"]
    return text


def allowed(workspace: Workspace, text: str) -> int:
    record = {"client": "gemini", "tool": "shell", "verdict": "allow", "text": text}
    return workspace.record("guard.decision", {**record, "truncated": False}, now=NOW).seq


def test_only_agent_tools_are_offered(server: Server) -> None:
    response = server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert response is not None
    tools = response["result"]["tools"]
    assert [tool["name"] for tool in tools] == AGENT_TOOLS
    for tool in tools:
        schema = tool["inputSchema"]
        assert schema["type"] == "object"
        assert len(tool["description"]) > 40


def test_engagement_info(server: Server, workspace: Workspace) -> None:
    info = data(server, "engagement_info")
    assert info["name"] == "lame"
    assert info["scope"] == ["10.10.10.3", "box.htb"]
    assert info["mode"] == "solve"
    assert info["expired"] is False
    assert info["kill_switch"] is None
    assert info["flag_formats"][0].startswith("HTB")
    workspace.engage_kill_switch("operator break", now=NOW)
    assert data(server, "engagement_info")["kill_switch"] == "operator break"


def test_checkpoint_then_status(server: Server) -> None:
    saved = data(
        server,
        "save_checkpoint",
        stage="recon",
        summary="Ports 22 and 80 open.",
        next_steps=["fuzz the web root"],
    )
    assert saved == {"record": 0, "stage": "recon"}
    result = call(server, "engagement_status")
    assert "Stage: recon" in result["content"][0]["text"]
    assert result["structuredContent"]["checkpoint"]["next_steps"] == ["fuzz the web root"]


def test_recent_activity_lists_record_numbers_newest_first(
    server: Server, workspace: Workspace
) -> None:
    first = allowed(workspace, "nmap 10.10.10.3")
    second = allowed(workspace, "curl http://box.htb/")
    activity = data(server, "recent_activity", limit=1)["records"]
    assert activity == [
        {
            "record": second,
            "at": NOW.isoformat(),
            "tool": "shell",
            "verdict": "allow",
            "text": "curl http://box.htb/",
        }
    ]
    assert [entry["record"] for entry in data(server, "recent_activity")["records"]] == [
        second,
        first,
    ]


@pytest.mark.parametrize("limit", [0, MAX_ACTIVITY_LIMIT + 1, "5", True])
def test_recent_activity_limit_is_checked(server: Server, limit: object) -> None:
    assert "limit" in failure(server, "recent_activity", limit=limit)


def test_claim_and_list_flags(server: Server, workspace: Workspace) -> None:
    seq = allowed(workspace, "ssh user@10.10.10.3 cat user.txt")
    claimed = data(
        server, "claim_flag", value=FLAG, challenge="user", method="ssh as user", evidence=[seq]
    )
    assert (claimed["id"], claimed["status"], claimed["evidence"]) == ("F1", "unverified", [seq])
    text = call(server, "claim_flag", value=FLAG, challenge="user", method="again")["content"][0]
    assert "F1" in text["text"]
    assert data(server, "list_flags")["flags"] == [claimed]


def test_claim_problems_are_explained_to_the_model(server: Server) -> None:
    text = failure(server, "claim_flag", value="FLAG{x}", challenge="user", method="guess")
    assert "flag formats" in text


@pytest.mark.parametrize(
    ("tool", "arguments", "problem"),
    [
        ("engagement_info", {"verbose": True}, "unexpected argument: verbose"),
        ("save_checkpoint", {"stage": "recon"}, "missing required argument: summary"),
        (
            "claim_flag",
            {"value": FLAG, "challenge": "u", "method": "m", "evidence": "1"},
            "evidence",
        ),
    ],
)
def test_arguments_are_checked(
    server: Server, tool: str, arguments: dict[str, object], problem: str
) -> None:
    assert problem in failure(server, tool, **arguments)


def test_without_an_engagement_every_tool_says_so(tmp_path: Path) -> None:
    server = make_server(None, tmp_path)
    assert "no engagement manifest" in failure(server, "engagement_status")


def test_operator_actions_are_not_reachable(server: Server) -> None:
    for name in ("confirm_flag", "reject_flag", "replay_flag", "kill", "resume"):
        response = server.handle(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name}}
        )
        assert response is not None
        assert response["error"]["code"] == -32602


def test_results_are_valid_json_text(server: Server) -> None:
    result = call(server, "list_flags")
    assert json.loads(result["content"][0]["text"]) == result["structuredContent"]


def test_recent_activity_includes_deny_reasons(server: Server, workspace: Workspace) -> None:
    record = {"client": "gemini", "tool": "shell", "verdict": "deny", "text": "nmap 10.9.9.9"}
    workspace.record(
        "guard.decision", {**record, "truncated": False, "reason": "out of scope"}, now=NOW
    )
    (entry,) = data(server, "recent_activity")["records"]
    assert (entry["verdict"], entry["reason"]) == ("deny", "out of scope")
