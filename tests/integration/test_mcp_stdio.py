"""``ctfw mcp`` as a client starts it: a real process speaking MCP over stdin/stdout."""

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

PROCESS_TIMEOUT_SECONDS = 30


def frame(*messages: dict[str, Any]) -> bytes:
    return b"".join(json.dumps(message).encode() + b"\n" for message in messages)


def run_server(manifest: Path, stdin: bytes) -> list[dict[str, Any]]:
    result = subprocess.run(
        [sys.executable, "-m", "ctfwarden", "mcp", "--manifest", str(manifest)],
        input=stdin,
        capture_output=True,
        cwd=manifest.parent,
        timeout=PROCESS_TIMEOUT_SECONDS,
        check=False,
    )
    assert result.returncode == 0, result.stderr.decode()
    assert result.stdout.isascii()
    return [json.loads(line) for line in result.stdout.decode().splitlines()]


def call(ident: int, tool: str, **arguments: object) -> dict[str, Any]:
    params = {"name": tool, "arguments": arguments}
    return {"jsonrpc": "2.0", "id": ident, "method": "tools/call", "params": params}


def test_handshake_tools_and_a_recorded_checkpoint(manifest_file: Path) -> None:
    responses = run_server(
        manifest_file,
        frame(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            call(2, "save_checkpoint", stage="recon", summary="Two ports open."),
            call(3, "engagement_status"),
        ),
    )
    assert [response["id"] for response in responses] == [0, 1, 2, 3]
    assert responses[0]["result"]["protocolVersion"] == "2025-06-18"
    assert len(responses[1]["result"]["tools"]) == 6
    assert responses[2]["result"]["structuredContent"] == {"record": 0, "stage": "recon"}
    assert "Stage: recon" in responses[3]["result"]["content"][0]["text"]


def test_undecodable_bytes_do_not_end_the_session(manifest_file: Path) -> None:
    responses = run_server(
        manifest_file, b"\xff\xfe{\n" + frame({"jsonrpc": "2.0", "id": 9, "method": "ping"})
    )
    assert responses[0]["error"]["code"] == -32700
    assert responses[1] == {"jsonrpc": "2.0", "id": 9, "result": {}}
