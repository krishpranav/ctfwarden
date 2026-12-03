"""``ctfw mcp`` in-process: stdio is re-read as UTF-8 that never crashes on bad bytes."""

import io
import json
import sys
from pathlib import Path

import pytest

from ctfwarden.cli import EXIT_OK, main


def test_mcp_serves_until_stdin_closes(
    manifest_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
    raw_out = io.BytesIO()
    stdin = io.TextIOWrapper(io.BytesIO(b"\xff\n" + ping + b"\n"), encoding="ascii")
    stdout = io.TextIOWrapper(raw_out, encoding="ascii")
    monkeypatch.setattr(sys, "stdin", stdin)
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.chdir(manifest_file.parent)

    code = main(["mcp", "--manifest", str(manifest_file)])

    stdout.flush()
    responses = [json.loads(line) for line in raw_out.getvalue().decode().splitlines()]
    assert code == EXIT_OK
    assert responses[0]["error"]["code"] == -32700
    assert responses[1] == {"jsonrpc": "2.0", "id": 1, "result": {}}


def test_mcp_accepts_plain_text_streams(
    manifest_file: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ping = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdin", io.StringIO(ping + "\n"))
    monkeypatch.setattr(sys, "stdout", stdout)
    monkeypatch.chdir(manifest_file.parent)

    assert main(["mcp"]) == EXIT_OK
    assert json.loads(stdout.getvalue()) == {"jsonrpc": "2.0", "id": 2, "result": {}}
