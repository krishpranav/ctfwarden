"""MCP stdio transport: JSON-RPC 2.0 framing, lifecycle and tool dispatch."""

import io
import json
from collections.abc import Mapping
from typing import Any

import pytest

from ctfwarden.errors import RecordError
from ctfwarden.mcpserver.protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    MAX_MESSAGE_CHARS,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    Server,
    Tool,
    ToolFailure,
    ToolResult,
    serve,
)


def echo(arguments: Mapping[str, Any]) -> ToolResult:
    return ToolResult(
        text=f"echo {arguments.get('word', '')}", data={"word": arguments.get("word")}
    )


def fail(arguments: Mapping[str, Any]) -> ToolResult:
    raise ToolFailure("you asked for something impossible")


def refuse(arguments: Mapping[str, Any]) -> ToolResult:
    raise RecordError("flag does not match")


def crash(arguments: Mapping[str, Any]) -> ToolResult:
    raise ZeroDivisionError("boom")


SCHEMA = {"type": "object", "properties": {}, "additionalProperties": False}
SERVER = Server(
    name="ctfwarden",
    version="9.9",
    instructions="be careful",
    tools=(
        Tool("echo", "Echo a word.", SCHEMA, echo, read_only=True),
        Tool("fail", "Always fails.", SCHEMA, fail, read_only=False),
        Tool("refuse", "Raises a ctfwarden error.", SCHEMA, refuse, read_only=False),
        Tool("crash", "Has a bug.", SCHEMA, crash, read_only=True),
    ),
)


def request(method: str, params: object = None, ident: object = 1) -> dict[str, Any]:
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": ident, "method": method}
    if params is not None:
        message["params"] = params
    return message


def answer(message: object) -> dict[str, Any]:
    response = SERVER.handle(message)
    assert response is not None
    return response


def error_code(message: object) -> int:
    code: int = answer(message)["error"]["code"]
    return code


class TestLifecycle:
    def test_initialize_echoes_a_supported_version(self) -> None:
        version = SUPPORTED_PROTOCOL_VERSIONS[-1]
        result = answer(request("initialize", {"protocolVersion": version, "capabilities": {}}))
        assert result["id"] == 1
        assert result["result"] == {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "ctfwarden", "version": "9.9"},
            "instructions": "be careful",
        }

    def test_unknown_version_gets_the_latest(self) -> None:
        result = answer(request("initialize", {"protocolVersion": "1999-01-01"}))["result"]
        assert result["protocolVersion"] == SUPPORTED_PROTOCOL_VERSIONS[0]

    def test_initialize_needs_a_version(self) -> None:
        assert error_code(request("initialize", {})) == INVALID_PARAMS

    def test_notifications_get_no_response(self) -> None:
        assert SERVER.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
        assert SERVER.handle({"jsonrpc": "2.0", "method": "notifications/unknown"}) is None

    def test_ping(self) -> None:
        assert answer(request("ping", ident="abc")) == {"jsonrpc": "2.0", "id": "abc", "result": {}}


class TestTools:
    def test_list_describes_every_tool(self) -> None:
        tools = answer(request("tools/list"))["result"]["tools"]
        assert [tool["name"] for tool in tools] == ["echo", "fail", "refuse", "crash"]
        assert tools[0] == {
            "name": "echo",
            "description": "Echo a word.",
            "inputSchema": SCHEMA,
            "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
        }

    def test_call_returns_text_and_structured_content(self) -> None:
        result = answer(request("tools/call", {"name": "echo", "arguments": {"word": "hi"}}))
        assert result["result"] == {
            "content": [{"type": "text", "text": "echo hi"}],
            "structuredContent": {"word": "hi"},
            "isError": False,
        }

    def test_arguments_default_to_empty(self) -> None:
        result = answer(request("tools/call", {"name": "echo"}))["result"]
        assert result["structuredContent"] == {"word": None}

    @pytest.mark.parametrize(
        ("tool", "text"),
        [
            ("fail", "you asked for something impossible"),
            ("refuse", "flag does not match"),
            ("crash", "ctfwarden internal error (ZeroDivisionError: boom)"),
        ],
    )
    def test_failures_are_tool_errors_the_model_can_read(self, tool: str, text: str) -> None:
        result = answer(request("tools/call", {"name": tool, "arguments": {}}))["result"]
        assert result == {"content": [{"type": "text", "text": text}], "isError": True}

    @pytest.mark.parametrize(
        "params",
        [{"name": "nope"}, {"name": 7}, {"name": "echo", "arguments": []}, [1]],
    )
    def test_bad_calls_are_protocol_errors(self, params: object) -> None:
        assert error_code(request("tools/call", params)) == INVALID_PARAMS


class TestRequestValidation:
    def test_unknown_method(self) -> None:
        assert error_code(request("resources/list")) == METHOD_NOT_FOUND

    @pytest.mark.parametrize(
        ("message", "ident"),
        [
            ("text", None),
            ([request("ping")], None),
            ({"id": 1, "method": "ping"}, 1),
            ({"jsonrpc": "1.0", "id": "a", "method": "ping"}, "a"),
            ({"jsonrpc": "2.0", "id": 1, "method": 5}, 1),
            ({"jsonrpc": "2.0", "id": True, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": None, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": 1.5, "method": "ping"}, None),
            ({"jsonrpc": "2.0", "id": 1}, 1),
        ],
    )
    def test_invalid_requests_echo_the_id_when_it_is_readable(
        self, message: object, ident: object
    ) -> None:
        response = answer(message)
        assert response["error"]["code"] == INVALID_REQUEST
        assert response["id"] == ident

    def test_responses_to_client_requests_are_ignored(self) -> None:
        assert SERVER.handle({"jsonrpc": "2.0", "id": 4, "result": {}}) is None


def run(lines: list[str]) -> list[dict[str, Any]]:
    output = io.StringIO()
    serve(SERVER, io.StringIO("".join(lines)), output)
    text = output.getvalue()
    assert text.isascii()
    return [json.loads(line) for line in text.splitlines()]


class TestServe:
    def test_one_response_per_request_line(self) -> None:
        responses = run(
            [
                json.dumps(request("ping", ident=1)) + "\n",
                "\n",
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n",
                json.dumps(request("tools/call", {"name": "echo", "arguments": {"word": "é"}}, 2)),
            ]
        )
        assert [response["id"] for response in responses] == [1, 2]
        assert responses[1]["result"]["content"][0]["text"] == "echo é"

    def test_garbage_is_a_parse_error_and_the_session_continues(self) -> None:
        responses = run(["{not json\n", json.dumps(request("ping", ident=3)) + "\n"])
        assert responses[0] == {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": PARSE_ERROR, "message": "Parse error: not valid JSON"},
        }
        assert responses[1]["id"] == 3

    def test_oversized_messages_are_refused_whole(self) -> None:
        huge = json.dumps(
            request("tools/call", {"name": "echo", "arguments": {"word": "x" * MAX_MESSAGE_CHARS}})
        )
        responses = run([huge + "\n", json.dumps(request("ping", ident=4)) + "\n"])
        assert responses[0]["error"]["code"] == PARSE_ERROR
        assert "too large" in responses[0]["error"]["message"]
        assert responses[1]["id"] == 4

    def test_internal_errors_outside_tools_become_error_responses(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken(self: Server, message: object) -> None:
            raise RuntimeError("bug")

        monkeypatch.setattr(Server, "_dispatch", broken)
        (response,) = run([json.dumps(request("ping", ident=5)) + "\n"])
        assert response["error"]["code"] == INTERNAL_ERROR
        assert response["id"] == 5
