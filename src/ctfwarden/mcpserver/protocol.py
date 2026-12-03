"""Minimal MCP server over stdio: JSON-RPC 2.0, one message per line.

Only what ctfwarden needs: the ``initialize`` handshake, ``ping``, and tools (``tools/list``,
``tools/call``). Messages are validated strictly and limited in size, and stdout carries
nothing but protocol messages. This is written without the MCP SDK on purpose: the SDK brings
an HTTP server and auth stack that a stdio-only tool server inside the sandbox does not need.

Tool failures are returned as tool results with ``isError`` so the model can read and correct
them; only malformed requests become JSON-RPC errors.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, TextIO

from ctfwarden.errors import CtfwardenError

SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
"""Newest first; a client asking for another version is offered the newest."""
MAX_MESSAGE_CHARS = 1024 * 1024

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603

RequestId = str | int
_LOG = logging.getLogger(__name__)


class ToolFailure(Exception):
    """A tool could not do what was asked; the message is shown to the model."""


@dataclass(frozen=True, slots=True)
class ToolResult:
    text: str
    """What the model reads."""
    data: Mapping[str, Any]
    """The same result as structured content."""


ToolHandler = Callable[[Mapping[str, Any]], ToolResult]


@dataclass(frozen=True, slots=True)
class Tool:
    name: str
    description: str
    input_schema: Mapping[str, Any]
    handler: ToolHandler
    read_only: bool

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": dict(self.input_schema),
            "annotations": {
                "readOnlyHint": self.read_only,
                "destructiveHint": False,
                "openWorldHint": False,
            },
        }


class _ProtocolError(Exception):
    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True, slots=True)
class _Request:
    id: RequestId | None
    method: str
    params: object

    @property
    def is_notification(self) -> bool:
        return self.id is None


@dataclass(frozen=True, slots=True)
class Server:
    name: str
    version: str
    instructions: str
    tools: tuple[Tool, ...]

    def handle(self, message: object) -> dict[str, Any] | None:
        """The response to one decoded message, or ``None`` when none is due."""
        try:
            request = _parse_request(message)
        except _ProtocolError as error:
            return _error(_readable_id(message), error)
        if request is None or request.is_notification:
            return None  # responses and notifications need no reply and change nothing here
        try:
            result = self._dispatch(request)
        except _ProtocolError as error:
            return _error(request.id, error)
        except Exception as error:  # a bug must not end the session
            _LOG.exception("ctfwarden MCP server failed on %r", request.method)
            internal = _ProtocolError(INTERNAL_ERROR, f"Internal error: {type(error).__name__}")
            return _error(request.id, internal)
        return {"jsonrpc": "2.0", "id": request.id, "result": result}

    def _dispatch(self, request: _Request) -> dict[str, Any]:
        params = {} if request.params is None else request.params
        if not isinstance(params, dict):
            raise _ProtocolError(INVALID_PARAMS, "Invalid params: expected an object")
        if request.method == "initialize":
            return self._initialize(params)
        if request.method == "ping":
            return {}
        if request.method == "tools/list":
            return {"tools": [tool.describe() for tool in self.tools]}
        if request.method == "tools/call":
            return self._call_tool(params)
        raise _ProtocolError(METHOD_NOT_FOUND, f"Method not found: {request.method}")

    def _initialize(self, params: Mapping[str, Any]) -> dict[str, Any]:
        version = params.get("protocolVersion")
        if not isinstance(version, str):
            raise _ProtocolError(INVALID_PARAMS, "Invalid params: protocolVersion is required")
        negotiated = (
            version if version in SUPPORTED_PROTOCOL_VERSIONS else SUPPORTED_PROTOCOL_VERSIONS[0]
        )
        return {
            "protocolVersion": negotiated,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self.name, "version": self.version},
            "instructions": self.instructions,
        }

    def _call_tool(self, params: Mapping[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        tool = next((tool for tool in self.tools if tool.name == name), None)
        if tool is None:
            raise _ProtocolError(INVALID_PARAMS, f"Unknown tool: {name!r}")
        arguments = params.get("arguments")
        arguments = {} if arguments is None else arguments
        if not isinstance(arguments, dict):
            raise _ProtocolError(INVALID_PARAMS, "Invalid params: arguments must be an object")
        return _run_tool(tool, arguments)


def serve(server: Server, stdin: TextIO, stdout: TextIO) -> None:
    """Answer messages from ``stdin`` until it closes."""
    while line := stdin.readline(MAX_MESSAGE_CHARS + 1):
        if len(line) > MAX_MESSAGE_CHARS:
            _discard_rest_of_line(stdin, line)
            limit = f"Parse error: message too large (limit {MAX_MESSAGE_CHARS} characters)"
            _write(stdout, _error(None, _ProtocolError(PARSE_ERROR, limit)))
            continue
        if not line.strip():
            continue
        response = _handle_line(server, line)
        if response is not None:
            _write(stdout, response)


def _handle_line(server: Server, line: str) -> dict[str, Any] | None:
    try:
        message = json.loads(line)
    except (ValueError, RecursionError):
        return _error(None, _ProtocolError(PARSE_ERROR, "Parse error: not valid JSON"))
    return server.handle(message)


def _parse_request(message: object) -> _Request | None:
    if not isinstance(message, dict):
        raise _ProtocolError(
            INVALID_REQUEST, "Invalid Request: expected one JSON object (no batches)"
        )
    if message.get("jsonrpc") != "2.0":
        raise _ProtocolError(INVALID_REQUEST, 'Invalid Request: jsonrpc must be "2.0"')
    if "method" not in message:
        if "id" in message and ("result" in message or "error" in message):
            return None  # a response; this server never sends requests, so nothing awaits it
        raise _ProtocolError(INVALID_REQUEST, "Invalid Request: method is required")
    method = message["method"]
    if not isinstance(method, str):
        raise _ProtocolError(INVALID_REQUEST, "Invalid Request: method must be a string")
    if "id" not in message:
        return _Request(id=None, method=method, params=message.get("params"))
    ident = message["id"]
    if isinstance(ident, bool) or not isinstance(ident, str | int):
        raise _ProtocolError(INVALID_REQUEST, "Invalid Request: id must be a string or an integer")
    return _Request(id=ident, method=method, params=message.get("params"))


def _readable_id(message: object) -> RequestId | None:
    """The request's id when it can be read despite an invalid request, else ``None``."""
    ident = message.get("id") if isinstance(message, dict) else None
    if isinstance(ident, bool) or not isinstance(ident, str | int):
        return None
    return ident


def _run_tool(tool: Tool, arguments: Mapping[str, Any]) -> dict[str, Any]:
    try:
        result = tool.handler(arguments)
    except (ToolFailure, CtfwardenError) as error:
        return _tool_error(str(error))
    except Exception as error:  # report it to the model; the session goes on
        _LOG.exception("ctfwarden tool %r failed", tool.name)
        return _tool_error(f"ctfwarden internal error ({type(error).__name__}: {error})")
    return {
        "content": [{"type": "text", "text": result.text}],
        "structuredContent": dict(result.data),
        "isError": False,
    }


def _tool_error(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _error(ident: RequestId | None, error: _ProtocolError) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": ident, "error": {"code": error.code, "message": error.message}}


def _discard_rest_of_line(stdin: TextIO, chunk: str) -> None:
    while chunk and not chunk.endswith("\n"):
        chunk = stdin.readline(MAX_MESSAGE_CHARS + 1)


def _write(stdout: TextIO, message: Mapping[str, Any]) -> None:
    stdout.write(json.dumps(message, ensure_ascii=True, separators=(",", ":")) + "\n")
    stdout.flush()
