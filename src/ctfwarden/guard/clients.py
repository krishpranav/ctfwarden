"""Per-client hook contracts, as verified in ``docs/capability-matrix.md``.

Each client is data: where the tool name and arguments live in its payload, which tools run
shell commands or fetch URLs, which environment variable names the project directory, and how
a decision is written back. Only verified tool names are listed; unknown tools are treated as
non-network (the sandbox gateway still applies).

The payload's own ``cwd`` is deliberately ignored: the agent controls it (``cd`` persists in
Claude Code), so it must not decide which engagement manifest applies.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from ctfwarden.errors import HookPayloadError
from ctfwarden.guard.model import Decision, ToolCall, ToolKind, Verdict

Renderer = Callable[[Decision], str]


def _json_line(value: object) -> str:
    return json.dumps(value, ensure_ascii=True) + "\n"


def render_pre_tool_use(decision: Decision) -> str:
    """Claude Code and Codex ``PreToolUse``: deny via ``hookSpecificOutput``; allow is silent.

    Allow never emits ``permissionDecision: "allow"`` (that would skip the user's own
    permission prompts) and nothing else is emitted because Codex fails open on unsupported
    fields.
    """
    if decision.verdict is Verdict.ALLOW:
        return ""
    return _json_line(
        {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": decision.reason,
            }
        }
    )


def render_gemini(decision: Decision) -> str:
    """Gemini CLI ``BeforeTool``: always valid JSON (non-JSON output is treated as allow)."""
    if decision.verdict is Verdict.ALLOW:
        return _json_line({})
    return _json_line({"decision": "deny", "reason": decision.reason})


def render_opencode(decision: Decision) -> str:
    """ctfwarden's own envelope, read by ``adapters/opencode-plugin/ctfwarden.ts``."""
    if decision.verdict is Verdict.ALLOW:
        return _json_line({"decision": "allow"})
    return _json_line({"decision": "deny", "reason": decision.reason})


@dataclass(frozen=True, slots=True)
class ClientSpec:
    name: str
    tool_key: str
    input_key: str
    shell_tools: Mapping[str, str]
    """Tool name -> argument holding the command line."""
    fetch_tools: Mapping[str, str]
    """Tool name -> argument holding the URL (or a prompt embedding URLs)."""
    render: Renderer
    project_dir_vars: tuple[str, ...] = ()
    """Environment variables the client sets for hooks to name the project directory."""

    def parse(self, payload: object) -> ToolCall:
        if not isinstance(payload, dict):
            raise HookPayloadError("expected a JSON object")
        tool = payload.get(self.tool_key)
        if not isinstance(tool, str):
            raise HookPayloadError(f"'{self.tool_key}' must be a string")
        kind, argument = self._classify(tool)
        if kind is ToolKind.OTHER:
            return ToolCall(ToolKind.OTHER)
        arguments = payload.get(self.input_key)
        value = arguments.get(argument) if isinstance(arguments, dict) else None
        return ToolCall(kind, _argument_text(value, f"{self.input_key}.{argument}", tool))

    def _classify(self, tool: str) -> tuple[ToolKind, str]:
        if tool in self.shell_tools:
            return ToolKind.SHELL, self.shell_tools[tool]
        if tool in self.fetch_tools:
            return ToolKind.FETCH, self.fetch_tools[tool]
        return ToolKind.OTHER, ""


def _argument_text(value: object, where: str, tool: str) -> str:
    """A string, or an argv-style list of strings (joined so every token is checked)."""
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value and all(isinstance(part, str) for part in value):
        return " ".join(value)
    raise HookPayloadError(f"'{where}' must be a string for {tool}")


def _spec(
    name: str,
    *,
    keys: tuple[str, str],
    shell_tools: dict[str, str],
    fetch_tools: dict[str, str],
    render: Renderer,
    project_dir_vars: tuple[str, ...] = (),
) -> ClientSpec:
    return ClientSpec(
        name=name,
        tool_key=keys[0],
        input_key=keys[1],
        shell_tools=MappingProxyType(shell_tools),
        fetch_tools=MappingProxyType(fetch_tools),
        render=render,
        project_dir_vars=project_dir_vars,
    )


_HOOK_KEYS = ("tool_name", "tool_input")

CLIENTS: Mapping[str, ClientSpec] = MappingProxyType(
    {
        "claude": _spec(
            "claude",
            keys=_HOOK_KEYS,
            shell_tools={"Bash": "command"},
            fetch_tools={"WebFetch": "url"},
            render=render_pre_tool_use,
            project_dir_vars=("CLAUDE_PROJECT_DIR",),
        ),
        "codex": _spec(
            "codex",
            keys=_HOOK_KEYS,
            shell_tools={"Bash": "command"},
            fetch_tools={},  # Codex web search is a hosted tool; hooks never see it
            render=render_pre_tool_use,
        ),
        "gemini": _spec(
            "gemini",
            keys=_HOOK_KEYS,
            shell_tools={"run_shell_command": "command"},
            fetch_tools={"web_fetch": "prompt"},
            render=render_gemini,
            project_dir_vars=("GEMINI_PROJECT_DIR",),
        ),
        "opencode": _spec(
            "opencode",
            keys=("tool", "args"),
            shell_tools={"bash": "command"},
            fetch_tools={"webfetch": "url"},
            render=render_opencode,
        ),
    }
)
