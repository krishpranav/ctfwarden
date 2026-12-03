"""Tool names, descriptions and input schemas: what the model reads when choosing a tool.

Schemas use only plain JSON Schema keywords (type, description, items, limits) so every client
can hand them to its model unchanged; each tool checks its arguments again itself.
"""

from __future__ import annotations

from functools import partial
from typing import Any

from ctfwarden import __version__
from ctfwarden.checkpoints import MAX_NEXT_STEPS, MAX_STEP_CHARS, MAX_SUMMARY_CHARS
from ctfwarden.flags import MAX_EVIDENCE_REFS, MAX_FLAG_CHARS
from ctfwarden.flags.claims import MAX_ARTIFACT_PATH_CHARS, MAX_CHALLENGE_CHARS, MAX_METHOD_CHARS
from ctfwarden.mcpserver import tools
from ctfwarden.mcpserver.protocol import Server, Tool, ToolResult
from ctfwarden.mcpserver.tools import (
    DEFAULT_ACTIVITY_LIMIT,
    INSTRUCTIONS,
    MAX_ACTIVITY_LIMIT,
    EngagementSource,
)


def _object(properties: dict[str, Any], required: tuple[str, ...] = ()) -> dict[str, Any]:
    schema: dict[str, Any] = {"type": "object", "properties": properties}
    if required:
        schema["required"] = list(required)
    return schema


def _text(description: str, max_length: int) -> dict[str, Any]:
    return {"type": "string", "description": description, "maxLength": max_length}


NO_ARGUMENTS = _object({})

CHECKPOINT_SCHEMA = _object(
    {
        "stage": _text("Lowercase slug: recon, access, escalation, done, or a category.", 32),
        "summary": _text(
            "What you know now: services, credentials found, access gained.", MAX_SUMMARY_CHARS
        ),
        "next_steps": {
            "type": "array",
            "items": {"type": "string", "maxLength": MAX_STEP_CHARS},
            "maxItems": MAX_NEXT_STEPS,
            "description": "What you plan to try next, most promising first.",
        },
    },
    ("stage", "summary"),
)

CLAIM_SCHEMA = _object(
    {
        "value": _text("The exact flag text.", MAX_FLAG_CHARS),
        "challenge": _text("Which flag: user, root, or the challenge name.", MAX_CHALLENGE_CHARS),
        "method": _text("One or two sentences on how you obtained it.", MAX_METHOD_CHARS),
        "evidence": {
            "type": "array",
            "items": {"type": "integer", "minimum": 0},
            "maxItems": MAX_EVIDENCE_REFS,
            "description": "Record numbers (see recent_activity) of the commands that showed it.",
        },
        "artifact": _text(
            "Path, relative to the engagement directory, of a saved file that holds the flag.",
            MAX_ARTIFACT_PATH_CHARS,
        ),
    },
    ("value", "challenge", "method"),
)

ACTIVITY_SCHEMA = _object(
    {
        "limit": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_ACTIVITY_LIMIT,
            "description": f"How many recent calls to list (default {DEFAULT_ACTIVITY_LIMIT}).",
        }
    }
)

_CATALOG: tuple[tuple[str, str, dict[str, Any], bool], ...] = (
    (
        "engagement_info",
        "The engagement's scope, mode (solve or coach), expiry, flag formats and platform "
        "rules. Read this before acting.",
        NO_ARGUMENTS,
        True,
    ),
    (
        "engagement_status",
        "Resume brief: the latest checkpoint, flags so far, and calls the guard recently "
        "denied (do not retry those in another form).",
        NO_ARGUMENTS,
        True,
    ),
    (
        "recent_activity",
        "Your recent shell and fetch calls as the guard recorded them, newest first, with "
        "record numbers to cite as flag evidence.",
        ACTIVITY_SCHEMA,
        True,
    ),
    (
        "save_checkpoint",
        "Save your progress after each milestone so a later session can resume. The latest "
        "checkpoint is the current state.",
        CHECKPOINT_SCHEMA,
        False,
    ),
    (
        "claim_flag",
        "Record a flag you found, citing the commands (record numbers) or the saved file that "
        "prove it. The operator confirms flags; never submit them yourself.",
        CLAIM_SCHEMA,
        False,
    ),
    (
        "list_flags",
        "Every flag claimed in this engagement with its proof status: unverified, "
        "artifact-matched, verified-replay, verified-platform or rejected. Only the operator "
        "can verify a flag; a file you wrote does not.",
        NO_ARGUMENTS,
        True,
    ),
)

_HANDLERS = {
    "engagement_info": tools.engagement_info,
    "engagement_status": tools.engagement_status_tool,
    "recent_activity": tools.recent_activity,
    "save_checkpoint": tools.save_checkpoint_tool,
    "claim_flag": tools.claim_flag_tool,
    "list_flags": tools.list_flags,
}


def build_server(source: EngagementSource) -> Server:
    """The ctfwarden MCP server, with every tool bound to ``source``."""
    return Server(
        name="ctfwarden",
        version=__version__,
        instructions=INSTRUCTIONS,
        tools=tuple(
            Tool(name, description, schema, _bind(name, source), read_only=read_only)
            for name, description, schema, read_only in _CATALOG
        ),
    )


def _bind(name: str, source: EngagementSource) -> partial[ToolResult]:
    handler = _HANDLERS[name]
    return partial(handler, source)
