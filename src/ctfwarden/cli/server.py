"""``ctfw mcp``: serve ctfwarden's agent tools over MCP (stdio) for an agent client."""

from __future__ import annotations

import argparse
import io
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from ctfwarden.cli.common import EXIT_OK, Subcommands, add_manifest_option
from ctfwarden.mcpserver import EngagementSource, build_server, serve


def _cmd_mcp(args: argparse.Namespace) -> int:
    source = EngagementSource(
        manifest=args.manifest,
        cwd=Path.cwd(),
        environ=os.environ,
        clock=lambda: datetime.now(UTC),
    )
    for stream in (sys.stdin, sys.stdout):
        if isinstance(stream, io.TextIOWrapper):
            # Undecodable input becomes U+FFFD (then a JSON-RPC error), never a crash.
            stream.reconfigure(encoding="utf-8", errors="replace")
    serve(build_server(source), sys.stdin, sys.stdout)
    return EXIT_OK


def register(commands: Subcommands) -> None:
    mcp = commands.add_parser("mcp", help="serve ctfwarden's agent tools over MCP (stdio)")
    add_manifest_option(mcp)
    mcp.set_defaults(handler=_cmd_mcp)
