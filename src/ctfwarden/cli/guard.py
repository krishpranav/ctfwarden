"""``ctfw guard``, ``ctfw kill`` and ``ctfw resume``: the hook entry point and kill switch."""

from __future__ import annotations

import argparse
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

from ctfwarden.cli.common import EXIT_OK, Subcommands, add_manifest_option, err, out, workspace
from ctfwarden.errors import CtfwardenError
from ctfwarden.guard import CLIENTS, guard_stream
from ctfwarden.workspace import MAX_KILL_REASON_LENGTH, Workspace

DEFAULT_KILL_REASON = "engaged with `ctfw kill`"


def _cmd_guard(args: argparse.Namespace) -> int:
    response = guard_stream(
        CLIENTS[args.client],
        sys.stdin,
        manifest=args.manifest,
        environ=os.environ,
        cwd=Path.cwd(),
        now=datetime.now(UTC),
    )
    sys.stdout.write(response.stdout)
    return response.exit_code


def _cmd_kill(args: argparse.Namespace) -> int:
    target = workspace(args)
    now = datetime.now(UTC)
    target.engage_kill_switch(args.reason, now=now)
    out(f"kill switch engaged: agent shell and fetch calls are blocked ({target.root})")
    out("release it with `ctfw resume`")
    reason = args.reason[:MAX_KILL_REASON_LENGTH]
    _record_or_warn(target, "kill.engage", {"reason": reason}, now, "the kill switch is engaged")
    return EXIT_OK


def _cmd_resume(args: argparse.Namespace) -> int:
    target = workspace(args)
    now = datetime.now(UTC)
    if target.release_kill_switch():
        out(f"kill switch released ({target.root})")
        _record_or_warn(target, "kill.release", {}, now, "the kill switch is released")
    else:
        out(f"kill switch was not engaged ({target.root})")
    return EXIT_OK


def _record_or_warn(
    target: Workspace, kind: str, data: dict[str, str], now: datetime, done: str
) -> None:
    """The switch itself already changed; a logging failure must not undo or hide that."""
    try:
        target.record(kind, data, now=now, operator=True)
    except CtfwardenError as error:
        err(f"warning: {done} but could not be recorded in the evidence log: {error}")


def register(commands: Subcommands) -> None:
    guard = commands.add_parser("guard", help="decide one agent hook payload read from stdin")
    guard.add_argument("--client", required=True, choices=sorted(CLIENTS))
    add_manifest_option(guard)
    guard.set_defaults(handler=_cmd_guard)
    kill = commands.add_parser("kill", help="engage the kill switch (block agent target activity)")
    kill.add_argument("--reason", default=DEFAULT_KILL_REASON)
    add_manifest_option(kill)
    kill.set_defaults(handler=_cmd_kill)
    resume = commands.add_parser("resume", help="release the kill switch")
    add_manifest_option(resume)
    resume.set_defaults(handler=_cmd_resume)
