"""``ctfw`` command-line interface."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path

from ctfwarden import __version__
from ctfwarden.errors import CtfwardenError
from ctfwarden.files import write_private_file
from ctfwarden.guard import CLIENTS, guard_stream
from ctfwarden.manifest import (
    MANIFEST_FILENAME,
    PROFILES,
    Manifest,
    load_manifest,
    render_manifest,
    resolve_manifest_path,
)
from ctfwarden.workspace import Workspace

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

ATTEST_EXPLANATION = (
    "refusing to write a manifest without --attest.\n"
    "--attest states that (1) you are authorized to test every target you listed, and\n"
    "(2) the platform or event rules permit AI agents for this engagement."
)

DEFAULT_KILL_REASON = "engaged with `ctfw kill`"

Handler = Callable[[argparse.Namespace], int]


def _out(text: str) -> None:
    sys.stdout.write(text + "\n")


def _err(text: str) -> None:
    sys.stderr.write(text + "\n")


def _cmd_init(args: argparse.Namespace) -> int:
    if not args.attest:
        _err(ATTEST_EXPLANATION)
        return EXIT_USAGE
    output: Path = args.output
    text = render_manifest(
        name=args.name,
        platform=args.platform,
        targets=tuple(args.targets),
        acknowledged_by=args.acknowledged_by,
        acknowledged_at=datetime.now(UTC),
        rules_url=args.rules_url,
        mode=args.mode,
        public_reason=args.public_reason,
    )
    try:
        write_private_file(output, text, replace=args.force)
    except FileExistsError:
        _err(f"error: {output} already exists; pass --force to overwrite it")
        return EXIT_ERROR
    _out(f"wrote {output} ({args.platform}, {len(args.targets)} target(s))")
    _out("next: review it, then run `ctfw validate`")
    return EXIT_OK


def _summary(path: Path, manifest: Manifest) -> str:
    engagement = manifest.engagement
    targets = manifest.scope.targets
    expires = engagement.expires_at.isoformat() if engagement.expires_at else "never"
    rows = (
        ("engagement", f"{engagement.name} ({engagement.platform}, mode: {engagement.mode})"),
        ("scope", f"{len(targets)} target(s): {', '.join(targets)}"),
        ("flags", f"{len(manifest.flag_patterns())} format(s)"),
        ("expires", expires),
        ("writeups", manifest.profile.writeup_policy.value),
    )
    return "\n".join([f"{path}: valid", *(f"  {label:<11} {value}" for label, value in rows)])


def _cmd_validate(args: argparse.Namespace) -> int:
    path = resolve_manifest_path(args.manifest, cwd=Path.cwd(), environ=os.environ)
    _out(_summary(path, load_manifest(path)))
    return EXIT_OK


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


def _workspace(args: argparse.Namespace) -> Workspace:
    path = resolve_manifest_path(args.manifest, cwd=Path.cwd(), environ=os.environ)
    return Workspace.for_manifest(path)


def _cmd_kill(args: argparse.Namespace) -> int:
    workspace = _workspace(args)
    workspace.engage_kill_switch(args.reason, now=datetime.now(UTC))
    _out(f"kill switch engaged: agent shell and fetch calls are blocked ({workspace.root})")
    _out("release it with `ctfw resume`")
    return EXIT_OK


def _cmd_resume(args: argparse.Namespace) -> int:
    workspace = _workspace(args)
    if workspace.release_kill_switch():
        _out(f"kill switch released ({workspace.root})")
    else:
        _out(f"kill switch was not engaged ({workspace.root})")
    return EXIT_OK


def _add_guard_parsers(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    manifest_help = f"default: nearest ./{MANIFEST_FILENAME} or ${'{'}CTFWARDEN_MANIFEST{'}'}"
    guard = commands.add_parser("guard", help="decide one agent hook payload read from stdin")
    guard.add_argument("--client", required=True, choices=sorted(CLIENTS))
    guard.add_argument("--manifest", type=Path, help=manifest_help)
    guard.set_defaults(handler=_cmd_guard)
    kill = commands.add_parser("kill", help="engage the kill switch (block agent target activity)")
    kill.add_argument("--reason", default=DEFAULT_KILL_REASON)
    kill.add_argument("--manifest", type=Path, help=manifest_help)
    kill.set_defaults(handler=_cmd_kill)
    resume = commands.add_parser("resume", help="release the kill switch")
    resume.add_argument("--manifest", type=Path, help=manifest_help)
    resume.set_defaults(handler=_cmd_resume)


def _add_init_parser(commands: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    init = commands.add_parser("init", help="write a new engagement manifest")
    init.add_argument("--platform", required=True, choices=sorted(PROFILES))
    init.add_argument("--name", required=True, help="short engagement name, e.g. the box name")
    init.add_argument(
        "--target",
        dest="targets",
        action="append",
        required=True,
        metavar="TARGET",
        help="IP, CIDR, hostname, *.wildcard, optional :port (repeatable)",
    )
    init.add_argument("--acknowledged-by", required=True, metavar="WHO")
    init.add_argument(
        "--attest",
        action="store_true",
        help="state that you are authorized and that the rules permit AI agents",
    )
    init.add_argument("--rules-url", help="link to the rules that permit AI agents")
    init.add_argument("--mode", choices=("solve", "coach"), default="solve")
    init.add_argument(
        "--allow-public",
        dest="public_reason",
        metavar="REASON",
        help="allow public targets, stating why they are in scope",
    )
    init.add_argument("--output", type=Path, default=Path(MANIFEST_FILENAME))
    init.add_argument("--force", action="store_true", help="overwrite an existing manifest")
    init.set_defaults(handler=_cmd_init)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfw",
        description="Scope-enforced agent harness for authorized CTF labs.",
    )
    parser.add_argument("--version", action="version", version=f"ctfw {__version__}")
    commands = parser.add_subparsers(metavar="<command>")
    _add_init_parser(commands)
    validate = commands.add_parser("validate", help="check an engagement manifest")
    validate.add_argument("--manifest", type=Path, help=f"default: ./{MANIFEST_FILENAME}")
    validate.set_defaults(handler=_cmd_validate)
    _add_guard_parsers(commands)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handler: Handler | None = getattr(args, "handler", None)
    if handler is None:
        parser.print_usage(sys.stderr)
        return EXIT_USAGE
    try:
        return handler(args)
    except CtfwardenError as error:
        _err(f"error: {error}")
        return EXIT_ERROR
