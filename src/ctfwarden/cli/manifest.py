"""``ctfw init`` and ``ctfw validate``: create and check engagement manifests."""

from __future__ import annotations

import argparse
from datetime import UTC, datetime
from pathlib import Path

from ctfwarden.cli.common import (
    EXIT_ERROR,
    EXIT_OK,
    EXIT_USAGE,
    Subcommands,
    add_manifest_option,
    err,
    manifest_path,
    out,
)
from ctfwarden.files import write_private_file
from ctfwarden.manifest import MANIFEST_FILENAME, PROFILES, Manifest, load_manifest, render_manifest

ATTEST_EXPLANATION = (
    "refusing to write a manifest without --attest.\n"
    "--attest states that (1) you are authorized to test every target you listed, and\n"
    "(2) the platform or event rules permit AI agents for this engagement."
)


def _cmd_init(args: argparse.Namespace) -> int:
    if not args.attest:
        err(ATTEST_EXPLANATION)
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
        err(f"error: {output} already exists; pass --force to overwrite it")
        return EXIT_ERROR
    out(f"wrote {output} ({args.platform}, {len(args.targets)} target(s))")
    out("next: review it, then run `ctfw validate`")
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
    path = manifest_path(args)
    out(_summary(path, load_manifest(path)))
    return EXIT_OK


def _add_init_parser(commands: Subcommands) -> None:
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


def register(commands: Subcommands) -> None:
    _add_init_parser(commands)
    validate = commands.add_parser("validate", help="check an engagement manifest")
    add_manifest_option(validate)
    validate.set_defaults(handler=_cmd_validate)
