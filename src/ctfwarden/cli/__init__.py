"""``ctfw`` command-line interface."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence

from ctfwarden import __version__
from ctfwarden.cli import guard, manifest, records, server
from ctfwarden.cli.common import EXIT_ERROR, EXIT_OK, EXIT_USAGE, err
from ctfwarden.errors import CtfwardenError

__all__ = ["EXIT_ERROR", "EXIT_OK", "EXIT_USAGE", "main"]

Handler = Callable[[argparse.Namespace], int]


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ctfw",
        description="Scope-enforced agent harness for authorized CTF labs.",
    )
    parser.add_argument("--version", action="version", version=f"ctfw {__version__}")
    commands = parser.add_subparsers(metavar="<command>")
    manifest.register(commands)
    guard.register(commands)
    records.register(commands)
    server.register(commands)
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
        err(f"error: {error}")
        return EXIT_ERROR
