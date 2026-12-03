"""Helpers shared by every ``ctfw`` subcommand."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path
from typing import TypeAlias

from ctfwarden.errors import OperatorError
from ctfwarden.fields import display_safe
from ctfwarden.manifest import MANIFEST_ENV_VAR, MANIFEST_FILENAME, resolve_manifest_path
from ctfwarden.workspace import Workspace

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

MANIFEST_HELP = f"default: nearest ./{MANIFEST_FILENAME} or ${MANIFEST_ENV_VAR}"

Subcommands: TypeAlias = "argparse._SubParsersAction[argparse.ArgumentParser]"

CONFIRMATION_SUFFIX_BYTES = 2


def out(text: str) -> None:
    """Print for the operator; agent-controlled text is shown escaped, never interpreted."""
    sys.stdout.write(display_safe(text) + "\n")


def err(text: str) -> None:
    sys.stderr.write(display_safe(text) + "\n")


def add_manifest_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", type=Path, help=MANIFEST_HELP)


def manifest_path(args: argparse.Namespace) -> Path:
    return resolve_manifest_path(args.manifest, cwd=Path.cwd(), environ=os.environ)


def workspace(args: argparse.Namespace) -> Workspace:
    return Workspace.for_manifest(manifest_path(args))


def confirmation_code(subject: str) -> str:
    """What the operator types to go ahead: ``subject`` plus a random suffix, e.g. ``F1-3fa9``."""
    return f"{subject}-{secrets.token_hex(CONFIRMATION_SUFFIX_BYTES)}"


def require_operator(prompt: str, subject: str) -> None:
    """Operator-only actions need a person at an interactive terminal who types a fresh code.

    Agent shells run without a terminal, and the code changes every time, so an agent cannot
    confirm or replay its own flags in passing or with a canned answer. This is a speed bump,
    not authentication: an agent that drives a pseudo-terminal and reads the prompt can still
    answer it. In the contained sandbox the agent has no access to the operator's ``ctfw``.
    """
    expected = confirmation_code(subject)
    if not sys.stdin.isatty():
        raise OperatorError(
            "this is an operator action: run it yourself in an interactive terminal"
        )
    sys.stderr.write(display_safe(f"{prompt}\nType {expected} to continue: "))
    sys.stderr.flush()
    if sys.stdin.readline().strip() != expected:
        raise OperatorError("cancelled: nothing was recorded")
