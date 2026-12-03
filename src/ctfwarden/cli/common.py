"""Helpers shared by every ``ctfw`` subcommand."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TypeAlias

from ctfwarden.manifest import MANIFEST_ENV_VAR, MANIFEST_FILENAME, resolve_manifest_path
from ctfwarden.workspace import Workspace

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2

MANIFEST_HELP = f"default: nearest ./{MANIFEST_FILENAME} or ${MANIFEST_ENV_VAR}"

Subcommands: TypeAlias = "argparse._SubParsersAction[argparse.ArgumentParser]"


def out(text: str) -> None:
    sys.stdout.write(text + "\n")


def err(text: str) -> None:
    sys.stderr.write(text + "\n")


def add_manifest_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", type=Path, help=MANIFEST_HELP)


def manifest_path(args: argparse.Namespace) -> Path:
    return resolve_manifest_path(args.manifest, cwd=Path.cwd(), environ=os.environ)


def workspace(args: argparse.Namespace) -> Workspace:
    return Workspace.for_manifest(manifest_path(args))
