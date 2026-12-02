"""Locate, read and validate ``engagement.toml`` with user-facing error messages."""

from __future__ import annotations

import os
import tomllib
from collections.abc import Mapping
from pathlib import Path

from pydantic import ValidationError

from ctfwarden.errors import ManifestError
from ctfwarden.files import read_regular_file
from ctfwarden.manifest.models import Manifest

MANIFEST_FILENAME = "engagement.toml"
MANIFEST_ENV_VAR = "CTFWARDEN_MANIFEST"
_PYDANTIC_VALUE_ERROR_PREFIX = "Value error, "


MAX_MANIFEST_BYTES = 256 * 1024


def resolve_manifest_path(explicit: Path | None, *, cwd: Path, environ: Mapping[str, str]) -> Path:
    """Explicit path, then ``$CTFWARDEN_MANIFEST``, then the nearest ``engagement.toml``.

    The nearest manifest is searched from ``cwd`` upwards (like git), so commands run from a
    subdirectory of the engagement still find it. Any directory entry with the manifest's name
    stops the search (a FIFO or dangling symlink then fails to load instead of being skipped).
    Falls back to ``cwd/engagement.toml``.
    """
    if explicit is not None:
        return explicit
    from_env = environ.get(MANIFEST_ENV_VAR)
    if from_env:
        return Path(from_env)
    for directory in (cwd, *cwd.parents):
        candidate = directory / MANIFEST_FILENAME
        if os.path.lexists(candidate):
            return candidate
    return cwd / MANIFEST_FILENAME


def load_manifest(path: Path) -> Manifest:
    try:
        text = read_regular_file(path, max_bytes=MAX_MANIFEST_BYTES)
    except FileNotFoundError:
        raise ManifestError(
            f"no engagement manifest at {path}; create one with `ctfw init`"
        ) from None
    except OSError as error:
        raise ManifestError(f"cannot read {path}: {error.strerror or error}") from error
    except UnicodeDecodeError as error:
        raise ManifestError(f"{path} is not valid UTF-8: {error}") from error
    return parse_manifest(text, source=str(path))


def parse_manifest(text: str, *, source: str = "<manifest>") -> Manifest:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise ManifestError(f"{source} is not valid TOML: {error}") from error
    try:
        return Manifest.model_validate(data)
    except ValidationError as error:
        raise ManifestError(format_validation_error(error, source)) from error


def format_validation_error(error: ValidationError, source: str) -> str:
    lines = [f"{source} is invalid:"]
    for issue in error.errors(include_url=False):
        location = ".".join(str(part) for part in issue["loc"]) or "(manifest)"
        message = str(issue["msg"]).removeprefix(_PYDANTIC_VALUE_ERROR_PREFIX)
        lines.append(f"  - {location}: {message}")
    return "\n".join(lines)
