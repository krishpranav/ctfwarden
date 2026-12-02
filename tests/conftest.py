"""Shared fixtures for the ctfwarden test suite."""

import tomllib
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import pytest

VALID_MANIFEST_TEXT = """\
version = 1

[engagement]
name = "lame"
platform = "htb-labs"

[attestation]
authorized = true
ai_permitted = true
acknowledged_by = "alice"
acknowledged_at = 2026-12-02T12:00:00Z

[scope]
targets = ["10.10.10.3", "box.htb"]
"""

ManifestData = dict[str, Any]
DataFactory = Callable[..., ManifestData]


def _with_path(data: Mapping[str, Any], dotted: str, value: object) -> ManifestData:
    head, _, rest = dotted.partition(".")
    if not rest:
        return {**data, head: value}
    return {**data, head: _with_path(data.get(head, {}), rest, value)}


def _without_path(data: Mapping[str, Any], dotted: str) -> ManifestData:
    head, _, rest = dotted.partition(".")
    if not rest:
        return {key: value for key, value in data.items() if key != head}
    return {**data, head: _without_path(data[head], rest)}


@pytest.fixture
def valid_manifest_text() -> str:
    return VALID_MANIFEST_TEXT


@pytest.fixture
def manifest_data() -> DataFactory:
    """Factory returning a fresh valid manifest dict with dotted-path changes applied."""
    base: ManifestData = tomllib.loads(VALID_MANIFEST_TEXT)

    def make(
        changes: Mapping[str, object] | None = None, remove: tuple[str, ...] = ()
    ) -> ManifestData:
        data = base
        for dotted, value in (changes or {}).items():
            data = _with_path(data, dotted, value)
        for dotted in remove:
            data = _without_path(data, dotted)
        return data

    return make


@pytest.fixture
def manifest_file(tmp_path: Path, valid_manifest_text: str) -> Path:
    path = tmp_path / "engagement.toml"
    path.write_text(valid_manifest_text, encoding="utf-8")
    return path
