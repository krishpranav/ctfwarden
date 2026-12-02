"""Tests for locating, reading and validating engagement.toml files."""

from pathlib import Path

import pytest

from ctfwarden.errors import ManifestError
from ctfwarden.manifest.load import (
    MANIFEST_ENV_VAR,
    MANIFEST_FILENAME,
    load_manifest,
    resolve_manifest_path,
)


def test_loads_valid_file(manifest_file: Path) -> None:
    assert load_manifest(manifest_file).engagement.platform == "htb-labs"


def test_missing_file_suggests_init(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="ctfw init"):
        load_manifest(tmp_path / MANIFEST_FILENAME)


def test_unreadable_path_is_reported(tmp_path: Path) -> None:
    with pytest.raises(ManifestError, match="cannot read"):
        load_manifest(tmp_path)


def test_invalid_toml_is_reported(tmp_path: Path) -> None:
    path = tmp_path / MANIFEST_FILENAME
    path.write_text("version = = 1\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="not valid TOML"):
        load_manifest(path)


def test_validation_errors_name_the_field(tmp_path: Path, valid_manifest_text: str) -> None:
    path = tmp_path / MANIFEST_FILENAME
    path.write_text(
        valid_manifest_text.replace("ai_permitted = true", "ai_permitted = false"),
        encoding="utf-8",
    )
    with pytest.raises(
        ManifestError, match=r"attestation\.ai_permitted: ai_permitted must be true"
    ):
        load_manifest(path)


def test_validation_messages_drop_pydantic_prefix(tmp_path: Path, valid_manifest_text: str) -> None:
    path = tmp_path / MANIFEST_FILENAME
    path.write_text(valid_manifest_text.replace('"10.10.10.3"', '"127.0.0.1"'), encoding="utf-8")
    with pytest.raises(ManifestError) as caught:
        load_manifest(path)
    assert "Value error," not in str(caught.value)
    assert "scope.targets" in str(caught.value)


class TestResolveManifestPath:
    def test_explicit_path_wins(self, tmp_path: Path) -> None:
        explicit = tmp_path / "custom.toml"
        environ = {MANIFEST_ENV_VAR: "/elsewhere.toml"}
        assert resolve_manifest_path(explicit, cwd=tmp_path, environ=environ) == explicit

    def test_environment_variable_is_next(self, tmp_path: Path) -> None:
        environ = {MANIFEST_ENV_VAR: "/elsewhere.toml"}
        assert resolve_manifest_path(None, cwd=tmp_path, environ=environ) == Path("/elsewhere.toml")

    def test_defaults_to_working_directory(self, tmp_path: Path) -> None:
        assert resolve_manifest_path(None, cwd=tmp_path, environ={}) == tmp_path / MANIFEST_FILENAME


def test_resolve_walks_up_to_the_nearest_manifest(tmp_path: Path) -> None:
    (tmp_path / "engagement.toml").write_text("", encoding="utf-8")
    nested = tmp_path / "loot" / "web"
    nested.mkdir(parents=True)
    assert resolve_manifest_path(None, cwd=nested, environ={}) == tmp_path / "engagement.toml"


def test_resolve_falls_back_to_cwd_when_no_manifest_exists(tmp_path: Path) -> None:
    nested = tmp_path / "loot"
    nested.mkdir()
    assert resolve_manifest_path(None, cwd=nested, environ={}) == nested / "engagement.toml"


def test_non_utf8_manifest_is_reported(tmp_path: Path) -> None:
    path = tmp_path / "engagement.toml"
    path.write_bytes(b"version = 1\n\xff\n")
    with pytest.raises(ManifestError, match="not valid UTF-8"):
        load_manifest(path)
