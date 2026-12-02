"""Tests for the ``ctfw`` command-line interface."""

import stat
from pathlib import Path

import pytest

from ctfwarden import __version__
from ctfwarden.cli import EXIT_ERROR, EXIT_OK, EXIT_USAGE, main
from ctfwarden.manifest.load import MANIFEST_ENV_VAR, load_manifest

INIT_ARGS = [
    "init",
    "--platform",
    "htb-labs",
    "--name",
    "lame",
    "--target",
    "10.10.10.3",
    "--acknowledged-by",
    "alice",
]


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exited:
        main(["--version"])
    assert exited.value.code == EXIT_OK
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


class TestInit:
    def test_writes_a_valid_manifest(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        output = tmp_path / "engagement.toml"
        assert main([*INIT_ARGS, "--attest", "--output", str(output)]) == EXIT_OK
        assert load_manifest(output).engagement.name == "lame"
        assert "ctfw validate" in capsys.readouterr().out

    def test_manifest_file_is_private(self, tmp_path: Path) -> None:
        output = tmp_path / "engagement.toml"
        main([*INIT_ARGS, "--attest", "--output", str(output)])
        assert stat.S_IMODE(output.stat().st_mode) == 0o600

    def test_requires_attest(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        output = tmp_path / "engagement.toml"
        assert main([*INIT_ARGS, "--output", str(output)]) == EXIT_USAGE
        assert "--attest" in capsys.readouterr().err
        assert not output.exists()

    def test_refuses_to_overwrite(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        output = tmp_path / "engagement.toml"
        output.write_text("keep me", encoding="utf-8")
        assert main([*INIT_ARGS, "--attest", "--output", str(output)]) == EXIT_ERROR
        assert "--force" in capsys.readouterr().err
        assert output.read_text(encoding="utf-8") == "keep me"

    def test_force_overwrites(self, tmp_path: Path) -> None:
        output = tmp_path / "engagement.toml"
        output.write_text("old", encoding="utf-8")
        assert main([*INIT_ARGS, "--attest", "--force", "--output", str(output)]) == EXIT_OK
        assert load_manifest(output).engagement.name == "lame"

    def test_invalid_target_reports_the_reason(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        args = [*INIT_ARGS, "--target", "127.0.0.1", "--attest"]
        assert main([*args, "--output", str(tmp_path / "e.toml")]) == EXIT_ERROR
        assert "never a valid target" in capsys.readouterr().err

    def test_multiple_targets_and_options(self, tmp_path: Path) -> None:
        output = tmp_path / "engagement.toml"
        args = [
            "init",
            "--platform",
            "ctfd-event",
            "--name",
            "spring-ctf",
            "--target",
            "203.0.113.10",
            "--target",
            "chall.example.org:31337",
            "--acknowledged-by",
            "alice",
            "--rules-url",
            "https://ctf.example.org/rules",
            "--allow-public",
            "CTFd event hosts challenges on public infrastructure",
            "--mode",
            "coach",
            "--attest",
            "--output",
            str(output),
        ]
        assert main(args) == EXIT_OK
        manifest = load_manifest(output)
        assert manifest.scope.targets == ("203.0.113.10", "chall.example.org:31337")
        assert manifest.engagement.mode == "coach"

    def test_unknown_platform_is_a_usage_error(self) -> None:
        args = [*INIT_ARGS, "--attest"]
        args[2] = "hackerrank"
        with pytest.raises(SystemExit) as exited:
            main(args)
        assert exited.value.code == EXIT_USAGE


class TestValidate:
    def test_valid_manifest_prints_summary(
        self, manifest_file: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["validate", "--manifest", str(manifest_file)]) == EXIT_OK
        out = capsys.readouterr().out
        assert "valid" in out
        assert "htb-labs" in out
        assert "2 target(s)" in out
        assert "private-until-retired" in out

    def test_invalid_manifest_reports_errors(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        path = tmp_path / "engagement.toml"
        path.write_text("version = 1\n", encoding="utf-8")
        assert main(["validate", "--manifest", str(path)]) == EXIT_ERROR
        assert "engagement" in capsys.readouterr().err

    def test_missing_manifest_in_working_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv(MANIFEST_ENV_VAR, raising=False)
        assert main(["validate"]) == EXIT_ERROR
        assert "ctfw init" in capsys.readouterr().err

    def test_environment_variable_selects_manifest(
        self, manifest_file: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv(MANIFEST_ENV_VAR, str(manifest_file))
        assert main(["validate"]) == EXIT_OK
