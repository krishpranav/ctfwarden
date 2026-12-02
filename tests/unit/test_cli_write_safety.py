"""``ctfw init`` must never write through symlinks or clobber files without --force."""

from pathlib import Path

import pytest

from ctfwarden.cli import EXIT_ERROR, EXIT_OK, main
from ctfwarden.manifest.load import load_manifest

INIT = [
    "init",
    "--platform",
    "htb-labs",
    "--name",
    "lame",
    "--target",
    "10.10.10.3",
    "--acknowledged-by",
    "alice",
    "--attest",
]


def test_force_replaces_a_symlink_instead_of_writing_through_it(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("precious", encoding="utf-8")
    victim.chmod(0o644)
    link = tmp_path / "engagement.toml"
    link.symlink_to(victim)

    assert main([*INIT, "--force", "--output", str(link)]) == EXIT_OK

    assert victim.read_text(encoding="utf-8") == "precious"
    assert victim.stat().st_mode & 0o777 == 0o644
    assert not link.is_symlink()
    assert load_manifest(link).engagement.name == "lame"


def test_dangling_symlink_is_not_followed_without_force(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "created-by-attacker"
    link = tmp_path / "engagement.toml"
    link.symlink_to(missing)

    assert main([*INIT, "--output", str(link)]) == EXIT_ERROR

    assert "--force" in capsys.readouterr().err
    assert not missing.exists()
    assert link.is_symlink()


def test_missing_parent_directory_is_reported(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    output = tmp_path / "missing" / "engagement.toml"
    assert main([*INIT, "--output", str(output)]) == EXIT_ERROR
    assert "cannot write" in capsys.readouterr().err


def test_no_temporary_files_are_left_behind(tmp_path: Path) -> None:
    output = tmp_path / "engagement.toml"
    main([*INIT, "--output", str(output)])
    main([*INIT, "--force", "--output", str(output)])
    assert sorted(p.name for p in tmp_path.iterdir()) == ["engagement.toml"]
