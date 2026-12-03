"""Owner-only writes: exact mode, no symlink following, and no debris on failure."""

import os
import stat
import threading
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

from ctfwarden.errors import FileWriteError
from ctfwarden.files import (
    PRIVATE_FILE_MODE,
    read_file_beneath,
    read_regular_file,
    write_private_file,
)


def _fail_fsync(_descriptor: int) -> None:
    raise OSError(28, "No space left on device")


def test_creates_file_with_exact_mode_despite_permissive_umask(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    previous = os.umask(0)
    try:
        write_private_file(target, "{}")
    finally:
        os.umask(previous)
    assert stat.S_IMODE(target.stat().st_mode) == PRIVATE_FILE_MODE
    assert target.read_text(encoding="utf-8") == "{}"


def test_refuses_existing_file_without_replace(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    with pytest.raises(FileExistsError):
        write_private_file(target, "new")
    assert target.read_text(encoding="utf-8") == "old"


def test_replace_tightens_mode_of_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "state.json"
    target.write_text("old", encoding="utf-8")
    target.chmod(0o644)
    write_private_file(target, "new", replace=True)
    assert stat.S_IMODE(target.stat().st_mode) == PRIVATE_FILE_MODE
    assert target.read_text(encoding="utf-8") == "new"


@pytest.mark.parametrize("replace", [False, True])
def test_failed_write_leaves_no_partial_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replace: bool
) -> None:
    target = tmp_path / "state.json"
    if replace:
        target.write_text("old", encoding="utf-8")
    monkeypatch.setattr(os, "fsync", _fail_fsync)

    with pytest.raises(FileWriteError, match=r"cannot write .*No space left on device"):
        write_private_file(target, "new", replace=replace)

    expected = ["state.json"] if replace else []
    assert sorted(p.name for p in tmp_path.iterdir()) == expected
    if replace:
        assert target.read_text(encoding="utf-8") == "old"


READ_LIMIT = 64
NO_HANG_SECONDS = 5


def read_within_deadline(path: Path, **options: Any) -> str:
    """Run read_regular_file in a daemon thread so a regression fails instead of hanging."""
    outcome: dict[str, object] = {}

    def target() -> None:
        try:
            outcome["value"] = read_regular_file(path, max_bytes=READ_LIMIT, **options)
        except (OSError, ValueError) as error:
            outcome["error"] = error

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(NO_HANG_SECONDS)
    assert not worker.is_alive(), "read_regular_file blocked"
    if "error" in outcome:
        raise outcome["error"]  # type: ignore[misc]
    return str(outcome["value"])


class TestReadRegularFile:
    def test_reads_utf8_text(self, tmp_path: Path) -> None:
        target = tmp_path / "a.toml"
        target.write_text('name = "é"\n', encoding="utf-8")
        assert read_within_deadline(target) == 'name = "é"\n'

    def test_fifo_is_refused_without_blocking(self, tmp_path: Path) -> None:
        fifo = tmp_path / "pipe"
        os.mkfifo(fifo)
        with pytest.raises(OSError, match="not a regular file"):
            read_within_deadline(fifo)

    def test_directory_is_refused(self, tmp_path: Path) -> None:
        with pytest.raises(OSError, match=r"not a regular file|Is a directory"):
            read_within_deadline(tmp_path)

    def test_oversized_file_is_refused(self, tmp_path: Path) -> None:
        target = tmp_path / "big"
        target.write_text("x" * (READ_LIMIT + 1), encoding="utf-8")
        with pytest.raises(OSError, match="larger than"):
            read_within_deadline(target)

    def test_file_of_exactly_the_limit_is_read(self, tmp_path: Path) -> None:
        target = tmp_path / "edge"
        target.write_text("x" * READ_LIMIT, encoding="utf-8")
        assert len(read_within_deadline(target)) == READ_LIMIT

    def test_symlink_is_refused_when_not_following(self, tmp_path: Path) -> None:
        real = tmp_path / "real"
        real.write_text("x", encoding="utf-8")
        link = tmp_path / "link"
        link.symlink_to(real)
        assert read_within_deadline(link) == "x"
        with pytest.raises(OSError, match="symbolic links"):
            read_within_deadline(link, follow_symlinks=False)

    def test_invalid_utf8_is_reported(self, tmp_path: Path) -> None:
        target = tmp_path / "bin"
        target.write_bytes(b"\xff\xfe")
        with pytest.raises(UnicodeDecodeError):
            read_within_deadline(target)


class TestReadFileBeneath:
    @pytest.mark.parametrize("relative", ["../x", "/etc/hosts", "."])
    def test_paths_must_stay_beneath_the_root(self, tmp_path: Path, relative: str) -> None:
        with pytest.raises(OSError, match="relative path"):
            read_file_beneath(
                tmp_path, PurePosixPath(relative), max_bytes=10, off_limits=tmp_path / ".ctf"
            )

    def test_reads_a_plain_file(self, tmp_path: Path) -> None:
        (tmp_path / "a").mkdir()
        (tmp_path / "a" / "b.txt").write_bytes(b"hello")
        data = read_file_beneath(
            tmp_path, PurePosixPath("a/b.txt"), max_bytes=10, off_limits=tmp_path / ".ctf"
        )
        assert data == b"hello"

    @pytest.mark.parametrize(
        ("name", "problem"), [("fifo", "not a regular file"), ("big", "larger")]
    )
    def test_refuses_special_and_large_files(self, tmp_path: Path, name: str, problem: str) -> None:
        os.mkfifo(tmp_path / "fifo")
        (tmp_path / "big").write_bytes(b"x" * 11)
        with pytest.raises(OSError, match=problem):
            read_file_beneath(
                tmp_path, PurePosixPath(name), max_bytes=10, off_limits=tmp_path / ".ctf"
            )

    def test_other_open_errors_pass_through(self, tmp_path: Path) -> None:
        (tmp_path / "file").write_bytes(b"x")
        with pytest.raises(NotADirectoryError):
            read_file_beneath(
                tmp_path, PurePosixPath("file/inner"), max_bytes=10, off_limits=tmp_path / ".ctf"
            )
