"""Safe file access for manifests, state and evidence.

Writes are owner-only (0600) and never go through a symlink: creating a file uses ``O_EXCL``
(any existing entry, even a dangling symlink, counts as present) and replacing one renames a
temporary sibling over the destination entry itself.

Reads never block: an agent can plant a FIFO or device where a file is expected, and a hook
that hangs is treated as "allow" by some clients. Only regular files are read.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import tempfile
from pathlib import Path, PurePosixPath

from ctfwarden.errors import FileWriteError

PRIVATE_FILE_MODE = 0o600
_READ_CHUNK = 64 * 1024


def read_regular_file(path: Path, *, max_bytes: int, follow_symlinks: bool = True) -> str:
    """Read a UTF-8 regular file of at most ``max_bytes`` without ever blocking.

    Raises ``OSError`` (missing, a symlink when ``follow_symlinks`` is false, not a regular
    file, too large) or ``UnicodeDecodeError``.
    """
    return read_regular_bytes(path, max_bytes=max_bytes, follow_symlinks=follow_symlinks).decode(
        "utf-8"
    )


def read_regular_bytes(path: Path, *, max_bytes: int, follow_symlinks: bool = True) -> bytes:
    """Like :func:`read_regular_file`, returning the raw bytes."""
    flags = os.O_RDONLY | os.O_NONBLOCK | (0 if follow_symlinks else os.O_NOFOLLOW)
    descriptor = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(errno.EINVAL, "not a regular file", str(path))
        data = _read_at_most(descriptor, max_bytes + 1)
    finally:
        os.close(descriptor)
    if len(data) > max_bytes:
        raise OSError(errno.EFBIG, f"larger than {max_bytes} bytes", str(path))
    return data


def read_file_beneath(
    root: Path, relative: PurePosixPath, *, max_bytes: int, off_limits: Path
) -> bytes:
    """Read the regular file ``root/relative`` without following a symlink anywhere on the way.

    Each directory is opened relative to its parent with ``O_NOFOLLOW``, so a component that is
    (or is swapped for) a symlink is refused rather than followed. ``off_limits`` is recognised
    by device and inode, so another spelling of its name on a case-insensitive filesystem is
    refused too, and so is a file with more than one hard link, which could alias any file.

    Raises ``OSError`` with a user-facing ``strerror``.
    """
    if relative.is_absolute() or not relative.parts or ".." in relative.parts:
        raise OSError(errno.EINVAL, "must be a relative path without '..'")
    forbidden = _identity_of(off_limits)
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name in relative.parts[:-1]:
            child = _open_beneath(name, directory, os.O_RDONLY | os.O_DIRECTORY)
            os.close(directory)
            directory = child
            info = os.fstat(directory)
            if (info.st_dev, info.st_ino) == forbidden:
                raise OSError(errno.EACCES, f"inside {off_limits.name}/, which is off limits")
        descriptor = _open_beneath(relative.parts[-1], directory, os.O_RDONLY | os.O_NONBLOCK)
    finally:
        os.close(directory)
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        if info.st_nlink != 1:
            raise OSError(errno.EMLINK, "has other hard links, so it could be another file")
        data = _read_at_most(descriptor, max_bytes + 1)
    finally:
        os.close(descriptor)
    if len(data) > max_bytes:
        raise OSError(errno.EFBIG, f"larger than {max_bytes} bytes")
    return data


def _open_beneath(name: str, directory: int, flags: int) -> int:
    try:
        return os.open(name, flags | os.O_NOFOLLOW, dir_fd=directory)
    except OSError as error:
        # O_NOFOLLOW reports a symlink as ELOOP, or as ENOTDIR together with O_DIRECTORY (macOS)
        if error.errno in {errno.ELOOP, errno.ENOTDIR} and _is_symlink(name, directory):
            raise OSError(errno.ELOOP, "is or passes through a symbolic link") from error
        raise


def _is_symlink(name: str, directory: int) -> bool:
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    return stat.S_ISLNK(info.st_mode)


def _identity_of(path: Path) -> tuple[int, int] | None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino


def _read_at_most(descriptor: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(descriptor, min(remaining, _READ_CHUNK))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def write_private_file(path: Path, text: str, *, replace: bool = False) -> None:
    """Write ``text`` (UTF-8) to ``path`` with mode 0600.

    Raises:
        FileExistsError: ``replace`` is false and something already exists at ``path``.
        FileWriteError: any other failure, with a user-facing message.
    """
    try:
        if replace:
            _replace_atomically(path, text)
        else:
            _create_exclusively(path, text)
    except FileExistsError:
        raise
    except OSError as error:
        raise FileWriteError(f"cannot write {path}: {error.strerror or error}") from error


def _write_descriptor(descriptor: int, text: str) -> None:
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), PRIVATE_FILE_MODE)  # exact mode, whatever the umask
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


def _create_exclusively(path: Path, text: str) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, PRIVATE_FILE_MODE)
    try:
        _write_descriptor(descriptor, text)
    except BaseException:
        with contextlib.suppress(OSError):
            path.unlink()
        raise


def _replace_atomically(path: Path, text: str) -> None:
    descriptor, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    try:
        _write_descriptor(descriptor, text)
        Path(temporary).replace(path)
    except BaseException:
        with contextlib.suppress(OSError):
            Path(temporary).unlink()
        raise
