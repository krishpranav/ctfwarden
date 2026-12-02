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
from pathlib import Path

from ctfwarden.errors import FileWriteError

PRIVATE_FILE_MODE = 0o600
_READ_CHUNK = 64 * 1024


def read_regular_file(path: Path, *, max_bytes: int, follow_symlinks: bool = True) -> str:
    """Read a UTF-8 regular file of at most ``max_bytes`` without ever blocking.

    Raises ``OSError`` (missing, a symlink when ``follow_symlinks`` is false, not a regular
    file, too large) or ``UnicodeDecodeError``.
    """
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
    return data.decode("utf-8")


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
