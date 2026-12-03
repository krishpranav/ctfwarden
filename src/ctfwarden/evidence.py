"""Append-only, hash-chained evidence log (``.ctf/evidence.jsonl``).

Each line is canonical JSON ``{"seq", "at", "kind", "data", "prev", "hash"}``: ``hash`` is the
SHA-256 of the canonical JSON of the other fields and ``prev`` is the previous record's hash
(``GENESIS`` for the first). Editing, deleting or reordering records breaks the chain. Cutting
records off the end does not, so callers keep a recent ``head()`` elsewhere and pass it to
``verify(anchor=...)``.

Appends hold an exclusive ``flock`` so parallel hook processes extend a single chain. The log
is opened with ``O_NOFOLLOW | O_NONBLOCK`` and must be a regular file, so a planted symlink
cannot redirect writes and a planted FIFO cannot hang a hook.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any

from ctfwarden.errors import EvidenceError

GENESIS = "0" * 64
MAX_RECORD_CHARS = 64 * 1024
"""Longest serialized record (one line, without its newline). Every field limit in ctfwarden
leaves its records below this, even when the text is all characters that escape to 12."""
MAX_LOG_BYTES = 64 * 1024 * 1024
"""Largest evidence log. Appends beyond it fail (so guarded calls are denied) and a larger file
is never read into memory: a looping agent cannot exhaust the operator's disk or memory."""
OPERATOR_RESERVE_BYTES = 1024 * 1024
"""Kept free for operator records (flag decisions, replays, the kill switch): agent-driven
records stop this far short of ``MAX_LOG_BYTES``, so a full log never locks the operator out."""
LOG_FILE_MODE = 0o600
KIND_PATTERN = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_BODY_FIELDS = frozenset({"seq", "at", "kind", "data", "prev"})
_FIELDS = _BODY_FIELDS | {"hash"}


@dataclass(frozen=True, slots=True)
class EvidenceRecord:
    seq: int
    at: str
    kind: str
    data: Mapping[str, Any]
    prev: str
    digest: str


@dataclass(frozen=True, slots=True)
class VerifyResult:
    ok: bool
    count: int
    problem: str = ""


class _ChainBreak(Exception):
    def __init__(self, line: int, detail: str) -> None:
        super().__init__(f"line {line}: {detail}")
        self.line = line


def _canonical(value: object) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def stored_length(text: str) -> int:
    """How many characters ``text`` takes up in a record (JSON-escaped, ASCII only)."""
    return len(_canonical(text)) - 2


def clip_stored(text: str, limit: int) -> str:
    """The longest prefix of ``text`` whose stored length is at most ``limit``."""
    used = 0
    for end, character in enumerate(text):
        used += stored_length(character)
        if used > limit:
            return text[:end]
    return text


def _digest(body: Mapping[str, object]) -> str:
    return hashlib.sha256(_canonical(body).encode("ascii")).hexdigest()


def _seal(*, seq: int, at: str, kind: str, data: dict[str, Any], prev: str) -> EvidenceRecord:
    body = {"seq": seq, "at": at, "kind": kind, "data": data, "prev": prev}
    return EvidenceRecord(seq, at, kind, MappingProxyType(data), prev, _digest(body))


def _serialize(record: EvidenceRecord) -> str:
    return _canonical(
        {
            "seq": record.seq,
            "at": record.at,
            "kind": record.kind,
            "data": dict(record.data),
            "prev": record.prev,
            "hash": record.digest,
        }
    )


def _parse_line(line: str) -> EvidenceRecord:
    value = json.loads(line)
    if not isinstance(value, dict) or set(value) != _FIELDS:
        raise ValueError("not an evidence record")
    seq, at, kind, data = value["seq"], value["at"], value["kind"], value["data"]
    prev, digest = value["prev"], value["hash"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ValueError("invalid sequence number")
    if not (isinstance(at, str) and isinstance(kind, str) and isinstance(data, dict)):
        raise ValueError("invalid field types")
    if not (isinstance(prev, str) and _DIGEST_RE.fullmatch(prev)):
        raise ValueError("invalid previous hash")
    if _digest({key: value[key] for key in _BODY_FIELDS}) != digest:
        raise ValueError("hash does not match the record")
    return EvidenceRecord(seq, at, kind, MappingProxyType(data), prev, digest)


def _walk(text: str) -> Iterator[EvidenceRecord]:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    expected_seq, expected_prev = 0, GENESIS
    for number, line in enumerate(lines, start=1):
        try:
            record = _parse_line(line)
        except ValueError as error:
            raise _ChainBreak(number, str(error)) from error
        if record.seq != expected_seq:
            raise _ChainBreak(number, f"sequence {record.seq}, expected {expected_seq}")
        if record.prev != expected_prev:
            raise _ChainBreak(number, "does not link to the previous record")
        yield record
        expected_seq, expected_prev = record.seq + 1, record.digest


def _normalized(data: Mapping[str, object]) -> dict[str, Any]:
    try:
        copy: dict[str, Any] = json.loads(_canonical(dict(data)))
    except (TypeError, ValueError) as error:
        raise EvidenceError(f"evidence data must be plain JSON: {error}") from error
    return copy


def _write_all(descriptor: int, payload: bytes) -> None:
    view = memoryview(payload)
    while view:
        written = os.write(descriptor, view)
        view = view[written:]


@dataclass(frozen=True, slots=True)
class EvidenceLog:
    path: Path

    def append(
        self, kind: str, data: Mapping[str, object], *, now: datetime, operator: bool = False
    ) -> EvidenceRecord:
        if KIND_PATTERN.fullmatch(kind) is None:
            raise EvidenceError(f"evidence kind {kind!r} must match {KIND_PATTERN.pattern}")
        payload = _normalized(data)
        descriptor = self._open(os.O_RDWR | os.O_CREAT | os.O_APPEND)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            seq, prev = self._next_position(descriptor)
            size = os.fstat(descriptor).st_size
            record = _seal(seq=seq, at=now.isoformat(), kind=kind, data=payload, prev=prev)
            line = _serialize(record)
            if len(line) > MAX_RECORD_CHARS:
                raise EvidenceError(f"evidence record too large ({len(line)} characters)")
            limit = MAX_LOG_BYTES if operator else MAX_LOG_BYTES - OPERATOR_RESERVE_BYTES
            if size + len(line) + 1 > limit:
                raise EvidenceError(
                    f"evidence log is full ({MAX_LOG_BYTES} bytes); archive this engagement "
                    "directory and start a new one"
                )
            _write_all(descriptor, (line + "\n").encode("ascii"))
            os.fsync(descriptor)
        except OSError as error:
            raise EvidenceError(
                f"cannot append to {self.path}: {error.strerror or error}"
            ) from error
        finally:
            os.close(descriptor)
        return record

    def records(self) -> tuple[EvidenceRecord, ...]:
        try:
            return tuple(_walk(self._read()))
        except _ChainBreak as broken:
            raise EvidenceError(f"evidence log {self.path} is broken at {broken}") from broken

    def head(self) -> str:
        """Digest of the last record (``GENESIS`` when empty); keep it to detect truncation."""
        records = self.records()
        return records[-1].digest if records else GENESIS

    def verify(self, *, anchor: str | None = None) -> VerifyResult:
        try:
            records = tuple(_walk(self._read()))
        except _ChainBreak as broken:
            return VerifyResult(False, broken.line - 1, str(broken))
        except EvidenceError as error:
            return VerifyResult(False, 0, str(error))
        if anchor not in (None, GENESIS) and anchor not in {r.digest for r in records}:
            return VerifyResult(
                False,
                len(records),
                f"anchor {str(anchor)[:12]}... is not in the log: records were removed from "
                "its end or the log was replaced",
            )
        return VerifyResult(True, len(records))

    def _open(self, flags: int) -> int:
        try:
            descriptor = os.open(self.path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, LOG_FILE_MODE)
        except OSError as error:
            raise EvidenceError(f"cannot open {self.path}: {error.strerror or error}") from error
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise EvidenceError(f"cannot open {self.path}: not a regular file")
            if flags & os.O_CREAT:
                os.fchmod(descriptor, LOG_FILE_MODE)
        except OSError as error:
            os.close(descriptor)
            raise EvidenceError(f"cannot open {self.path}: {error.strerror or error}") from error
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def _read(self) -> str:
        if not os.path.lexists(self.path):
            return ""
        descriptor = self._open(os.O_RDONLY)
        try:
            with os.fdopen(descriptor, "rb", closefd=False) as handle:
                raw = handle.read(MAX_LOG_BYTES + 1)
        finally:
            os.close(descriptor)
        if len(raw) > MAX_LOG_BYTES:
            raise EvidenceError(f"evidence log {self.path} is larger than {MAX_LOG_BYTES} bytes")
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError as error:
            raise EvidenceError(f"evidence log {self.path} contains non-ASCII bytes") from error

    def _next_position(self, descriptor: int) -> tuple[int, str]:
        size = os.fstat(descriptor).st_size
        if size == 0:
            return 0, GENESIS
        window = min(size, MAX_RECORD_CHARS + 2)
        tail = os.pread(descriptor, window, size - window)
        try:
            text = tail.decode("ascii")
            if not text.endswith("\n"):
                raise ValueError("last record is incomplete")
            body = text[:-1]
            start = body.rfind("\n")
            if start < 0 and window < size:
                raise ValueError("last record is too long")
            last = _parse_line(body[start + 1 :])
        except ValueError as error:  # includes UnicodeDecodeError
            raise EvidenceError(
                f"evidence log {self.path} is corrupt at its end ({error}); inspect it before "
                "appending more"
            ) from error
        return last.seq + 1, last.digest
