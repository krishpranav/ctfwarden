"""Append-only, hash-chained evidence log: integrity, tamper detection, concurrency."""

import hashlib
import json
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.errors import EvidenceError
from ctfwarden.evidence import GENESIS, MAX_RECORD_CHARS, EvidenceLog

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
WORKERS = 8
APPENDS_PER_WORKER = 25


@pytest.fixture
def log(tmp_path: Path) -> EvidenceLog:
    return EvidenceLog(tmp_path / "evidence.jsonl")


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def lines(log: EvidenceLog) -> list[str]:
    return log.path.read_text(encoding="utf-8").splitlines()


def rewrite(log: EvidenceLog, new_lines: list[str]) -> None:
    log.path.write_text("".join(f"{line}\n" for line in new_lines), encoding="utf-8")


class TestAppend:
    def test_first_record_starts_the_chain(self, log: EvidenceLog) -> None:
        record = log.append("guard.deny", {"command": "nmap 10.10.10.99"}, now=NOW)

        body = {
            "at": "2026-12-02T12:00:00+00:00",
            "data": {"command": "nmap 10.10.10.99"},
            "kind": "guard.deny",
            "prev": GENESIS,
            "seq": 0,
        }
        assert record.seq == 0
        assert record.prev == GENESIS
        assert record.digest == hashlib.sha256(canonical(body).encode()).hexdigest()
        assert json.loads(lines(log)[0]) == {**body, "hash": record.digest}

    def test_each_record_links_to_the_previous_one(self, log: EvidenceLog) -> None:
        first = log.append("note", {"n": 1}, now=NOW)
        second = log.append("note", {"n": 2}, now=NOW)
        assert (second.seq, second.prev) == (1, first.digest)
        assert log.head() == second.digest

    def test_log_is_private(self, log: EvidenceLog) -> None:
        log.append("note", {}, now=NOW)
        assert stat.S_IMODE(log.path.stat().st_mode) == 0o600

    def test_records_round_trip(self, log: EvidenceLog) -> None:
        written = [log.append("note", {"n": n, "nested": {"k": [n]}}, now=NOW) for n in range(3)]
        assert log.records() == tuple(written)

    def test_empty_log(self, log: EvidenceLog) -> None:
        assert log.records() == ()
        assert log.head() == GENESIS
        assert log.verify().ok

    @pytest.mark.parametrize("kind", ["", "Guard", "has space", "x" * 65, "-lead"])
    def test_kind_must_be_a_short_slug(self, log: EvidenceLog, kind: str) -> None:
        with pytest.raises(EvidenceError, match="kind"):
            log.append(kind, {}, now=NOW)

    def test_data_must_be_json(self, log: EvidenceLog) -> None:
        with pytest.raises(EvidenceError, match="JSON"):
            log.append("note", {"when": NOW}, now=NOW)

    def test_oversized_records_are_refused(self, log: EvidenceLog) -> None:
        with pytest.raises(EvidenceError, match="too large"):
            log.append("note", {"blob": "a" * MAX_RECORD_CHARS}, now=NOW)

    def test_symlinked_log_is_refused(self, tmp_path: Path) -> None:
        target = tmp_path / "elsewhere.jsonl"
        target.write_text("", encoding="utf-8")
        link = tmp_path / "evidence.jsonl"
        link.symlink_to(target)
        with pytest.raises(EvidenceError, match="cannot open"):
            EvidenceLog(link).append("note", {}, now=NOW)
        assert target.read_text(encoding="utf-8") == ""

    def test_refuses_to_extend_a_corrupt_tail(self, log: EvidenceLog) -> None:
        log.append("note", {}, now=NOW)
        with log.path.open("a", encoding="utf-8") as handle:
            handle.write("{not json\n")
        with pytest.raises(EvidenceError, match="corrupt"):
            log.append("note", {}, now=NOW)

    def test_concurrent_appends_keep_one_unbroken_chain(self, log: EvidenceLog) -> None:
        def worker(index: int) -> None:
            for step in range(APPENDS_PER_WORKER):
                EvidenceLog(log.path).append("note", {"worker": index, "step": step}, now=NOW)

        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            list(pool.map(worker, range(WORKERS)))

        result = log.verify()
        assert result.ok, result.problem
        assert result.count == WORKERS * APPENDS_PER_WORKER
        assert [record.seq for record in log.records()] == list(range(result.count))


class TestVerify:
    @pytest.fixture
    def filled(self, log: EvidenceLog) -> EvidenceLog:
        for n in range(4):
            log.append("note", {"n": n}, now=NOW)
        return log

    def test_intact_log_verifies(self, filled: EvidenceLog) -> None:
        result = filled.verify()
        assert (result.ok, result.count, result.problem) == (True, 4, "")

    def test_edited_record_is_detected(self, filled: EvidenceLog) -> None:
        edited = lines(filled)
        record = json.loads(edited[1])
        edited[1] = canonical({**record, "data": {"n": 99}})
        rewrite(filled, edited)
        result = filled.verify()
        assert not result.ok
        assert "line 2" in result.problem
        assert "hash" in result.problem

    def test_rehashed_edit_breaks_the_next_link(self, filled: EvidenceLog) -> None:
        edited = lines(filled)
        record = json.loads(edited[1])
        body = {key: value for key, value in record.items() if key != "hash"}
        body = {**body, "data": {"n": 99}}
        digest = hashlib.sha256(canonical(body).encode()).hexdigest()
        edited[1] = canonical({**body, "hash": digest})
        rewrite(filled, edited)
        result = filled.verify()
        assert not result.ok
        assert "line 3" in result.problem

    def test_deleted_record_is_detected(self, filled: EvidenceLog) -> None:
        remaining = lines(filled)
        rewrite(filled, remaining[:1] + remaining[2:])
        assert "line 2" in filled.verify().problem

    def test_reordered_records_are_detected(self, filled: EvidenceLog) -> None:
        swapped = lines(filled)
        swapped[1], swapped[2] = swapped[2], swapped[1]
        rewrite(filled, swapped)
        assert not filled.verify().ok

    def test_garbage_line_is_reported_by_number(self, filled: EvidenceLog) -> None:
        damaged = lines(filled)
        damaged[3] = "garbage"
        rewrite(filled, damaged)
        assert "line 4" in filled.verify().problem

    def test_truncation_is_detected_against_an_anchor(self, filled: EvidenceLog) -> None:
        anchor = filled.head()
        rewrite(filled, lines(filled)[:2])
        assert filled.verify().ok  # a chain alone cannot see a cut tail
        result = filled.verify(anchor=anchor)
        assert not result.ok
        assert "anchor" in result.problem

    def test_anchor_inside_the_log_is_accepted(self, filled: EvidenceLog) -> None:
        anchor = filled.records()[1].digest
        assert filled.verify(anchor=anchor).ok

    def test_records_refuses_a_broken_log(self, filled: EvidenceLog) -> None:
        damaged = lines(filled)
        damaged[0] = "garbage"
        rewrite(filled, damaged)
        with pytest.raises(EvidenceError, match="line 1"):
            filled.records()


def first_record(log: EvidenceLog) -> dict[str, object]:
    log.append("note", {"n": 0}, now=NOW)
    record: dict[str, object] = json.loads(lines(log)[0])
    return record


class TestMalformedRecords:
    @pytest.mark.parametrize(
        ("changes", "expected"),
        [
            ({"extra": 1}, "not an evidence record"),
            ({"seq": True}, "invalid sequence number"),
            ({"seq": -1}, "invalid sequence number"),
            ({"at": 7}, "invalid field types"),
            ({"data": []}, "invalid field types"),
            ({"prev": "xyz"}, "invalid previous hash"),
        ],
    )
    def test_field_problems_are_named(
        self, log: EvidenceLog, changes: dict[str, object], expected: str
    ) -> None:
        rewrite(log, [canonical({**first_record(log), **changes})])
        result = log.verify()
        assert not result.ok
        assert result.problem == f"line 1: {expected}"

    def test_non_object_line(self, log: EvidenceLog) -> None:
        rewrite(log, ["[]"])
        assert log.verify().problem == "line 1: not an evidence record"

    def test_missing_final_newline_is_tolerated_by_readers(self, log: EvidenceLog) -> None:
        first_record(log)
        log.path.write_text(log.path.read_text(encoding="utf-8").rstrip("\n"), encoding="utf-8")
        assert log.verify().ok

    def test_non_ascii_bytes_fail_verification(self, log: EvidenceLog) -> None:
        log.path.write_bytes("café\n".encode())
        assert "non-ASCII" in log.verify().problem

    def test_symlinked_log_fails_verification(self, tmp_path: Path) -> None:
        (tmp_path / "real.jsonl").write_text("", encoding="utf-8")
        link = tmp_path / "evidence.jsonl"
        link.symlink_to(tmp_path / "real.jsonl")
        assert "cannot open" in EvidenceLog(link).verify().problem


class TestCorruptTail:
    def test_incomplete_last_record(self, log: EvidenceLog) -> None:
        first_record(log)
        log.path.write_text(log.path.read_text(encoding="utf-8").rstrip("\n"), encoding="utf-8")
        with pytest.raises(EvidenceError, match="incomplete"):
            log.append("note", {}, now=NOW)

    def test_overlong_last_record(self, log: EvidenceLog) -> None:
        log.path.write_text("x" * (MAX_RECORD_CHARS * 3) + "\n", encoding="utf-8")
        with pytest.raises(EvidenceError, match="too long"):
            log.append("note", {}, now=NOW)

    def test_write_failure_is_reported(
        self, log: EvidenceLog, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(_descriptor: int) -> None:
            raise OSError(28, "No space left on device")

        monkeypatch.setattr("ctfwarden.evidence.os.fsync", fail)
        with pytest.raises(EvidenceError, match=r"cannot append .*No space left on device"):
            log.append("note", {}, now=NOW)


class TestSpecialFiles:
    def test_fifo_log_is_refused(self, tmp_path: Path) -> None:
        fifo = tmp_path / "evidence.jsonl"
        os.mkfifo(fifo)
        with pytest.raises(EvidenceError, match="not a regular file"):
            EvidenceLog(fifo).append("note", {}, now=NOW)
        assert "not a regular file" in EvidenceLog(fifo).verify().problem

    def test_permission_fix_failure_is_reported(
        self, log: EvidenceLog, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def fail(_descriptor: int, _mode: int) -> None:
            raise OSError(1, "Operation not permitted")

        monkeypatch.setattr("ctfwarden.evidence.os.fchmod", fail)
        with pytest.raises(EvidenceError, match=r"cannot open .*Operation not permitted"):
            log.append("note", {}, now=NOW)
