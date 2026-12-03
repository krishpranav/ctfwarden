"""verified-replay: re-run the recorded command that produced a flag and look for it.

Replay is an operator action and runs agent-authored text on the operator's machine, so it is
careful about what it agrees to run and how:

* Only a command recorded in full, with no control or invisible characters (what the operator
  is shown is exactly what runs) and without the flag itself in it (``echo FLAG`` proves
  nothing), is replayed. The newest such command among the claim's evidence is the default.
* The command is checked against the engagement as it is now (scope, expiry, kill switch), and
  the plan says whether it names an in-scope target at all.
* It runs with ``/bin/sh -c`` in its own session with a reduced environment (no tokens, keys or
  agent sockets), a timeout, and its output read through a pipe of which only the first
  ``MAX_REPLAY_OUTPUT_BYTES`` are kept. The whole process group is killed afterwards.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import selectors
import signal
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ctfwarden.errors import RecordError
from ctfwarden.evidence import EvidenceRecord
from ctfwarden.fields import has_hidden_characters
from ctfwarden.flags.ledger import find_flag, ledger
from ctfwarden.flags.model import REPLAY_KIND, FlagEntry, ReplayOutcome
from ctfwarden.guard.decision import evaluate, names_target
from ctfwarden.guard.log import LoggedDecision, logged_decision
from ctfwarden.guard.messages import PREFIX
from ctfwarden.guard.model import GuardPolicy, ToolCall, ToolKind, Verdict
from ctfwarden.manifest import Manifest
from ctfwarden.workspace import Workspace

MAX_REPLAY_OUTPUT_BYTES = 1024 * 1024
DEFAULT_REPLAY_TIMEOUT_SECONDS = 120.0
SHELL = "/bin/sh"
REPLAY_ENVIRONMENT = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TZ",
)
"""The only environment variables a replayed command inherits."""
_READ_CHUNK = 64 * 1024
_POLL_SECONDS = 0.05
_MAX_DRAIN_READS = 32
"""Reads allowed once the shell has exited: a background child may write forever."""


@dataclass(frozen=True, slots=True)
class CommandRun:
    exit_code: int | None
    output: bytes
    """stdout and stderr combined, at most ``MAX_REPLAY_OUTPUT_BYTES``."""
    timed_out: bool


Runner = Callable[[str, Path, float], CommandRun]


@dataclass(frozen=True, slots=True)
class ReplayPlan:
    entry: FlagEntry
    record: int
    command: str
    names_target: bool
    """Whether the command names an in-scope target; if not, its output may not come from one."""


@dataclass(frozen=True, slots=True)
class ReplayResult:
    outcome: ReplayOutcome
    exit_code: int | None
    entry: FlagEntry


def plan_replay(
    workspace: Workspace, manifest: Manifest, flag_id: str, *, record: int | None, now: datetime
) -> ReplayPlan:
    """Pick and check the command to replay; raises :class:`RecordError` if it must not run."""
    records = workspace.evidence_log().records()
    entry = find_flag(ledger(records), flag_id)
    chosen = _chosen_decision(entry, records, record)
    policy = GuardPolicy.from_manifest(
        manifest,
        kill_reason=workspace.kill_switch_reason(),
        local_addresses=workspace.local_addresses(),
    )
    decision = evaluate(ToolCall(ToolKind.SHELL, chosen.text), policy, now=now)
    if decision.verdict is Verdict.DENY:
        raise RecordError(f"replay refused: {decision.reason.removeprefix(PREFIX)}")
    return ReplayPlan(
        entry=entry,
        record=chosen.seq,
        command=chosen.text,
        names_target=names_target(chosen.text, policy),
    )


def execute_replay(
    workspace: Workspace, plan: ReplayPlan, *, runner: Runner, timeout: float, now: datetime
) -> ReplayResult:
    run = runner(plan.command, workspace.root, timeout)
    outcome = _outcome(run, plan.entry.value)
    data = {
        "claim": plan.entry.seq,
        "record": plan.record,
        "outcome": outcome.value,
        "exit_code": run.exit_code,
        "output_sha256": hashlib.sha256(run.output).hexdigest(),
        "output_bytes": len(run.output),
    }
    workspace.record(REPLAY_KIND, data, now=now, operator=True)
    entry = find_flag(ledger(workspace.evidence_log().records()), plan.entry.id)
    return ReplayResult(outcome=outcome, exit_code=run.exit_code, entry=entry)


def run_shell(command: str, cwd: Path, timeout: float) -> CommandRun:
    """Run ``command`` with ``/bin/sh -c`` in its own session; never leaves processes behind."""
    source, sink = os.pipe()
    try:
        process = subprocess.Popen(  # noqa: S603 - operator-confirmed replay of a recorded command
            [SHELL, "-c", command],
            cwd=cwd,
            env=_replay_environment(os.environ),
            stdin=subprocess.DEVNULL,
            stdout=sink,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
    except BaseException:
        os.close(source)
        raise
    finally:
        os.close(sink)
    try:
        output, timed_out = _collect_output(process, source, time.monotonic() + timeout)
    finally:
        _kill_session(process)
        os.close(source)
    return CommandRun(None if timed_out else process.returncode, output, timed_out)


def _replay_environment(environ: Mapping[str, str]) -> dict[str, str]:
    return {name: environ[name] for name in REPLAY_ENVIRONMENT if name in environ}


def _collect_output(
    process: subprocess.Popen[bytes], source: int, deadline: float
) -> tuple[bytes, bool]:
    """Read output until the shell exits; returns the first bytes and whether it timed out."""
    kept = bytearray()
    drained = 0
    with selectors.DefaultSelector() as selector:
        selector.register(source, selectors.EVENT_READ)
        while (remaining := deadline - time.monotonic()) > 0:
            finished = process.poll() is not None
            if finished and drained >= _MAX_DRAIN_READS:
                return bytes(kept), False
            if not selector.select(0 if finished else min(remaining, _POLL_SECONDS)):
                if finished:
                    return bytes(kept), False
                continue
            drained += finished
            chunk = os.read(source, _READ_CHUNK)
            if not chunk:  # every writer closed the pipe; the shell may still be running
                return bytes(kept), _times_out(process, deadline)
            kept += chunk[: MAX_REPLAY_OUTPUT_BYTES - len(kept)]
    return bytes(kept), True


def _times_out(process: subprocess.Popen[bytes], deadline: float) -> bool:
    try:
        process.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        return True
    return False


def _kill_session(process: subprocess.Popen[bytes]) -> None:
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def _outcome(run: CommandRun, flag: str) -> ReplayOutcome:
    if flag.encode("utf-8") in run.output:
        return ReplayOutcome.FOUND  # even if it then hung: the flag was printed
    if run.timed_out:
        return ReplayOutcome.TIMED_OUT
    return ReplayOutcome.NOT_FOUND if run.exit_code == 0 else ReplayOutcome.FAILED


def _chosen_decision(
    entry: FlagEntry, records: Sequence[EvidenceRecord], record: int | None
) -> LoggedDecision:
    if record is not None:
        if record not in entry.evidence:
            raise RecordError(f"evidence record #{record} is not evidence for {entry.id}")
        candidates = [logged_decision(records[record])]
    else:
        newest_first = (logged_decision(records[seq]) for seq in reversed(entry.evidence))
        candidates = [decision for decision in newest_first if decision.tool is ToolKind.SHELL]
        if not candidates:
            raise RecordError(f"{entry.id} has no recorded shell command to replay")
    problems = [_unreplayable(candidate, entry.value) for candidate in candidates]
    for candidate, problem in zip(candidates, problems, strict=True):
        if problem is None:
            return candidate
    raise RecordError(str(problems[0]))


def _unreplayable(decision: LoggedDecision, flag: str) -> str | None:
    """Why this record must not be replayed, or ``None`` if it may be."""
    where = f"evidence record #{decision.seq}"
    if decision.tool is not ToolKind.SHELL:
        return f"{where} is not a shell command"
    if decision.truncated:
        return f"{where} was truncated in the log and cannot be replayed exactly"
    if not decision.text.strip():
        return f"{where} has no command text"
    if has_hidden_characters(decision.text):
        return (
            f"{where} contains control or invisible characters, so what you would be shown "
            "is not exactly what would run"
        )
    if flag in decision.text:
        return f"{where} contains the flag itself, so its output would prove nothing"
    return None
