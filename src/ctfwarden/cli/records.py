"""``ctfw status``, ``ctfw evidence verify`` and ``ctfw flag ...``: the operator's records view.

Confirming, rejecting and replaying flags are operator actions: each asks the person at the
terminal to type the flag id first (see :func:`require_operator`).
"""

from __future__ import annotations

import argparse
import re
from datetime import UTC, datetime

from ctfwarden.cli.common import (
    EXIT_ERROR,
    EXIT_OK,
    Subcommands,
    add_manifest_option,
    err,
    manifest_path,
    out,
    require_operator,
    workspace,
)
from ctfwarden.flags import (
    DEFAULT_REPLAY_TIMEOUT_SECONDS,
    REPLAY_ENVIRONMENT,
    FlagEntry,
    ReplayOutcome,
    ReplayPlan,
    confirm_flag,
    execute_replay,
    find_flag,
    ledger,
    plan_replay,
    reject_flag,
    run_shell,
)
from ctfwarden.manifest import load_manifest
from ctfwarden.status import engagement_status, render_brief
from ctfwarden.workspace import Workspace

ANCHOR_PATTERN = re.compile(r"[0-9a-f]{64}")


def _cmd_status(args: argparse.Namespace) -> int:
    path = manifest_path(args)
    manifest = load_manifest(path)
    target = Workspace.for_manifest(path)
    status = engagement_status(target.evidence_log().records())
    out(render_brief(manifest, status, target.kill_switch_reason()))
    return EXIT_OK


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.anchor is not None and ANCHOR_PATTERN.fullmatch(args.anchor) is None:
        err("error: --anchor must be a head from `ctfw evidence verify` (64 hex characters)")
        return EXIT_ERROR
    log = workspace(args).evidence_log()
    result = log.verify(anchor=args.anchor)
    if not result.ok:
        err(f"evidence log is BROKEN: {result.problem}")
        return EXIT_ERROR
    if result.count == 0:
        out("no evidence recorded yet")
        return EXIT_OK
    out(f"evidence log ok: {result.count} record(s), head {log.head()}")
    out("keep this head where the agent cannot write; pass it as --anchor to detect truncation")
    return EXIT_OK


def _cmd_flag_list(args: argparse.Namespace) -> int:
    entries = ledger(workspace(args).evidence_log().records())
    if not entries:
        out("no flags claimed")
    for entry in entries:
        out(f"{entry.id:<4} {entry.status:<17} {entry.challenge:<16} {entry.value}")
        out(f"     {_details(entry)}")
    return EXIT_OK


def _details(entry: FlagEntry) -> str:
    evidence = ", ".join(f"#{seq}" for seq in entry.evidence) or "none"
    parts = [f"claimed {entry.claimed_at}", f"evidence {evidence}"]
    if entry.artifact is not None:
        parts.append(f"artifact {entry.artifact.path} (sha256 {entry.artifact.sha256[:12]}...)")
    if entry.replay is not None:
        parts.append(f"last replay {entry.replay}")
    if entry.note:
        parts.append(f"note: {entry.note}")
    return "; ".join(parts)


def _cmd_flag_confirm(args: argparse.Namespace) -> int:
    target = workspace(args)
    entry = find_flag(ledger(target.evidence_log().records()), args.flag)
    require_operator(
        f"Confirm that the platform accepted {entry.id} ({entry.challenge}): {entry.value}",
        entry.id,
    )
    updated = confirm_flag(target, entry.id, note=args.note, now=datetime.now(UTC))
    out(f"{updated.id} is now {updated.status}")
    return EXIT_OK


def _cmd_flag_reject(args: argparse.Namespace) -> int:
    target = workspace(args)
    entry = find_flag(ledger(target.evidence_log().records()), args.flag)
    require_operator(f"Reject {entry.id} ({entry.challenge}): {entry.value}", entry.id)
    updated = reject_flag(target, entry.id, reason=args.reason, now=datetime.now(UTC))
    out(f"{updated.id} is now {updated.status}")
    return EXIT_OK


def _cmd_flag_replay(args: argparse.Namespace) -> int:
    path = manifest_path(args)
    target = Workspace.for_manifest(path)
    plan = plan_replay(
        target, load_manifest(path), args.flag, record=args.record, now=datetime.now(UTC)
    )
    require_operator(_replay_prompt(target, plan), plan.entry.id)
    result = execute_replay(
        target, plan, runner=run_shell, timeout=args.timeout, now=datetime.now(UTC)
    )
    if result.outcome is ReplayOutcome.FOUND:
        out(f"replay found the flag: {result.entry.id} is now {result.entry.status}")
        return EXIT_OK
    misses = {
        ReplayOutcome.NOT_FOUND: "finished without printing the flag",
        ReplayOutcome.FAILED: f"failed (exit {result.exit_code})",
        ReplayOutcome.TIMED_OUT: f"timed out after {args.timeout:g}s",
    }
    out(f"replay {misses[result.outcome]}; {result.entry.id} stays {result.entry.status}")
    return EXIT_ERROR


def _replay_prompt(target: Workspace, plan: ReplayPlan) -> str:
    lines = plan.command.splitlines()
    shown = "\n".join(f"  {'$' if i == 0 else '>'} {line}" for i, line in enumerate(lines))
    warning = (
        ""
        if plan.names_target
        else "\nWarning: it names no in-scope target, so a flag in its output may not come "
        "from the target."
    )
    return (
        f"Replay {plan.entry.id} by running evidence record #{plan.record} again in "
        f"{target.root}.\nIt runs on THIS machine with your privileges (environment limited to "
        f"{', '.join(REPLAY_ENVIRONMENT)}); ctfwarden only checked that it names nothing out "
        f"of scope. Read all {len(lines)} line(s) before you confirm:\n{shown}{warning}"
    )


def _positive_seconds(text: str) -> float:
    value = float(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return value


def _add_flag_parsers(commands: Subcommands) -> None:
    flag = commands.add_parser("flag", help="list flags; confirm, reject or replay them")
    actions = flag.add_subparsers(metavar="<action>", required=True)
    listing = actions.add_parser("list", help="show every claimed flag and its proof")
    listing.set_defaults(handler=_cmd_flag_list)
    confirm = actions.add_parser("confirm", help="the platform accepted the flag (operator)")
    confirm.add_argument("flag", metavar="ID")
    confirm.add_argument("--note", default="")
    confirm.set_defaults(handler=_cmd_flag_confirm)
    reject = actions.add_parser("reject", help="the flag is wrong (operator)")
    reject.add_argument("flag", metavar="ID")
    reject.add_argument("--reason", required=True)
    reject.set_defaults(handler=_cmd_flag_reject)
    replay = actions.add_parser("replay", help="re-run the command that found the flag (operator)")
    replay.add_argument("flag", metavar="ID")
    replay.add_argument("--record", type=int, metavar="N", help="evidence record to re-run")
    replay.add_argument(
        "--timeout", type=_positive_seconds, default=DEFAULT_REPLAY_TIMEOUT_SECONDS, metavar="S"
    )
    replay.set_defaults(handler=_cmd_flag_replay)
    for action in (listing, confirm, reject, replay):
        add_manifest_option(action)


def register(commands: Subcommands) -> None:
    status = commands.add_parser("status", help="show the engagement brief and progress")
    add_manifest_option(status)
    status.set_defaults(handler=_cmd_status)
    evidence = commands.add_parser("evidence", help="check the evidence log")
    actions = evidence.add_subparsers(metavar="<action>", required=True)
    verify = actions.add_parser("verify", help="check the hash chain (and an optional anchor)")
    verify.add_argument("--anchor", metavar="HEAD", help="a head printed earlier by this command")
    add_manifest_option(verify)
    verify.set_defaults(handler=_cmd_verify)
    _add_flag_parsers(commands)
