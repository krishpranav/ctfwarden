"""Hook entry point: payload in, client-shaped decision out. Never raises.

A crash must not become an allow: Claude Code treats exit 1 as a non-blocking error and Gemini
CLI treats non-JSON output as allow. Every failure is therefore rendered as a denial.

Inside an engagement every shell or fetch decision is appended to the evidence log as a
``guard.decision`` record; an allow that cannot be recorded becomes a deny.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TextIO

from ctfwarden.errors import CtfwardenError, HookPayloadError
from ctfwarden.guard import messages
from ctfwarden.guard.clients import ClientSpec
from ctfwarden.guard.decision import evaluate
from ctfwarden.guard.log import decision_data
from ctfwarden.guard.model import (
    ALLOW,
    DECISION_KIND,
    Decision,
    GuardPolicy,
    ToolCall,
    ToolKind,
    Verdict,
)
from ctfwarden.manifest import MANIFEST_ENV_VAR, load_manifest, resolve_manifest_path
from ctfwarden.workspace import Workspace

MAX_PAYLOAD_CHARS = 1024 * 1024


@dataclass(frozen=True, slots=True)
class HookResponse:
    stdout: str
    exit_code: int = 0


@dataclass(frozen=True, slots=True)
class GuardEnvironment:
    manifest: Path | None
    environ: Mapping[str, str]
    cwd: Path
    now: datetime


def guard_stream(
    client: ClientSpec,
    stream: TextIO,
    *,
    manifest: Path | None,
    environ: Mapping[str, str],
    cwd: Path,
    now: datetime,
) -> HookResponse:
    """Read one payload from ``stream`` (the hook's stdin) and decide."""
    try:
        raw = stream.read(MAX_PAYLOAD_CHARS + 1)
    except (OSError, ValueError) as error:  # UnicodeDecodeError is a ValueError
        reason = messages.bad_payload(f"stdin is unreadable: {error}")
        return HookResponse(client.render(Decision.deny(reason)))
    return run_guard(client, raw, manifest=manifest, environ=environ, cwd=cwd, now=now)


def run_guard(
    client: ClientSpec,
    raw_payload: str,
    *,
    manifest: Path | None,
    environ: Mapping[str, str],
    cwd: Path,
    now: datetime,
) -> HookResponse:
    env = GuardEnvironment(manifest=manifest, environ=environ, cwd=cwd, now=now)
    return HookResponse(client.render(_decide_safely(client, raw_payload, env)))


def _decide_safely(client: ClientSpec, raw_payload: str, env: GuardEnvironment) -> Decision:
    try:
        call = client.parse(_load_payload(raw_payload))
    except HookPayloadError as error:
        return Decision.deny(messages.bad_payload(str(error)))
    if call.kind is ToolKind.OTHER:
        return ALLOW
    try:
        return _decide(client, call, _project_dir(client, env), env)
    except CtfwardenError as error:
        return Decision.deny(messages.engagement_unavailable(error))
    except Exception as error:  # fail closed on bugs too; see module docstring
        return Decision.deny(messages.guard_failed(error))


def _load_payload(raw_payload: str) -> object:
    if len(raw_payload) > MAX_PAYLOAD_CHARS:
        raise HookPayloadError(f"payload too large (limit {MAX_PAYLOAD_CHARS} characters)")
    try:
        return json.loads(raw_payload)
    except (ValueError, RecursionError) as error:
        raise HookPayloadError(f"payload is not valid JSON: {error}") from error


def _project_dir(client: ClientSpec, env: GuardEnvironment) -> Path:
    """Where manifest discovery starts: the client's project dir, else the hook's own cwd."""
    for name in client.project_dir_vars:
        value = env.environ.get(name)
        if value:
            return Path(value)
    return env.cwd


def _decide(
    client: ClientSpec, call: ToolCall, project_dir: Path, env: GuardEnvironment
) -> Decision:
    path = resolve_manifest_path(env.manifest, cwd=project_dir, environ=env.environ)
    is_explicit = env.manifest is not None or bool(env.environ.get(MANIFEST_ENV_VAR))
    if not is_explicit and not os.path.lexists(path):
        return ALLOW  # not an engagement workspace: the guard is inactive here
    manifest = load_manifest(path)
    workspace = Workspace.for_manifest(path)
    policy = GuardPolicy.from_manifest(
        manifest,
        kill_reason=workspace.kill_switch_reason(),
        local_addresses=workspace.local_addresses(),
    )
    decision = evaluate(call, policy, now=env.now)
    return _recorded(decision, client, call, workspace, env.now)


def _recorded(
    decision: Decision, client: ClientSpec, call: ToolCall, workspace: Workspace, now: datetime
) -> Decision:
    try:
        workspace.record(DECISION_KIND, decision_data(client.name, call, decision), now=now)
    except CtfwardenError as error:
        if decision.verdict is Verdict.DENY:
            return decision  # still a deny; its own reason is the more useful one
        return Decision.deny(messages.evidence_unavailable(error))
    return decision
