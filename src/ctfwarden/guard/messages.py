"""Deny reasons. The model reads them, so each says what happened and what to do instead."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from ctfwarden.scope import Scope, TargetReference

PREFIX = "ctfwarden: blocked: "
MAX_LISTED = 5


def _listing(items: Sequence[str]) -> str:
    shown = ", ".join(items[:MAX_LISTED])
    hidden = len(items) - MAX_LISTED
    return f"{shown} and {hidden} more" if hidden > 0 else shown


def describe(reference: TargetReference) -> str:
    if reference.port is None:
        return reference.value
    host = f"[{reference.value}]" if ":" in reference.value else reference.value
    return f"{host}:{reference.port}"


def out_of_scope(references: Sequence[TargetReference], scope: Scope) -> str:
    names = [describe(reference) for reference in references]
    verb = "is" if len(names) == 1 else "are"
    return (
        f"{PREFIX}{_listing(names)} {verb} outside the engagement scope. "
        f"In scope: {_listing([str(target) for target in scope.targets])}. "
        "Do not retry it in another form. If it only appears as text (an email address or a "
        "version string), write that text with the file-editing tool instead of the shell. "
        "If you need it (a code host, a package index, or a target that belongs in scope), "
        "stop and ask the user."
    )


def coach_mode(references: Sequence[TargetReference]) -> str:
    names = _listing([describe(reference) for reference in references])
    return (
        f"{PREFIX}the engagement is in coach mode, so the agent must not interact with "
        f"targets ({names}). Explain the next step and the exact command, and let the user "
        "run it."
    )


def kill_switch(reason: str) -> str:
    return (
        f"{PREFIX}the kill switch is engaged ({reason}). All target activity is stopped until "
        "the user runs `ctfw resume`; do not work around it."
    )


def expired(expires_at: datetime) -> str:
    return (
        f"{PREFIX}the engagement expired at {expires_at.isoformat()}. Stop and tell the user; "
        "continuing requires a renewed authorization in engagement.toml."
    )


def bad_payload(detail: str) -> str:
    return (
        f"{PREFIX}the hook payload was not understood ({detail}). Ask the user to check the "
        "ctfwarden hook setup."
    )


def evidence_unavailable(error: Exception) -> str:
    return (
        f"{PREFIX}this call could not be recorded in the evidence log ({error}). Nothing runs "
        "unrecorded during an engagement. Stop and ask the user to run `ctfw evidence verify`."
    )


def engagement_unavailable(error: Exception) -> str:
    return (
        f"{PREFIX}the engagement could not be loaded: {error} Ask the user to run `ctfw validate`."
    )


def guard_failed(error: Exception) -> str:
    return (
        f"{PREFIX}the guard failed ({type(error).__name__}: {error}). Ask the user to run "
        "`ctfw validate` and report the problem."
    )
