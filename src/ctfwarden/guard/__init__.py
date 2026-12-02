"""Guard: decide whether an agent tool call stays within the engagement (layer L3).

Client hooks are advisory early-deny; the sandbox gateway is the enforcement boundary.
"""

from ctfwarden.guard.clients import CLIENTS, ClientSpec
from ctfwarden.guard.decision import evaluate
from ctfwarden.guard.model import ALLOW, Decision, GuardPolicy, ToolCall, ToolKind, Verdict
from ctfwarden.guard.run import HookResponse, guard_stream, run_guard

__all__ = [
    "ALLOW",
    "CLIENTS",
    "ClientSpec",
    "Decision",
    "GuardPolicy",
    "HookResponse",
    "ToolCall",
    "ToolKind",
    "Verdict",
    "evaluate",
    "guard_stream",
    "run_guard",
]
