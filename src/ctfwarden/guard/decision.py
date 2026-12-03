"""Pure guard decision: may this tool call run under this engagement policy right now?"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import Enum, auto

from ctfwarden.guard import messages
from ctfwarden.guard.model import ALLOW, Decision, GuardPolicy, ToolCall, ToolKind
from ctfwarden.scope import ReferenceKind, TargetReference, extract_references
from ctfwarden.scope.targets import is_local_hostname


class Standing(Enum):
    LOCAL = auto()
    """The sandbox itself: loopback, unspecified, or an address the sandbox owns."""
    TARGET = auto()
    """Declared in scope."""
    OUTSIDE = auto()
    """Neither local nor in scope."""


def evaluate(call: ToolCall, policy: GuardPolicy, *, now: datetime) -> Decision:
    """Check order: kill switch, expiry, out-of-scope references, then coach-mode contact."""
    if call.kind is ToolKind.OTHER:
        return ALLOW
    if policy.kill_reason is not None:
        return Decision.deny(messages.kill_switch(policy.kill_reason))
    if policy.expires_at is not None and now >= policy.expires_at:
        return Decision.deny(messages.expired(policy.expires_at))
    references = extract_references(call.text, extra_tlds=policy.scope.host_tlds)
    standings = tuple((reference, standing(reference, policy)) for reference in references)
    outside = [reference for reference, where in standings if where is Standing.OUTSIDE]
    if outside:
        return Decision.deny(messages.out_of_scope(outside, policy.scope))
    targets = [reference for reference, where in standings if where is Standing.TARGET]
    if policy.mode == "coach" and targets:
        return Decision.deny(messages.coach_mode(targets))
    return ALLOW


def names_target(text: str, policy: GuardPolicy) -> bool:
    """Whether ``text`` refers to at least one declared in-scope target."""
    references = extract_references(text, extra_tlds=policy.scope.host_tlds)
    return any(standing(reference, policy) is Standing.TARGET for reference in references)


def standing(reference: TargetReference, policy: GuardPolicy) -> Standing:
    scope = policy.scope
    if reference.kind is ReferenceKind.HOST:
        if is_local_hostname(reference.value):
            return Standing.LOCAL
        return _target_if(scope.allows_host(reference.value, reference.port))
    if reference.kind is ReferenceKind.NETWORK:
        network = ipaddress.ip_network(reference.value)
        if network.is_loopback:
            return Standing.LOCAL
        return _target_if(scope.allows_network(network))
    address = ipaddress.ip_address(reference.value)
    if scope.allows_address(address, reference.port):
        return Standing.TARGET  # checked first: a "local" address never hides a target
    if address.is_loopback or address.is_unspecified or address in policy.local_addresses:
        return Standing.LOCAL
    return Standing.OUTSIDE


def _target_if(in_scope: bool) -> Standing:
    return Standing.TARGET if in_scope else Standing.OUTSIDE
