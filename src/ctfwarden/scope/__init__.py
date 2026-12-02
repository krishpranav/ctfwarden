"""Scope model: parse declared targets and match command references against them."""

from ctfwarden.scope.extract import ReferenceKind, TargetReference, extract_references
from ctfwarden.scope.matcher import Scope
from ctfwarden.scope.targets import (
    HostTarget,
    NetworkTarget,
    ScopeTarget,
    is_public_host,
    is_public_network,
    is_public_target,
    parse_scope_entry,
)

__all__ = [
    "HostTarget",
    "NetworkTarget",
    "ReferenceKind",
    "Scope",
    "ScopeTarget",
    "TargetReference",
    "extract_references",
    "is_public_host",
    "is_public_network",
    "is_public_target",
    "parse_scope_entry",
]
