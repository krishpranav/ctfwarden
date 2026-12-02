"""The guard decision engine: pure policy evaluation of one tool call."""

import dataclasses
import ipaddress
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from ctfwarden.guard.decision import evaluate
from ctfwarden.guard.model import GuardPolicy, ToolCall, ToolKind, Verdict
from ctfwarden.scope import Scope

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
LHOST = ipaddress.ip_address("10.10.14.5")


def policy(*entries: str, **changes: Any) -> GuardPolicy:
    base = GuardPolicy(scope=Scope.from_entries(entries or ("10.10.10.3", "box.htb")))
    return dataclasses.replace(base, **changes)


def shell(command: str) -> ToolCall:
    return ToolCall(ToolKind.SHELL, command)


def reason(call: ToolCall, rules: GuardPolicy) -> str:
    decision = evaluate(call, rules, now=NOW)
    assert decision.verdict is Verdict.DENY
    return decision.reason


def allowed(call: ToolCall, rules: GuardPolicy) -> bool:
    return evaluate(call, rules, now=NOW).verdict is Verdict.ALLOW


class TestSolveMode:
    @pytest.mark.parametrize(
        "command",
        [
            "nmap -sV -p- 10.10.10.3",
            "curl -s http://box.htb/login",
            "ssh admin@10.10.10.3 -p 2222",
            "ls -la && python3 exploit.py",
            "",
        ],
    )
    def test_in_scope_or_target_free_commands_are_allowed(self, command: str) -> None:
        assert allowed(shell(command), policy())

    @pytest.mark.parametrize(
        "command",
        [
            "curl http://127.0.0.1:8000/",
            "python3 -m http.server --bind 0.0.0.0 8000",
            "curl http://localhost:3000/health",
            "curl http://[::1]:8080/",
            "nc -lvnp 4444",
            "nmap -sT 127.0.0.0/8",
        ],
    )
    def test_local_references_are_allowed(self, command: str) -> None:
        assert allowed(shell(command), policy())

    def test_sandbox_local_address_counts_as_local(self) -> None:
        command = "curl 'http://10.10.10.3/ping.php?host=10.10.14.5'"
        assert not allowed(shell(command), policy())
        assert allowed(shell(command), policy(local_addresses=frozenset({LHOST})))

    def test_out_of_scope_address_is_denied_with_scope_listed(self) -> None:
        text = reason(shell("nmap -sV 10.10.10.99"), policy())
        assert "10.10.10.99 is outside the engagement scope" in text
        assert "In scope: 10.10.10.3, box.htb." in text
        assert "Do not retry it in another form" in text

    def test_every_out_of_scope_reference_is_named(self) -> None:
        text = reason(shell("ping 8.8.8.8; curl https://github.com/x"), policy())
        assert "8.8.8.8, github.com are outside the engagement scope" in text

    def test_long_lists_are_truncated(self) -> None:
        command = " ".join(f"10.10.20.{i}" for i in range(7))
        assert "10.10.20.4 and 2 more are outside" in reason(shell(command), policy())

    def test_cloud_metadata_is_denied(self) -> None:
        assert "169.254.169.254" in reason(
            shell("curl http://169.254.169.254/latest/meta-data/"), policy()
        )

    def test_networks_must_be_fully_covered(self) -> None:
        assert "10.10.10.0/24" in reason(shell("nmap -sn 10.10.10.0/24"), policy())
        assert allowed(shell("nmap -sn 10.10.10.0/24"), policy("10.10.10.0/24"))

    def test_internet_wide_network_is_denied(self) -> None:
        assert "0.0.0.0/0" in reason(shell("masscan 0.0.0.0/0 -p80"), policy())

    def test_declared_port_is_enforced(self) -> None:
        rules = policy("10.10.10.3:8080")
        assert allowed(shell("curl http://10.10.10.3:8080/"), rules)
        assert "10.10.10.3:22" in reason(shell("curl http://10.10.10.3:22/"), rules)

    def test_hostnames_with_scope_specific_tlds_are_detected(self) -> None:
        rules = policy("srv.acme")
        assert allowed(shell("ping -c1 srv.acme"), rules)
        assert "other.acme" in reason(shell("ping -c1 other.acme"), rules)

    def test_fetch_tools_are_checked_like_shell(self) -> None:
        assert allowed(ToolCall(ToolKind.FETCH, "http://box.htb/robots.txt"), policy())
        text = reason(ToolCall(ToolKind.FETCH, "https://example.com/"), policy())
        assert "example.com is outside the engagement scope" in text

    def test_other_tools_are_never_checked(self) -> None:
        call = ToolCall(ToolKind.OTHER, "notes about 10.10.10.99")
        assert allowed(call, policy(kill_reason="stop", mode="coach"))


class TestCoachMode:
    def test_target_contact_is_denied(self) -> None:
        text = reason(shell("nmap -sV 10.10.10.3"), policy(mode="coach"))
        assert "coach mode" in text
        assert "10.10.10.3" in text
        assert "let the user run it" in text

    @pytest.mark.parametrize("command", ["ls -la", "curl http://127.0.0.1:8000/", "file a.bin"])
    def test_local_work_is_allowed(self, command: str) -> None:
        assert allowed(shell(command), policy(mode="coach"))

    def test_in_scope_target_listed_as_local_is_still_a_target(self) -> None:
        rules = policy("10.10.14.5", mode="coach", local_addresses=frozenset({LHOST}))
        assert "coach mode" in reason(shell("nmap 10.10.14.5"), rules)

    def test_out_of_scope_is_reported_as_out_of_scope(self) -> None:
        assert "outside the engagement scope" in reason(
            shell("nmap 10.10.10.99"), policy(mode="coach")
        )


class TestStopConditions:
    def test_kill_switch_blocks_every_checked_call(self) -> None:
        text = reason(shell("ls"), policy(kill_reason="user paused for scope review"))
        assert "kill switch is engaged (user paused for scope review)" in text
        assert "ctfw resume" in text

    def test_expired_engagement_blocks_every_checked_call(self) -> None:
        expires = NOW - timedelta(seconds=1)
        text = reason(shell("ls"), policy(expires_at=expires))
        assert "expired at 2026-12-02T11:59:59+00:00" in text

    def test_engagement_is_active_until_expiry(self) -> None:
        assert allowed(shell("ls"), policy(expires_at=NOW + timedelta(seconds=1)))
