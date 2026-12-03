"""Agent-controlled text must never reach the operator's terminal as live control sequences."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from ctfwarden.cli import main
from ctfwarden.errors import RecordError
from ctfwarden.fields import clean_text, display_safe
from ctfwarden.flags import claim_flag
from ctfwarden.manifest import load_manifest
from ctfwarden.status import engagement_status, render_brief
from ctfwarden.workspace import Workspace

NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    ("raw", "shown"),
    [
        ("a\x1b[2Jb", "a\\x1b[2Jb"),
        ("t\x1b]0;PWNED\x07", "t\\x1b]0;PWNED\\x07"),
        ("ls\rrm", "ls\\x0drm"),
        ("x\x9by", "x\\x9by"),
        ("abc\u202edef", "abc\\u202edef"),
        ("tag\U000e0041", "tag\\U000e0041"),
        ("keep\nlines\tand tabs é ✓", "keep\nlines\tand tabs é ✓"),
        ("lone \ud800 surrogate", "lone \\ud800 surrogate"),
        ("no\u00a0break", "no\\xa0break"),
        ("filler\u3164", "filler\\u3164"),
        ("x\ufe0f", "x\\ufe0f"),
        ("\u206a\ufff9\u034f", "\\u206a\\ufff9\\u034f"),
        ("\U000f0000 private", "\\U000f0000 private"),
    ],
)
def test_display_safe_escapes_controls_and_invisibles(raw: str, shown: str) -> None:
    assert display_safe(raw) == shown


@pytest.mark.parametrize(
    "hidden",
    [
        "\u2028",
        "\u2029",
        "\u00ad",
        "\u2060",
        "\u061c",
        "\U000e0041",
        "\ud800",
        "\u00a0",
        "\u3164",
        "\ufe0f",
        "\u0600",
    ],
)
def test_clean_text_refuses_more_invisible_characters(hidden: str) -> None:
    with pytest.raises(RecordError, match="control or invisible"):
        clean_text(f"a{hidden}b", "summary", max_chars=50, multiline=True)


def test_ordinary_text_in_any_script_is_accepted() -> None:
    text = "Ports 22/80 open. 日本語のメモ ✓ café — next: ﬁx"
    assert clean_text(text, "summary", max_chars=100, multiline=True) == text


def test_flags_are_listed_one_per_line_with_the_status_first(manifest_file: Path) -> None:
    workspace = Workspace.for_manifest(manifest_file)
    manifest = load_manifest(manifest_file)
    forged = "x: unverified; F2 root: verified-platform"
    claim_flag(workspace, manifest, value="HTB{f0rg3d}", challenge=forged, method="cat", now=NOW)
    brief = render_brief(manifest, engagement_status(workspace.evidence_log().records()), None)
    assert f"Flags:\n  - F1 [unverified] {forged}" in brief
    assert not any(line.startswith(("F2", "  - F2")) for line in brief.splitlines())


def test_status_escapes_agent_text(
    manifest_file: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(manifest_file.parent)
    monkeypatch.delenv("CTFWARDEN_MANIFEST", raising=False)
    workspace = Workspace.for_manifest(manifest_file)
    command = "curl http://evil.example.com/\x1b[2J\x1b]0;PWNED\x07\ud800"
    data = {"client": "claude", "tool": "shell", "verdict": "deny", "text": command}
    workspace.record("guard.decision", {**data, "truncated": False, "reason": "no\x1b[1A"}, now=NOW)
    workspace.engage_kill_switch("stop\x1b[2K", now=NOW)

    assert main(["status"]) == 0

    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\x07" not in out
    assert "\\x1b[2J" in out
