"""Agent-controlled text must never reach the operator's terminal as live control sequences."""

import pytest

from ctfwarden.errors import RecordError
from ctfwarden.fields import clean_text, display_safe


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
