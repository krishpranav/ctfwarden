"""Validation and display of free text that agents and operators put into the evidence log.

Text is trimmed and length-limited. Control characters are refused, and so is anything that is
invisible or renders as something it is not (format characters such as zero-width and bidi
controls, line and paragraph separators, non-ASCII spaces, surrogates, private-use and
unassigned code points, fillers and variation selectors), so a record cannot read differently
from what it contains. :func:`display_safe` shows the same characters as escapes when text that
was never validated (a logged command, say) reaches the operator's terminal.
"""

from __future__ import annotations

import functools
import unicodedata

from ctfwarden.errors import RecordError

_HIDDEN_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp", "Zs"})
"""Controls, format, surrogates, private use, unassigned, separators and non-ASCII spaces."""
_INVISIBLE_MARKS = frozenset("͏ᅟᅠ឴឵ㅤﾠ")
"""Combining grapheme joiner, Hangul and Khmer fillers: letters or marks that show nothing."""
_VARIATION_SELECTORS = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
_BREAKS_AND_TABS = frozenset("\n\t")


@functools.lru_cache(maxsize=4096)
def _is_hidden(character: str) -> bool:
    if character == " ":
        return False
    code = ord(character)
    return (
        unicodedata.category(character) in _HIDDEN_CATEGORIES
        or character in _INVISIBLE_MARKS
        or any(low <= code <= high for low, high in _VARIATION_SELECTORS)
    )


def has_hidden_characters(text: str) -> bool:
    """Whether ``text`` holds control or invisible characters other than line breaks and tabs."""
    return any(_is_hidden(character) for character in text if character not in _BREAKS_AND_TABS)


def display_safe(text: str) -> str:
    """``text`` with every control or invisible character shown as an escape (``\\x1b``).

    Line breaks and tabs are kept. Anything agent-controlled goes through this before it
    reaches the operator's terminal, so it cannot clear the screen, disguise a command or,
    being unencodable (a lone surrogate), crash the output.
    """
    return "".join(
        _escape(character)
        if character not in _BREAKS_AND_TABS and _is_hidden(character)
        else character
        for character in text
    )


def _escape(character: str) -> str:
    code = ord(character)
    if code <= 0xFF:
        return f"\\x{code:02x}"
    if code <= 0xFFFF:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def clean_text(
    value: object, field: str, *, max_chars: int, multiline: bool = False, required: bool = True
) -> str:
    """Return ``value`` trimmed, or raise :class:`RecordError` naming ``field``."""
    if not isinstance(value, str):
        raise RecordError(f"{field} must be text")
    text = value.strip()
    if required and not text:
        raise RecordError(f"{field} must not be empty")
    if len(text) > max_chars:
        raise RecordError(f"{field} is too long ({len(text)} characters, limit {max_chars})")
    allowed = _BREAKS_AND_TABS if multiline else frozenset()
    if any(_is_hidden(character) for character in text if character not in allowed):
        breaks = "" if multiline else " or line breaks"
        raise RecordError(f"{field} contains control or invisible characters{breaks}")
    return text
