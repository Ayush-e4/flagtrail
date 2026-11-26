"""What both receipt verifiers can evaluate exactly alike, checked before evaluating.

Python and JavaScript disagree at the edges: Unicode digits and spaces, astral
characters, numbers too big for a double, regular expression dialects. A receipt
refuses those cases up front, in both verifiers, with the same words, rather than
risk two verifiers giving two answers. js/src/portable.ts mirrors this file.
"""

from __future__ import annotations

import json
import re
from typing import Any

MAX_INT = 2**53 - 1
_INT = re.compile(r"-?[0-9]+")
_QUANT = re.compile(r"\{[0-9]{1,3}(,[0-9]{0,3})?\}")
_ESCAPES = set("dDwWsSbB.^$*+?()[]{}|\\/-")
_WORDY = re.compile(r"\\[wWbB]")
_SPACES = set("\x85\xa0     　") | {chr(c) for c in range(0x2000, 0x200B)}


class Unsupported(Exception):
    """This can't be evaluated alike everywhere; the message says why."""


def text_ok(s: str) -> bool:
    """No control characters, nothing outside the Basic Multilingual Plane, no
    non-ASCII digits or spaces, and no number too big for a double."""
    for ch in s:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o <= 0x9F or 0xD800 <= o <= 0xDFFF or o > 0xFFFF:
            return False
        if o > 0x7F and (ch in _SPACES or ch.isdecimal()):
            return False
    return not (_INT.fullmatch(s) and abs(int(s)) > MAX_INT)


def regex_ok(p: str) -> bool:
    """A pattern that means the same to Python's re and JavaScript's RegExp."""
    if not all(0x20 <= ord(c) <= 0x7E for c in p):
        return False
    i, in_class, prev = 0, False, ""  # prev: what the last token was ("q" = quantifier)
    while i < len(p):
        c = p[i]
        if c == "\\":
            if i + 1 >= len(p) or p[i + 1] not in _ESCAPES:
                return False
            i, prev = i + 2, "atom"
            continue
        if in_class:
            if c == "[" or p[i:i + 2] in ("&&", "--", "||", "~~"):
                return False
            in_class = c != "]"
            i += 1
            continue
        if c == "[":
            start = i + 2 if p[i + 1:i + 2] == "^" else i + 1
            if p[start:start + 1] == "]":
                return False  # "[]" and "[^]" mean different things in the two
            in_class, i, prev = True, start, "atom"
            continue
        if c == "(" and p[i + 1:i + 2] == "?" and p[i + 2:i + 3] not in (":", "=", "!"):
            return False
        if c == "{":
            m = _QUANT.match(p, i)
            if not m or prev not in ("atom", ")"):
                return False
            i, prev = m.end(), "q"
            continue
        if c in "*+?":
            if prev == "q" and c != "?":
                return False  # possessive quantifiers exist only in Python
            prev = "lazy" if prev == "q" else ("q" if prev in ("atom", ")") else c)
            i += 1
            continue
        prev = ")" if c == ")" else ("open" if c in "(|" else "atom")
        i += 1
    return not in_class


def wordy(p: str) -> bool:
    """Uses \\w or \\b, which see non-ASCII letters differently in the two."""
    return bool(_WORDY.search(p))


def float_ok(s: Any) -> float | None:
    try:
        return float(s)
    except (TypeError, ValueError):
        return None


def check_condition(op: str, value: Any, identity_ascii: bool) -> None:
    """Raise Unsupported for a condition value one verifier would read differently."""
    if op in ("PERCENTAGE_SPLIT", "IN") and value is None:
        raise Unsupported("a condition with no value")
    items = value if isinstance(value, list) else [value]
    if op == "IN" and isinstance(value, str) and value.startswith("["):
        if "NaN" in value or "Infinity" in value:
            raise Unsupported("an IN list a receipt can't read the same way everywhere")
        try:
            parsed = json.loads(value)
        except ValueError:
            parsed = None  # read as a comma-separated list, as Flagsmith does
        if isinstance(parsed, list):
            items = [value, *parsed]
    for v in items:
        if op == "IN" and not isinstance(v, str):
            raise Unsupported("an IN list with items that aren't strings")
        if isinstance(v, str) and not text_ok(v):
            raise Unsupported("a condition value with characters a receipt can't evaluate")
    if op == "MODULO" and isinstance(value, str) and value.count("|") == 1:
        divisor = float_ok(value.split("|")[0])
        if divisor == 0 and float_ok(value.split("|")[1]) is not None:
            raise Unsupported("a MODULO condition divides by zero")
    if op == "REGEX":
        pattern = str(value)
        if not regex_ok(pattern) or (wordy(pattern) and not identity_ascii):
            raise Unsupported("a regular expression a receipt can't evaluate the same way "
                              "everywhere")
        try:
            re.compile(pattern)
        except re.error as exc:
            raise Unsupported("an invalid regular expression") from exc
