"""Canonical JSON encoding (RFC 8785, JSON Canonicalization Scheme).

Every entry is hashed over its canonical form. Any implementation, in any
language, that follows RFC 8785 produces byte-identical output for the same
value, so a third party can recompute every hash in the log.
"""

from __future__ import annotations

import json
import math
from decimal import Decimal
from typing import Any

# I-JSON (RFC 7493) safe integer range. Larger integers lose precision in
# JavaScript and many other JSON parsers, which would make hashes disagree.
MAX_SAFE_INT = 2**53 - 1


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of ``value``."""
    return _encode(value).encode("utf-8")


def _encode(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) <= MAX_SAFE_INT:
            return str(value)
        # A larger integer is allowed only if it is already the canonical text
        # of a double, so every JSON parser reads back the same number.
        if abs(value) < 2**1024 and _encode_number(float(value)) == str(value):
            return str(value)
        raise ValueError(f"integer {value} cannot be represented exactly in JSON")
    if isinstance(value, float):
        return _encode_number(value)
    if isinstance(value, str):
        return _encode_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_encode(v) for v in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise TypeError(f"object keys must be strings, got {type(key).__name__}")
        # RFC 8785 3.2.3: sort by UTF-16 code units, not by code points.
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_encode_string(k) + ":" + _encode(value[k]) for k in keys) + "}"
    raise TypeError(f"cannot canonicalize value of type {type(value).__name__}")


def _encode_string(s: str) -> str:
    # json.dumps with ensure_ascii=False matches RFC 8785 string rules:
    # only '"', '\\' and control characters are escaped, using the short
    # forms \b \t \n \f \r where they exist and lowercase \u00xx otherwise.
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogates
        raise ValueError("string is not valid Unicode") from exc
    return json.dumps(s, ensure_ascii=False)


def _encode_number(x: float) -> str:
    """Serialize a float exactly like ECMAScript Number.prototype.toString."""
    if math.isnan(x) or math.isinf(x):
        raise ValueError("NaN and Infinity are not valid JSON")
    if x == 0:
        return "0"  # also covers -0.0
    sign = "-" if x < 0 else ""
    # repr() gives the shortest digit string that round-trips, as JS does.
    parsed = Decimal(repr(abs(x))).as_tuple()
    assert isinstance(parsed.exponent, int)  # finite, checked above
    all_digits = "".join(map(str, parsed.digits))
    digits = all_digits.rstrip("0") or "0"
    exponent = parsed.exponent + len(all_digits) - len(digits)
    k = len(digits)
    n = exponent + k  # value = 0.digits * 10**n
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        exp = ("+" if e >= 0 else "-") + str(abs(e))
        out = digits + "e" + exp if k == 1 else digits[0] + "." + digits[1:] + "e" + exp
    return sign + out
