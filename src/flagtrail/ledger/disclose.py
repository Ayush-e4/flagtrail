"""Selective disclosure: prove one field of an entry without revealing the rest.

A v2 entry does not put its data in the hashed body. It puts a commitment:
every object member and array element is replaced by the SHA-256 digest of a
small *disclosure*, the canonical JSON of ``[salt, key, child]`` (objects) or
``[salt, child]`` (arrays), with a fresh 16-byte random salt. Children are
committed the same way, recursively::

    {"enabled": true, "value": "on"}  ->  {"_sd": ["<digest>", "<digest>"]}
    ["a", "b"]                        ->  {"_sdl": ["<digest>", "<digest>"]}

Handing someone the body plus a subset of the disclosures proves exactly those
members and nothing else: a hidden member is a digest of a salted value, which
can't be guessed. What does leak is the shape: how many members each revealed
object has, and how long each revealed array is.

The writer keeps the *salted tree*, the data with its salts, from which both
the commitment and any set of disclosures can be recomputed::

    {"_sd": [[salt, key, salted_child], ...]}   an object
    {"_sdl": [[salt, salted_child], ...]}       an array
    anything else                               a scalar, as is
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import itertools
import json
import os
from collections.abc import Callable, Sequence
from typing import Any

from .canonical import canonicalize
from .keys import b64decode_strict

SALT_BYTES = 16
OBJ, ARR = "_sd", "_sdl"


class _Any:
    def __repr__(self) -> str:
        return "ANY"


ANY: Any = _Any()  # in a reveal path, matches every key or index ("*" in parse_path)
# Ends a reveal path that opens a node but none of its members: the reader learns
# how many there are, and nothing about them.
NOTHING: Any = type("_Nothing", (), {"__repr__": lambda self: "NOTHING"})()
Path = tuple[Any, ...]  # one reveal pattern: keys or array indices (strings), or ANY


class DisclosureError(ValueError):
    pass


def digest(disclosure: bytes) -> str:
    return base64.b64encode(hashlib.sha256(disclosure).digest()).decode()


def salt(data: Any, rand: Callable[[int], bytes] = os.urandom) -> Any:
    """Data -> its salted tree, with a fresh salt for every member."""
    def s() -> str:
        return base64.b64encode(rand(SALT_BYTES)).decode()
    if isinstance(data, dict):
        return {OBJ: [[s(), k, salt(v, rand)] for k, v in data.items()]}
    if isinstance(data, (list, tuple)):
        return {ARR: [[s(), salt(v, rand)] for v in data]}
    return data


def plain(salted: Any) -> Any:
    """The salted tree -> the data it holds. Raises on anything that isn't one."""
    if isinstance(salted, list):
        raise DisclosureError("a salted tree holds arrays only inside _sdl")
    if isinstance(salted, dict):
        if OBJ in salted:
            return {m[1]: plain(m[2]) for m in salted[OBJ]}
        return [plain(m[1]) for m in salted[ARR]]
    return salted


def commit(salted: Any, reveal: Sequence[Path] | None = None,
           out: list[str] | None = None) -> Any:
    """The commitment of a salted tree. With ``out``, also collect the disclosures
    that reveal ``reveal`` (None reveals everything) and every member above them."""
    return _commit(salted, list(reveal) if reveal is not None else [], reveal is None, out)


def _commit(node: Any, pats: list[Path], full: bool, out: list[str] | None) -> Any:
    if isinstance(node, list):
        raise DisclosureError("a salted tree holds arrays only inside _sdl")
    if not isinstance(node, dict):
        return node
    if len(node) != 1 or not isinstance(node.get(OBJ, node.get(ARR)), list):
        raise DisclosureError("a salted object must be exactly {_sd: [...]} or {_sdl: [...]}")
    is_obj = OBJ in node
    digests = []
    seen: set[str] = set()
    for i, m in enumerate(node[OBJ] if is_obj else node[ARR]):
        if not isinstance(m, list) or len(m) != (3 if is_obj else 2) or not isinstance(m[0], str) \
                or (is_obj and not isinstance(m[1], str)):
            raise DisclosureError("malformed member in a salted tree")
        label = m[1] if is_obj else str(i)
        if is_obj and label in seen:
            raise DisclosureError(f"key {label!r} appears twice in one object")
        seen.add(label)
        rest = [p[1:] for p in pats if p and (p[0] is ANY or p[0] == label)]
        shown = full or bool(rest)
        child = _commit(m[-1], [r for r in rest if r], full or () in rest,
                        out if shown else None)
        d = canonicalize([m[0], m[1], child] if is_obj else [m[0], child])
        if shown and out is not None:
            out.append(d.decode())
        digests.append(digest(d))
    return {OBJ: sorted(digests)} if is_obj else {ARR: digests}


def parse_path(text: str) -> Path:
    """``state.flags.new_checkout.enabled`` (``*`` matches any key), or a JSON array of
    literal keys, for keys that contain dots or are themselves ``*``."""
    text = text.strip()
    if text.startswith("["):
        parts = json.loads(text)
        if not isinstance(parts, list) or not all(isinstance(p, str) for p in parts):
            raise ValueError("a JSON path must be an array of strings")
        return tuple(parts)
    if not text or any(not p for p in text.split(".")):
        raise ValueError(f"not a usable path: {text[:80]!r}")
    return tuple(ANY if p == "*" else p for p in text.split("."))


def open_view(committed: Any, disclosures: Any) -> tuple[Any, list[dict[str, Any]]]:
    """Verifier side: check ``disclosures`` against ``committed`` and rebuild what they
    reveal. Returns (view, redacted), where redacted lists each place members were
    withheld. An array with hidden elements comes back as an object keyed by index.
    Raises DisclosureError on anything that doesn't fit exactly."""
    if not isinstance(disclosures, list):
        raise DisclosureError("disclosures must be a list")
    table: dict[str, list[Any]] = {}
    for d in disclosures:
        if not isinstance(d, str):
            raise DisclosureError("each disclosure must be a string")
        try:
            parsed = json.loads(d)
            canonical = canonicalize(parsed)
        except (ValueError, TypeError, RecursionError) as exc:
            raise DisclosureError(f"disclosure is not valid JSON: {exc}") from None
        if canonical != d.encode():
            raise DisclosureError("disclosure is not in canonical form")
        if not isinstance(parsed, list) or len(parsed) not in (2, 3) or not _salt_ok(parsed[0]) \
                or (len(parsed) == 3 and not isinstance(parsed[1], str)):
            raise DisclosureError("disclosure must be [salt, key, value] or [salt, value]")
        dg = digest(canonical)
        if dg in table:
            raise DisclosureError("the same disclosure is given twice")
        table[dg] = parsed
    used: set[str] = set()
    redacted: list[dict[str, Any]] = []
    view = _open(committed, [], table, used, redacted)
    if len(used) != len(table):
        raise DisclosureError("a disclosure does not belong to this entry")
    return view, redacted


def _salt_ok(value: Any) -> bool:
    try:
        return isinstance(value, str) and len(b64decode_strict(value)) == SALT_BYTES
    except (binascii.Error, ValueError):
        return False


def _open(node: Any, path: list[Any], table: dict[str, list[Any]], used: set[str],
          redacted: list[dict[str, Any]]) -> Any:
    if isinstance(node, list):
        raise DisclosureError("a v2 entry holds arrays only as {_sdl: [...]}")
    if not isinstance(node, dict):
        return node
    if len(node) != 1 or not isinstance(node.get(OBJ, node.get(ARR)), list):
        raise DisclosureError("a v2 entry holds objects only as {_sd: [...]} or {_sdl: [...]}")
    is_obj = OBJ in node
    digests = node[OBJ] if is_obj else node[ARR]
    for dg in digests:
        if not isinstance(dg, str) or len(_b64(dg)) != 32:
            raise DisclosureError("a commitment digest must be base64 of 32 bytes")
    if is_obj and any(a >= b for a, b in itertools.pairwise(digests)):
        raise DisclosureError("object digests must be sorted and unique")
    out: dict[str, Any] = {}
    hidden = 0
    for i, dg in enumerate(digests):
        d = table.get(dg)
        if d is None:
            hidden += 1
            continue
        if dg in used or len(d) != (3 if is_obj else 2):
            raise DisclosureError("a disclosure does not fit where it is committed")
        used.add(dg)
        label = d[1] if is_obj else str(i)
        if label in out:
            raise DisclosureError(f"key {label!r} is disclosed twice")
        out[label] = _open(d[-1], [*path, d[1] if is_obj else i], table, used, redacted)
    if hidden:
        redacted.append({"path": path, "hidden": hidden})
    if is_obj:
        return out
    return [out[str(i)] for i in range(len(digests))] if not hidden else out


def _b64(value: str) -> bytes:
    try:
        return b64decode_strict(value)
    except (binascii.Error, ValueError):
        return b""
