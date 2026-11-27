"""Checking a blast radius (see blast.py): pure, offline, and fail closed.

A blast radius answers, from signed entries alone, what a stated population was
served for one flag over a window, and for how long: "1,204 customers got the
broken checkout for 14 minutes". It is a receipt for many identities at once:
one attestation of the flag, opened as a receipt opens it, and a VRF proof per
identity, so no identity's own override can be withheld. Each identity is
evaluated at each snapshot as Flagsmith does (receipt_verify.py).

The population (identifiers, traits) is stated by whoever made it, and the
result says so. The answer is counts: which identity got what is in the bundle,
not in the result.
"""

from __future__ import annotations

import calendar
import json
from datetime import datetime, timezone
from typing import Any

from .attest_verify import SNAPSHOT, _q, open_attestation
from .attest_verify import _bind as _bind_window
from .ledger import ProofError, canonicalize
from .receipt_verify import COUNTED, _identity, _served

FORMAT = "flagtrail-blast-v1"
MAX_IDENTITIES = 2000
MAX_PROBLEMS = 50


def micros(at: str) -> int:
    """A trail time as microseconds since the epoch (exact, in both verifiers)."""
    t = datetime.strptime(at, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    return calendar.timegm(t.utctimetuple()) * 1_000_000 + t.microsecond  # no float rounding


def _key(served: dict[str, Any] | None) -> str | None:
    return None if served is None else canonicalize(
        {"enabled": served["enabled"], "value": served["value"]}).decode()


def _js(s: str) -> bytes:
    return s.encode("utf-16-be")


def verify_blast(bundle: Any, *verifiers: Any, expect: dict[str, Any] | None = None
                 ) -> dict[str, Any]:
    """The blast radius, or ProofError (and only ProofError).

    ``expect`` may hold ``flag``, ``environment``, ``from`` and ``to``."""
    try:
        result = _verify(bundle, verifiers)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
        raise ProofError(f"malformed blast radius: {exc}") from exc
    if expect:
        _bind_window(result, expect)
    return result


def _people(b: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    pop = b["population"]
    people = pop.get("identities") if isinstance(pop, dict) else None
    source = pop.get("source") if isinstance(pop, dict) else None
    if not isinstance(source, str) or not isinstance(people, list) \
            or not 1 <= len(people) <= MAX_IDENTITIES:
        raise ProofError(f"a blast radius states a source and 1 to {MAX_IDENTITIES} identities")
    out = [_identity({"identity": p}) for p in people]
    if len({p["identifier"] for p in out}) != len(out):
        raise ProofError("an identity is listed twice")
    return source, out


def _verify(b: Any, verifiers: tuple[Any, ...]) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail blast radius")
    source, people = _people(b)
    proofs = b.get("index_proofs")
    if not isinstance(proofs, dict):
        raise ProofError("a blast radius needs index proofs")
    att, entries = open_attestation(b["attestation"], verifiers, COUNTED)
    flag, env, window = att["flag"], att["environment"], att["window"]
    snaps = [e for e in entries if e["kind"] == SNAPSHOT and isinstance(e["data"], dict)
             and type(e["data"].get("environment_id")) is type(env["id"])
             and e["data"].get("environment_id") == env["id"]]
    end = window["to"] if window["to"] is not None else att["covers"]["to"]
    spans = []  # (snapshot, from, to): when each snapshot was what users got, in the window
    for i, e in enumerate(snaps):
        nxt = snaps[i + 1]["at"] if i + 1 < len(snaps) else None
        if e["at"] > end or (nxt is not None and nxt <= window["from"]):
            continue
        lo, hi = max(e["at"], window["from"]), min(nxt, end) if nxt is not None else end
        spans.append((i, lo, max(lo, hi)))
    problems = list(att["problems"])
    found: list[str] = []
    read: set[str] = set()
    rows: list[list[str | None]] = []  # per identity: the outcome in each span
    for p in people:
        mine: list[str] = []
        got = [_served(snaps[i], flag, p, env, proofs.get(p["identifier"]), mine, read)
               for i, _, _ in spans]
        rows.append([_key(g) for g in got])
        who = f"identity {_q(p['identifier'])}"
        found += [m.replace("this identity", who) if "this identity" in m else m for m in mine]
    unique = list(dict.fromkeys(found))
    problems += unique[:MAX_PROBLEMS]
    if len(unique) > MAX_PROBLEMS:
        problems.append(f"and {len(unique) - MAX_PROBLEMS} more problems like these")
    return {
        "format": FORMAT, "origin": att["origin"], "signed_size": att["signed_size"],
        "flag": flag, "environment": env, "window": window,
        "population": {"source": source, "identities": len(people)},
        **_tally(rows, spans),
        "traits_used": sorted(read, key=_js),
        "traits_unstated": sorted({t for t in read for p in people if t not in p["traits"]},
                                  key=_js),
        "complete": not problems, "problems": problems,
        "entries_checked": att["entries_checked"], "alerts_in_period": att["alerts_in_period"],
        "covers": att["covers"],
    }


def _tally(rows: list[list[str | None]], spans: list[tuple[int, str, str]]) -> dict[str, Any]:
    lengths = [micros(hi) - micros(lo) for _, lo, hi in spans]
    periods = []
    for n, (_, lo, hi) in enumerate(spans):
        counts: dict[str, int] = {}
        for row in rows:
            k = row[n]
            if k is not None:
                counts[k] = counts.get(k, 0) + 1
        periods.append({"from": lo, "to": hi, "us": lengths[n],
                        "served": [_outcome(k, {"identities": counts[k]})
                                   for k in sorted(counts, key=_js)],
                        "unevaluated": sum(row[n] is None for row in rows)})
    stats: dict[str, dict[str, Any]] = {}
    for row in rows:
        mine: dict[str, int] = {}
        for n, k in enumerate(row):
            if k is not None:
                mine[k] = mine.get(k, 0) + lengths[n]
                s = stats.setdefault(k, {"identities": 0, "longest_us": 0, "identity_us": 0,
                                         "first_at": spans[n][1]})
                s["first_at"] = min(s["first_at"], spans[n][1])
        for k, us in mine.items():
            s = stats[k]
            s["identities"] += 1
            s["longest_us"] = max(s["longest_us"], us)
            s["identity_us"] += us
    changed = sum(len({k for k in row if k is not None}) > 1 for row in rows)
    return {"outcomes": [_outcome(k, stats[k]) for k in sorted(stats, key=_js)],
            "periods": periods, "changed": changed,
            "unevaluated": sum(any(k is None for k in row) for row in rows)}


def _outcome(key: str, extra: dict[str, Any]) -> dict[str, Any]:
    served = json.loads(key)
    return {"enabled": served["enabled"], "value": served["value"], **extra}
