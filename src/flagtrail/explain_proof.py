"""Explanations in postmortems (and so in compliance reports): proven, never trusted.

An explanation inside the postmortem's run of entries is disclosed in full when
it is about the environment, like any report. One written later (the usual
case: someone explains last night's silent change this morning) travels in the
bundle's ``explanations`` list: entries after the run, each with its own
inclusion proof against the same checkpoint. Withholding one only makes the
report look worse, never better: an explanation adds words, not a verdict.

Each change gains ``explanations`` (who, verified or not, what they said, and
the entry that proves it). Its verdict stays what the trail saw. Mirrors
js/src/postmortem-explain.ts.
"""

from __future__ import annotations

from typing import Any

from .attest_verify import _same
from .ledger import Entry, Ledger, ProofError, disclose, verify_inclusion_bundle
from .ledger.proofs import INCLUSION_FORMAT, _b64
from .postmortem_report import _overlaps

KIND = "flagtrail.explanation"
MAX_LATER = 200


# -- making a postmortem -------------------------------------------------------

def reveal(e: Entry, env_id: Any) -> list[Any] | None:
    """All of it when it is about the environment (None), else which environment."""
    return None if e.data.get("environment_id") == env_id else [("environment_id",)]


def later(ledger: Ledger, size: int, env_id: Any, first: int, last: int) -> list[dict[str, Any]]:
    """Explanations written after the run of entries, about a snapshot in it."""
    out: list[dict[str, Any]] = []
    for e in ledger.entries(last + 1, size, kind=KIND):
        about = e.data.get("about")
        if e.data.get("environment_id") != env_id or type(about) is not int \
                or not first <= about <= last or e.salted is None:
            continue
        if len(out) >= MAX_LATER:
            break
        shown: list[str] = []
        disclose.commit(e.salted, None, shown)
        out.append({"index": e.seq, "entry": e.body.decode(), "disclosures": shown,
                    "proof": _b64(ledger.tree.inclusion_proof(e.seq, size))})
    return out


# -- checking one --------------------------------------------------------------

def open_later(b: dict[str, Any], verifiers: tuple[Any, ...], last: int) -> list[dict[str, Any]]:
    items = b.get("explanations", [])
    if not isinstance(items, list) or len(items) > MAX_LATER:
        raise ProofError(f"a postmortem carries at most {MAX_LATER} later explanations")
    out: list[dict[str, Any]] = []
    prev = last
    for item in items:
        index = item.get("index") if isinstance(item, dict) else None
        if type(index) is not int or index <= prev:
            raise ProofError("later explanations must follow the entries, in order")
        e = verify_inclusion_bundle({
            "format": INCLUSION_FORMAT, "origin": b["origin"], "index": index,
            "tree_size": b["tree_size"], "entry": item["entry"], "proof": item["proof"],
            "checkpoint": b["checkpoint"], "disclosures": item.get("disclosures", [])}, *verifiers)
        if e["v"] != 2 or e["kind"] != KIND:
            raise ProofError(f"entry {index} is no explanation")
        out.append(e)
        prev = index
    return out


def collect(entries: list[dict[str, Any]], problems: list[str], env_id: Any) -> list[dict[str, Any]]:
    """The explanations about this environment, from proven entries."""
    out: list[dict[str, Any]] = []
    for e in entries:
        if e["kind"] != KIND:
            continue
        d = e["data"] if isinstance(e["data"], dict) else {}
        if "environment_id" not in d:
            problems.append(f"entry {e['seq']} does not disclose which environment it is about")
            continue
        if not _same(d["environment_id"], env_id):
            continue
        if e["redacted"]:
            problems.append(f"explanation {e['seq']} withholds part of itself")
            continue
        if type(d.get("about")) is not int:
            continue
        by = d.get("by")
        text = d.get("text")
        out.append({"seq": e["seq"], "at": e["at"], "about": d["about"], "paths": d.get("paths"),
                    "by": by if isinstance(by, str) else None,
                    "by_verified": d.get("by_verified") is True,
                    "text": text if isinstance(text, str) else ""})
    return out


def _covers(path: list[str], paths: Any) -> bool:
    if paths is None:
        return True  # about every change the snapshot saw
    return isinstance(paths, list) and any(_overlaps(path, p) for p in paths)


def annotate(changes: list[dict[str, Any]], found: list[dict[str, Any]]) -> int:
    """Attach explanations to the changes they are about; how many changes have one."""
    for c in changes:
        c["explanations"] = [{k: x[k] for k in ("seq", "at", "by", "by_verified", "text")}
                             for x in found if x["about"] == c["seq"] and _covers(c["path"], x["paths"])]
    return sum(1 for c in changes if c["explanations"])


def apply(b: dict[str, Any], verifiers: tuple[Any, ...], entries: list[dict[str, Any]],
          out: dict[str, Any], env_id: Any, problems: list[str]) -> None:
    found = collect([*entries, *open_later(b, verifiers, entries[-1]["seq"])], problems, env_id)
    out["summary"]["explained"] = annotate(out["changes"], found)
