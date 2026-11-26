"""Full verification of a ledger: recompute everything, trust nothing stored.

Each check maps to a concrete attack:

=====================  ==================================================
Finding code           Attack it catches
=====================  ==================================================
ENTRY_MODIFIED         a row's data was edited in the database
ENTRY_DELETED          a row was deleted (gap in the sequence)
ENTRY_REORDERED        rows were swapped or moved
ENTRY_BACKDATED        a timestamp goes backwards
HISTORY_REWRITTEN      the history was rebuilt with fresh, valid hashes
                       (the attack a plain hash chain cannot catch)
LOG_ROLLED_BACK        an old backup was restored, or the tail truncated
CHECKPOINT_FORGED      a checkpoint without a valid trusted signature
SPLIT_VIEW             two signed checkpoints disagree about the same size
=====================  ==================================================
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from typing import Any

from .anchors import Anchor
from .merkle import MerkleTree, leaf_hash
from .note import Checkpoint, Verifier, verify_note
from .store import SQLiteStore

CRITICAL, WARNING, INFO = "critical", "warning", "info"


@dataclass
class Finding:
    code: str
    severity: str
    message: str
    seq: int | None = None
    first: int | None = None  # tampered range, inclusive, when known
    last: int | None = None
    source: str | None = None


@dataclass
class Report:
    origin: str | None
    size: int
    root: str
    sealed_size: int = 0
    checkpoints_checked: int = 0
    sources: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(f.severity == CRITICAL for f in self.findings)

    def tampered_seqs(self) -> set[int]:
        out: set[int] = set()
        for f in self.findings:
            if f.severity != CRITICAL:
                continue
            if f.seq is not None:
                out.add(f.seq)
            elif f.first is not None and f.last is not None and f.last - f.first < 10_000:
                out.update(range(f.first, f.last + 1))
        return out

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ok"] = self.ok
        return d


def audit(store: SQLiteStore, verifiers: Sequence[Verifier],
          anchors: Iterable[Anchor] = ()) -> Report:
    origin = store.get_meta("origin")
    findings: list[Finding] = []
    tree = MerkleTree()
    expected, prev_at = 0, ""

    for row in store.rows():
        if row.seq != expected:
            findings.append(Finding(
                "ENTRY_DELETED", CRITICAL,
                f"entries {expected}..{row.seq - 1} are missing", first=expected, last=row.seq - 1))
            expected = row.seq
        lh = leaf_hash(row.body)
        tree.append_leaf_hash(lh)
        try:
            body = json.loads(row.body)
        except ValueError:
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL, "entry body is not valid JSON",
                                    seq=row.seq))
            expected += 1
            continue
        if lh != row.leaf_hash:
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL,
                                    "entry data does not match its recorded hash", seq=row.seq))
        if body.get("seq") != row.seq:
            findings.append(Finding(
                "ENTRY_REORDERED", CRITICAL,
                f"row {row.seq} holds entry {body.get('seq')}", seq=row.seq))
        if body.get("at") != row.at or body.get("kind") != row.kind:
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL,
                                    "entry metadata columns were edited", seq=row.seq))
        at = str(body.get("at", ""))
        if at < prev_at:
            findings.append(Finding("ENTRY_BACKDATED", WARNING,
                                    f"timestamp {at} is earlier than the entry before it",
                                    seq=row.seq))
        prev_at = max(prev_at, at)
        expected += 1

    report = Report(origin, tree.size, tree.root().hex())
    sources: list[tuple[str, list[str]]] = [("database", [n for _, n in store.checkpoints()])]
    for anchor in anchors:
        try:
            sources.append((anchor.name, anchor.checkpoints()))
        except Exception as exc:
            findings.append(Finding("ANCHOR_UNREADABLE", WARNING, str(exc), source=anchor.name))
    report.sources = [name for name, _ in sources]

    trusted: dict[int, tuple[bytes, str]] = {}  # size -> (root, first source)
    bad: list[tuple[Checkpoint, str]] = []
    for source, notes in sources:
        for note in notes:
            report.checkpoints_checked += 1
            try:
                text, good = verify_note(note, *verifiers)
                cp = Checkpoint.parse_body(text)
            except ValueError as exc:
                findings.append(Finding("CHECKPOINT_FORGED", CRITICAL,
                                        f"unreadable checkpoint: {exc}", source=source))
                continue
            if cp.origin != origin:
                continue
            if not good:
                findings.append(Finding(
                    "CHECKPOINT_FORGED", CRITICAL,
                    f"checkpoint for size {cp.size} has no valid trusted signature",
                    source=source))
                continue
            seen = trusted.get(cp.size)
            if seen and seen[0] != cp.root:
                findings.append(Finding(
                    "SPLIT_VIEW", CRITICAL,
                    f"{seen[1]} and {source} hold different signed roots for size {cp.size}",
                    source=source))
                continue
            trusted.setdefault(cp.size, (cp.root, source))
            if cp.size > tree.size:
                findings.append(Finding(
                    "LOG_ROLLED_BACK", CRITICAL,
                    f"{source} holds a signed checkpoint for {cp.size} entries, "
                    f"but the log only has {tree.size}", first=tree.size, last=cp.size - 1,
                    source=source))
            elif tree.root(cp.size) != cp.root:
                bad.append((cp, source))

    good_sizes = sorted(s for s, (root, _) in trusted.items()
                        if s <= tree.size and tree.root(s) == root)
    for cp, source in sorted(bad, key=lambda b: b[0].size)[:1]:
        # Every matching checkpoint below it proves its prefix intact, so the
        # change sits between the last good checkpoint and this one.
        first = max((s for s in good_sizes if s < cp.size), default=0)
        findings.append(Finding(
            "HISTORY_REWRITTEN", CRITICAL,
            f"entries {first}..{cp.size - 1} no longer match the history signed at "
            f"size {cp.size}", first=first, last=cp.size - 1, source=source))
    _narrow_rewrites(findings)

    report.sealed_size = good_sizes[-1] if good_sizes else 0
    if not trusted:
        findings.append(Finding("NO_CHECKPOINTS", WARNING,
                                "no trusted checkpoints found; nothing proves this history"))
    elif report.sealed_size < tree.size and not any(f.code == "HISTORY_REWRITTEN" for f in findings):
        findings.append(Finding("UNSEALED_TAIL", INFO,
                                f"{tree.size - report.sealed_size} newest entries are not yet sealed",
                                first=report.sealed_size, last=tree.size - 1))
    report.findings = findings
    return report


def _narrow_rewrites(findings: list[Finding]) -> None:
    """If a row-level finding sits inside a rewritten range, point at it."""
    pinned = {f.seq for f in findings if f.seq is not None and f.severity == CRITICAL}
    for f in findings:
        if f.code == "HISTORY_REWRITTEN" and f.first is not None and f.last is not None:
            inside = sorted(s for s in pinned if f.first <= s <= f.last)
            if inside:
                f.message += f"; first changed entry: {inside[0]}"
