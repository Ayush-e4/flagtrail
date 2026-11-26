"""Checkpoint half of the audit: every signed tree head, from every source."""

from __future__ import annotations

from typing import Any

from .anchors import AnchorUnavailable
from .audit import CRITICAL, Finding, Report
from .merkle import MerkleTree
from .note import Checkpoint, Verifier, verify_note


def _collect(store: Any, anchors: list[Any], findings: list[Finding]) -> list[tuple[str, str]]:
    """(source, note) pairs. Unreadable sources and junk records are CRITICAL."""
    notes: list[tuple[str, str]] = []
    for size, note in store.checkpoints():
        if not isinstance(note, str):
            findings.append(Finding("CHECKPOINT_FORGED", CRITICAL,
                                    f"checkpoint row {size!r} holds junk", source="database"))
            continue
        notes.append(("database", note))
    for anchor in anchors:
        if not getattr(anchor, "readable", True):
            continue
        try:
            records = anchor.read()
        except AnchorUnavailable as exc:
            findings.append(Finding("ANCHOR_UNREADABLE", CRITICAL, str(exc), source=anchor.name))
            continue
        for rec in records:
            if rec.error or rec.text is None:
                findings.append(Finding("CHECKPOINT_FORGED", CRITICAL,
                                        f"{rec.name}: {rec.error}", source=anchor.name))
            else:
                notes.append((anchor.name, rec.text))
    return notes


def check_checkpoints(store: Any, verifiers: list[Verifier], anchors: list[Any], origin: str,
                      tree: MerkleTree, report: Report, findings: list[Finding]) -> None:
    notes = _collect(store, anchors, findings)
    report.sources = ["database", *(a.name for a in anchors if getattr(a, "readable", True))]
    trusted: dict[int, tuple[bytes, str]] = {}  # size -> (root, first source)
    bad: list[tuple[Checkpoint, str]] = []
    for source, note in notes:
        report.checkpoints_checked += 1
        try:
            text, good = verify_note(note, *verifiers)
            cp = Checkpoint.parse_body(text)
        except (ValueError, RecursionError) as exc:
            findings.append(Finding("CHECKPOINT_FORGED", CRITICAL,
                                    f"unreadable checkpoint: {exc}", source=source))
            continue
        if not good:
            findings.append(Finding("CHECKPOINT_FORGED", CRITICAL,
                                    f"checkpoint for size {cp.size} has no valid trusted signature",
                                    source=source))
            continue
        if cp.origin != origin:
            findings.append(Finding("ORIGIN_MISMATCH", CRITICAL,
                                    f"a trusted key signed a checkpoint for log {cp.origin!r}, "
                                    f"expected {origin!r}", source=source))
            continue
        seen = trusted.get(cp.size)
        if seen and seen[0] != cp.root:
            findings.append(Finding("SPLIT_VIEW", CRITICAL,
                                    f"{seen[1]} and {source} hold different signed roots for "
                                    f"size {cp.size}", source=source))
            continue
        trusted.setdefault(cp.size, (cp.root, source))
        if cp.size > tree.size:
            findings.append(Finding("LOG_ROLLED_BACK", CRITICAL,
                                    f"{source} holds a signed checkpoint for {cp.size} entries, "
                                    f"but the log only has {tree.size}",
                                    first=tree.size, last=cp.size - 1, source=source))
        elif tree.root(cp.size) != cp.root:
            bad.append((cp, source))

    good_sizes = sorted(s for s, (root, _) in trusted.items()
                        if s <= tree.size and tree.root(s) == root)
    for cp, source in sorted(bad, key=lambda b: b[0].size)[:1]:
        # Every matching checkpoint below it proves its prefix intact, so the
        # change sits between the last good checkpoint and this one.
        first = max((s for s in good_sizes if s < cp.size), default=0)
        findings.append(Finding("HISTORY_REWRITTEN", CRITICAL,
                                f"entries {first}..{cp.size - 1} no longer match the history "
                                f"signed at size {cp.size}", first=first, last=cp.size - 1,
                                source=source))
    _narrow_rewrites(findings)
    report.sealed_size = good_sizes[-1] if good_sizes else 0


def _narrow_rewrites(findings: list[Finding]) -> None:
    """If a row-level finding sits inside a rewritten range, point at it."""
    pinned = {f.seq for f in findings if f.seq is not None and f.severity == CRITICAL}
    for f in findings:
        if f.code == "HISTORY_REWRITTEN" and f.first is not None and f.last is not None:
            inside = sorted(s for s in pinned if f.first <= s <= f.last)
            if inside:
                f.message += f"; first changed entry: {inside[0]}"
