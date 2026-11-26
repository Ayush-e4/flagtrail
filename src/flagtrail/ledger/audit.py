"""Full verification of a ledger: recompute everything, trust nothing stored.

Fail-closed by design: the audit never crashes and never skips. Anything it
can't read or doesn't expect is reported as CRITICAL, because an attacker's
best tool against a verifier is input that makes it give up quietly.

=====================  ==================================================
Finding code           Attack it catches
=====================  ==================================================
ENTRY_MODIFIED         a row's data (or a v2 row's disclosures) was edited or junked
ENTRY_DELETED          a row was deleted (gap in the sequence)
ENTRY_REORDERED        rows were swapped or moved
ENTRY_BACKDATED        a timestamp goes backwards (warning)
ORIGIN_CHANGED         the log's identity was changed to dodge its checkpoints
ORIGIN_MISMATCH        a trusted checkpoint names a different log
HISTORY_REWRITTEN      history rebuilt with fresh, valid hashes
LOG_ROLLED_BACK        an old backup was restored, or the tail truncated
CHECKPOINT_FORGED      a checkpoint without a valid trusted signature, or junk
SPLIT_VIEW             two signed checkpoints disagree about the same size
ANCHOR_UNREADABLE      a configured anchor is missing or can't be read
UNSEALED_TOO_LONG      entries left unsigned for too long (sealing stalled)
AUDIT_FAILED           the audit itself hit an unexpected error
=====================  ==================================================
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from . import disclose
from .merkle import MerkleTree, leaf_hash
from .note import Verifier
from .store import Row, SQLiteStore

CRITICAL, WARNING, INFO = "critical", "warning", "info"
DEFAULT_MAX_UNSEALED = 300.0  # seconds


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


def audit(store: SQLiteStore, verifiers: Sequence[Verifier], anchors: Iterable[Any] = (), *,
          origin: str, now: datetime | None = None,
          max_unsealed_seconds: float = DEFAULT_MAX_UNSEALED) -> Report:
    """Verify ``store`` against ``origin`` and ``verifiers``, which the caller pins.

    Neither comes from the database: the database is what is being checked.
    """
    from .audit_checkpoints import check_checkpoints

    findings: list[Finding] = []
    report = Report(origin, 0, "")
    try:
        stored_origin = store.get_meta("origin")
        if stored_origin != origin:
            findings.append(Finding("ORIGIN_CHANGED", CRITICAL,
                                    f"the log calls itself {stored_origin!r}, expected {origin!r}"))
        tree, times = _check_rows(store, findings)
        report.size, report.root = tree.size, tree.root().hex()
        check_checkpoints(store, list(verifiers), list(anchors), origin, tree, report, findings)
        _check_tail(report, times, findings, now or datetime.now(timezone.utc), max_unsealed_seconds)
    except Exception as exc:  # fail closed: a verifier that crashes must not look like "ok"
        findings.append(Finding("AUDIT_FAILED", CRITICAL,
                                f"verification could not complete: {type(exc).__name__}: {exc}"))
    report.findings = findings
    return report


def _check_rows(store: SQLiteStore, findings: list[Finding]) -> tuple[MerkleTree, list[str]]:
    tree = MerkleTree()
    times: list[str] = []
    expected, prev_at = 0, ""
    for row in store.rows():
        if row.seq != expected:
            findings.append(Finding("ENTRY_DELETED", CRITICAL,
                                    f"entries {expected}..{row.seq - 1} are missing",
                                    first=expected, last=row.seq - 1))
            expected = row.seq
        expected += 1
        lh = leaf_hash(row.body)
        tree.append_leaf_hash(lh)
        try:
            body = json.loads(row.body)
        except (ValueError, RecursionError):
            body = None
        if not isinstance(body, dict):
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL,
                                    "entry body was replaced with something that is not an entry",
                                    seq=row.seq))
            times.append(prev_at)
            continue
        if lh != row.leaf_hash:
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL,
                                    "entry data does not match its recorded hash", seq=row.seq))
        if body.get("seq") != row.seq or type(body.get("seq")) is not int:
            findings.append(Finding("ENTRY_REORDERED", CRITICAL,
                                    f"row {row.seq} holds entry {body.get('seq')!r}", seq=row.seq))
        if body.get("at") != row.at or body.get("kind") != row.kind:
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL,
                                    "entry metadata columns were edited", seq=row.seq))
        problem = _data_problem(row, body)
        if problem:
            findings.append(Finding("ENTRY_MODIFIED", CRITICAL, problem, seq=row.seq))
        at = str(body.get("at", ""))
        if at < prev_at:
            findings.append(Finding("ENTRY_BACKDATED", WARNING,
                                    f"timestamp {at} is earlier than the entry before it",
                                    seq=row.seq))
        prev_at = max(prev_at, at)
        times.append(at)
    return tree, times


def _data_problem(row: Row, body: dict[str, Any]) -> str | None:
    """v2 rows keep their readable data beside the hashed body: it must still
    commit to exactly what was hashed."""
    if body.get("v") == 1 and type(body.get("v")) is int:
        return None
    if body.get("v") != 2 or type(body.get("v")) is not int:
        return f"entry has an unknown format version {body.get('v')!r}"
    if not row.disclosures:
        return "the entry's readable data was deleted"
    try:
        if disclose.commit(json.loads(row.disclosures)) == body.get("data"):
            return None
    except (ValueError, TypeError, RecursionError):
        pass
    return "the entry's readable data no longer matches what was sealed"


def _check_tail(report: Report, times: list[str], findings: list[Finding], now: datetime,
                max_unsealed: float) -> None:
    if report.sealed_size >= report.size or any(f.code == "HISTORY_REWRITTEN" for f in findings):
        return
    first = report.sealed_size
    oldest = _parse_time(times[first]) if first < len(times) else None
    count = report.size - first
    if oldest is not None and now - oldest > timedelta(seconds=max_unsealed):
        findings.append(Finding(
            "UNSEALED_TOO_LONG", CRITICAL,
            f"{count} entries have gone unsigned since {times[first]}; sealing has stalled, "
            "and unsigned entries can be edited without a trace", first=first, last=report.size - 1))
    else:
        findings.append(Finding("UNSEALED_TAIL", INFO, f"{count} newest entries are not yet sealed",
                                first=first, last=report.size - 1))


def _parse_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
