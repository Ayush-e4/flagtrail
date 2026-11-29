"""Measure flagtrail's core costs on this machine: what the whitepaper reports.

    uv run python scripts/bench.py            # 10,000 entries, about a minute
    uv run python scripts/bench.py --entries 50000

Prints Markdown. Every number is measured here; nothing is estimated.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import tempfile
import time
from pathlib import Path
from typing import Any

from flagtrail.ledger import Ledger, Signer, SQLiteStore
from flagtrail.ledger.audit import audit
from flagtrail.ledger.merkle import MerkleTree, leaf_hash, verify_consistency, verify_inclusion
from flagtrail.ledger.proofs import inclusion_bundle, verify_inclusion_bundle

ROOT = Path(__file__).resolve().parents[1]
DOCUMENT = json.loads((ROOT / "tests/fixtures/document_production.json").read_text(encoding="utf-8"))
ORIGIN = "bench.flagtrail.local/flagsmith"


def snapshot(i: int) -> dict[str, Any]:
    """An entry the size of a real snapshot: the fixture's environment document, one flag changed."""
    return {"environment": "Production", "environment_id": 2, "project": "Shop", "state": DOCUMENT,
            "changes": [{"path": "flags.checkout_v2.enabled", "op": "changed", "before": i % 2 == 0,
                         "after": i % 2 == 1}], "explained_by": [], "previous": i - 1 if i else None}


def ms(seconds: float) -> str:
    return f"{seconds * 1000:.2f} ms" if seconds < 1 else f"{seconds:.2f} s"


def bench_ledger(n: int, every: int, tmp: Path) -> tuple[list[tuple[str, str]], Ledger, Signer]:
    signer = Signer.generate("bench")
    ledger = Ledger(SQLiteStore(tmp / "trail.db"), origin=ORIGIN, signer=signer)
    sign_times: list[float] = []
    started = time.perf_counter()
    for i in range(n):
        ledger.append("flagsmith.snapshot", snapshot(i))
        if (i + 1) % every == 0:
            t = time.perf_counter()
            ledger.checkpoint(force=True)
            sign_times.append(time.perf_counter() - t)
    total = time.perf_counter() - started
    size = (tmp / "trail.db").stat().st_size + sum(
        p.stat().st_size for p in tmp.glob("trail.db-*") if p.is_file())
    entry_bytes = len(ledger.get(n // 2).body)  # type: ignore[union-attr]
    rows = [
        ("Entries written", f"{n:,} snapshots, each a {len(json.dumps(DOCUMENT)):,}-byte environment "
         f"document; the signed entry (format v2) commits to it in {entry_bytes:,} bytes"),
        ("Append rate, with a signed checkpoint every " + str(every),
         f"{n / total:,.0f} entries/s ({ms(total / n)} each)"),
        ("Signing a checkpoint (median)", ms(statistics.median(sign_times))),
        ("Storage on disk", f"{size / n / 1024:.1f} KiB per entry (SQLite, uncompressed)"),
    ]
    return rows, ledger, signer


def bench_proofs(ledger: Ledger, signer: Signer) -> list[tuple[str, str]]:
    seq = ledger.size // 3
    t = time.perf_counter()
    bundle = inclusion_bundle(ledger, seq)
    make = time.perf_counter() - t
    t = time.perf_counter()
    for _ in range(20):
        verify_inclusion_bundle(bundle, signer.verifier())
    check = (time.perf_counter() - t) / 20
    return [("Inclusion proof for one entry", f"{len(bundle['proof'])} hashes; made in {ms(make)}, "
             f"checked (with the signed checkpoint) in {ms(check)}")]


def bench_tree(sizes: list[int]) -> list[tuple[str, str]]:
    rows = []
    tree = MerkleTree()
    done = 0
    for n in sizes:
        t = time.perf_counter()
        for i in range(done, n):
            tree.append_leaf_hash(leaf_hash(i.to_bytes(8, "big")))
        build = time.perf_counter() - t
        done = n
        idx = n // 3
        t = time.perf_counter()
        proof = tree.inclusion_proof(idx, n)
        prove = time.perf_counter() - t
        root = tree.root(n)
        t = time.perf_counter()
        verify_inclusion(leaf_hash(idx.to_bytes(8, "big")), idx, n, proof, root)
        verify = time.perf_counter() - t
        old = n // 2
        cons = tree.consistency_proof(old, n)
        t = time.perf_counter()
        verify_consistency(old, n, tree.root(old), root, cons)
        cverify = time.perf_counter() - t
        rows.append((f"Log of {n:,} entries",
                     f"inclusion proof {len(proof)} hashes ({len(proof) * 32} bytes), verified in "
                     f"{ms(verify)}; consistency proof {len(cons)} hashes, verified in {ms(cverify)} "
                     f"(tree grown by {n - (sizes[sizes.index(n) - 1] if sizes.index(n) else 0):,} "
                     f"leaves in {ms(build)}; proof made in {ms(prove)})"))
    return rows


def bench_audit(tmp: Path, signer: Signer, n: int) -> list[tuple[str, str]]:
    t = time.perf_counter()
    report = audit(SQLiteStore(tmp / "trail.db"), [signer.verifier()], origin=ORIGIN)
    took = time.perf_counter() - t
    assert report.ok, [f.code for f in report.findings]
    return [("Full offline audit (`flagtrail verify`)",
             f"{n:,} entries and {report.checkpoints_checked:,} checkpoints in {ms(took)} "
             f"({n / took:,.0f} entries/s)")]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--entries", type=int, default=10_000)
    ap.add_argument("--checkpoint-every", type=int, default=100)
    args = ap.parse_args()
    rows: list[tuple[str, str]] = []
    with tempfile.TemporaryDirectory(prefix="flagtrail-bench-") as d:
        tmp = Path(d)
        r, ledger, signer = bench_ledger(args.entries, args.checkpoint_every, tmp)
        rows += r
        rows += bench_proofs(ledger, signer)
        ledger.close()
        rows += bench_audit(tmp, signer, args.entries)
    rows += bench_tree([10_000, 100_000, 1_000_000])
    print(f"Machine: {platform.machine()}, {platform.system()} {platform.release()}, "
          f"Python {platform.python_version()}, {os.cpu_count()} CPUs. "
          f"Single process, SQLite on local disk.\n")
    print("| Measure | Result |\n|---|---|")
    for k, v in rows:
        print(f"| {k} | {v} |")


if __name__ == "__main__":
    main()
