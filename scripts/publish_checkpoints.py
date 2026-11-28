"""Publish a running flagtrail's signed checkpoints to a public git repository: a
transparency log anyone can monitor, as Certificate Transparency does for certificates.

    uv run python scripts/publish_checkpoints.py --url http://localhost:8080 \\
        --repo ../flagtrail-checkpoints --origin demo.flagtrail.local/flagsmith \\
        --key "$(docker compose exec -T flagtrail cat /secrets/trusted-keys)" --push [--every 60]

It reads only flagtrail's public endpoints (the latest signed checkpoint, and
consistency proofs: hashes, no token), and it is a witness too: before it
publishes a checkpoint, it checks the signature against the pinned key and that
the log extends the last checkpoint it published. A rollback or a rewrite is
refused, never published. No GitHub credential goes near flagtrail: the push runs
here, with your own git.

The repository holds `log.json` (origin, key, every checkpoint with the proof that
it extends the one before) and `checkpoints/<size>.txt`; its `index.html`
(deploy/transparency/index.html) re-checks the whole chain in the visitor's browser.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from flagtrail import http
from flagtrail.ledger import Checkpoint, Verifier
from flagtrail.ledger.proofs import CONSISTENCY_FORMAT, ProofError, verify_consistency_bundle


def fetch(url: str) -> bytes:
    """http(s) only, no redirects, size-capped: flagtrail's own client."""
    data: bytes = http.request(url, timeout=15, max_bytes=1_000_000)
    return data


def load(repo: Path, origin: str, key: str) -> dict[str, Any]:
    path = repo / "log.json"
    if not path.exists():
        return {"format": "flagtrail-transparency-v1", "origin": origin, "key": key, "checkpoints": []}
    log = json.loads(path.read_text(encoding="utf-8"))
    if log["origin"] != origin or log["key"] != key:
        sys.exit("log.json is for another origin or key: refusing to mix logs")
    return dict(log)


def step(url: str, repo: Path, origin: str, key: str, push: bool) -> str:
    verifier = Verifier.parse(key)
    log = load(repo, origin, key)
    note = fetch(f"{url}/api/checkpoint").decode()
    cp = Checkpoint.verify(note, verifier)
    if cp.origin != origin:
        raise ProofError(f"the log calls itself {cp.origin!r}, not {origin!r}")
    entry: dict[str, Any] = {"size": cp.size, "file": f"checkpoints/{cp.size}.txt", "proof": None}
    if log["checkpoints"]:
        last = log["checkpoints"][-1]
        held = (repo / last["file"]).read_text(encoding="utf-8")
        if cp.size == last["size"]:
            if note.split("\n")[2] != held.split("\n")[2]:
                raise ProofError(f"two different signed logs of size {cp.size}: a fork")
            return f"unchanged at size {cp.size}"
        if cp.size < last["size"]:
            raise ProofError(f"the log shrank from {last['size']} to {cp.size}: a rollback")
        proof = json.loads(fetch(f"{url}/api/consistency?from={last['size']}&to={cp.size}"))["proof"]
        verify_consistency_bundle({"format": CONSISTENCY_FORMAT, "old": held, "new": note,
                                   "proof": proof}, verifier)
        entry["proof"] = proof
    (repo / "checkpoints").mkdir(parents=True, exist_ok=True)
    (repo / entry["file"]).write_text(note, encoding="utf-8")
    log["checkpoints"].append(entry)
    (repo / "log.json").write_text(json.dumps(log, indent=1) + "\n", encoding="utf-8")
    git = ["git", "-C", str(repo), "-c", "core.hooksPath=/dev/null"]
    subprocess.run([*git, "add", "log.json", entry["file"]], check=True)
    subprocess.run([*git, "commit", "-q", "-m", f"checkpoint {cp.size}"], check=True)
    if push:
        subprocess.run([*git, "push", "-q"], check=True)
    return f"published checkpoint {cp.size}" + (" (proven to extend the last)" if entry["proof"] else "")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="http://localhost:8080")
    ap.add_argument("--repo", required=True, type=Path)
    ap.add_argument("--origin", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--push", action="store_true")
    ap.add_argument("--every", type=float, default=0, help="seconds between runs (0: once)")
    args = ap.parse_args()
    while True:
        try:
            print(step(args.url.rstrip("/"), args.repo, args.origin, args.key.strip(), args.push), flush=True)
        except ProofError as exc:
            sys.exit(f"REFUSED, not published: {exc}")
        if not args.every:
            return
        time.sleep(args.every)


if __name__ == "__main__":
    main()
