"""Portable proofs: hand an auditor one JSON file, they verify it offline.

An inclusion bundle proves "this exact record is entry N of the log signed by
key K", without revealing any other entry. A consistency bundle proves "the
log at size M is an untouched prefix of the log at size N".
"""

from __future__ import annotations

import base64
import json
from typing import Any

from .canonical import canonicalize
from .log import Ledger
from .merkle import leaf_hash, verify_consistency, verify_inclusion
from .note import Checkpoint, Verifier, open_note

INCLUSION_FORMAT = "flagtrail-inclusion-v1"
CONSISTENCY_FORMAT = "flagtrail-consistency-v1"


class ProofError(ValueError):
    pass


def _b64(items: list[bytes]) -> list[str]:
    return [base64.b64encode(h).decode() for h in items]


def _unb64(items: list[str]) -> list[bytes]:
    return [base64.b64decode(h, validate=True) for h in items]


def _covering_checkpoint(ledger: Ledger, size: int) -> tuple[str, Checkpoint]:
    for cp_size, note in reversed(ledger.store.checkpoints()):
        if cp_size >= size:
            text, _ = open_note(note)
            return note, Checkpoint.parse_body(text)
    raise ProofError(f"no checkpoint covers entry {size - 1} yet; seal the log first")


def inclusion_bundle(ledger: Ledger, seq: int) -> dict[str, Any]:
    entry = ledger.get(seq)
    if entry is None:
        raise ProofError(f"no entry {seq}")
    note, cp = _covering_checkpoint(ledger, seq + 1)
    return {
        "format": INCLUSION_FORMAT,
        "origin": cp.origin,
        "index": seq,
        "tree_size": cp.size,
        "entry": entry.body.decode(),
        "proof": _b64(ledger.tree.inclusion_proof(seq, cp.size)),
        "checkpoint": note,
    }


def verify_inclusion_bundle(bundle: dict[str, Any], *verifiers: Verifier) -> dict[str, Any]:
    """Return the proven entry, or raise ProofError."""
    if bundle.get("format") != INCLUSION_FORMAT:
        raise ProofError("not a flagtrail inclusion proof")
    try:
        cp = Checkpoint.verify(bundle["checkpoint"], *verifiers)
    except ValueError as exc:
        raise ProofError(str(exc)) from exc
    body = bundle["entry"].encode()
    entry = json.loads(body)
    if not isinstance(entry, dict):
        raise ProofError("entry is not a JSON object")
    if canonicalize(entry) != body:
        raise ProofError("entry is not in canonical form")
    index = bundle["index"]
    if entry.get("seq") != index or cp.size != bundle["tree_size"]:
        raise ProofError("entry index does not match the proof")
    if not verify_inclusion(leaf_hash(body), index, cp.size, _unb64(bundle["proof"]), cp.root):
        raise ProofError("inclusion proof does not match the signed checkpoint")
    return entry


def consistency_bundle(ledger: Ledger, old_note: str, new_note: str | None = None) -> dict[str, Any]:
    new_note = new_note or ledger.latest_checkpoint()
    if new_note is None:
        raise ProofError("log has no checkpoints")
    old = Checkpoint.parse_body(open_note(old_note)[0])
    new = Checkpoint.parse_body(open_note(new_note)[0])
    return {
        "format": CONSISTENCY_FORMAT,
        "old": old_note,
        "new": new_note,
        "proof": _b64(ledger.tree.consistency_proof(old.size, new.size)),
    }


def verify_consistency_bundle(bundle: dict[str, Any], *verifiers: Verifier) -> tuple[int, int]:
    if bundle.get("format") != CONSISTENCY_FORMAT:
        raise ProofError("not a flagtrail consistency proof")
    try:
        old = Checkpoint.verify(bundle["old"], *verifiers)
        new = Checkpoint.verify(bundle["new"], *verifiers)
    except ValueError as exc:
        raise ProofError(str(exc)) from exc
    if old.origin != new.origin:
        raise ProofError("checkpoints are from different logs")
    if not verify_consistency(old.size, new.size, old.root, new.root, _unb64(bundle["proof"])):
        raise ProofError(f"log at size {new.size} does not extend the log at size {old.size}")
    return old.size, new.size
