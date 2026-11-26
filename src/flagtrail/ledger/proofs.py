"""Portable proofs: hand an auditor one JSON file, they verify it offline.

An inclusion bundle proves "this exact record is entry N of the log signed by
key K", without revealing any other entry. For a v2 entry it can also leave
out parts of the record itself (``reveal``, see ``disclose.py``). A consistency bundle proves "the
log at size M is an untouched prefix of the log at size N".
"""

from __future__ import annotations

import base64
import json
from collections.abc import Sequence
from typing import Any

from . import disclose
from .canonical import canonicalize
from .log import Ledger
from .merkle import HASH_SIZE, leaf_hash, verify_consistency, verify_inclusion
from .note import Checkpoint, Verifier, b64decode_strict, open_note, verify_note

INCLUSION_FORMAT = "flagtrail-inclusion-v1"
CONSISTENCY_FORMAT = "flagtrail-consistency-v1"


class ProofError(ValueError):
    pass


def _b64(items: list[bytes]) -> list[str]:
    return [base64.b64encode(h).decode() for h in items]


def _unb64(items: Any) -> list[bytes]:
    if not isinstance(items, list):
        raise ProofError("proof must be a list")
    out = [b64decode_strict(h) for h in items]
    if any(len(h) != HASH_SIZE for h in out):
        raise ProofError("proof hashes must be 32 bytes")
    return out


def _int(value: Any, name: str) -> int:
    # bool is an int subclass and 7.0 == 7 in Python: accept real integers only.
    if type(value) is not int or value < 0:
        raise ProofError(f"{name} must be a non-negative integer")
    return value


def _covering_checkpoint(ledger: Ledger, size: int) -> tuple[str, Checkpoint]:
    for cp_size, note in reversed(ledger.store.checkpoints()):
        if not isinstance(cp_size, int) or cp_size < size or not isinstance(note, str):
            continue
        try:
            text, good = verify_note(note, *ledger.verifiers)
            cp = Checkpoint.parse_body(text)
        except ValueError:
            continue
        if good and cp.origin == ledger.origin and cp.size >= size:
            return note, cp
    raise ProofError(f"no checkpoint covers entry {size - 1} yet; seal the log first")


def inclusion_bundle(ledger: Ledger, seq: int,
                     reveal: Sequence[disclose.Path] | None = None) -> dict[str, Any]:
    """``reveal``: paths into the entry's data to disclose (None: all of it).
    Only v2 entries can hide anything."""
    entry = ledger.get(seq)
    if entry is None:
        raise ProofError(f"no entry {seq}")
    if reveal is not None and entry.salted is None:
        raise ProofError(f"entry {seq} predates selective disclosure (format v1): it can only "
                         "be proven whole")
    note, cp = _covering_checkpoint(ledger, seq + 1)
    extra: dict[str, Any] = {}
    if entry.salted is not None:
        shown: list[str] = []
        disclose.commit(entry.salted, reveal, shown)
        extra["disclosures"] = shown
    return {
        "format": INCLUSION_FORMAT,
        "origin": cp.origin,
        "index": seq,
        "tree_size": cp.size,
        "entry": entry.body.decode(),
        "proof": _b64(ledger.tree.inclusion_proof(seq, cp.size)),
        "checkpoint": note,
        **extra,
    }


def verify_inclusion_bundle(bundle: dict[str, Any], *verifiers: Verifier) -> dict[str, Any]:
    """Return the proven entry, or raise ProofError (and only ProofError).

    For a v2 entry, ``data`` holds only what the bundle discloses, and
    ``redacted`` lists every place members were withheld ([] if none)."""
    try:
        return _verify_inclusion(bundle, verifiers)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ProofError(f"malformed proof: {exc}") from exc


def _verify_inclusion(bundle: dict[str, Any], verifiers: tuple[Verifier, ...]) -> dict[str, Any]:
    if not isinstance(bundle, dict) or bundle.get("format") != INCLUSION_FORMAT:
        raise ProofError("not a flagtrail inclusion proof")
    try:
        cp = Checkpoint.verify(bundle["checkpoint"], *verifiers)
    except ValueError as exc:
        raise ProofError(str(exc)) from exc
    if bundle.get("origin") != cp.origin:
        raise ProofError("proof names a different log than its checkpoint")
    if not isinstance(bundle["entry"], str):
        raise ProofError("entry must be a string")
    body = bundle["entry"].encode()
    entry = json.loads(body)
    if not isinstance(entry, dict):
        raise ProofError("entry is not a JSON object")
    if canonicalize(entry) != body:
        raise ProofError("entry is not in canonical form")
    index = _int(bundle["index"], "index")
    if type(entry.get("seq")) is not int or entry["seq"] != index \
            or _int(bundle["tree_size"], "tree_size") != cp.size:
        raise ProofError("entry index does not match the proof")
    if not verify_inclusion(leaf_hash(body), index, cp.size, _unb64(bundle["proof"]), cp.root):
        raise ProofError("inclusion proof does not match the signed checkpoint")
    version = entry.get("v")
    if type(version) is not int or version not in (1, 2):
        raise ProofError(f"unsupported entry format {version!r}")
    disclosures = bundle.get("disclosures", [])  # absent means none; present must be a list
    if version == 1:
        if disclosures != [] or not isinstance(disclosures, list):
            raise ProofError("a v1 entry has no disclosures")
        return entry
    try:
        view, redacted = disclose.open_view(entry.get("data"), disclosures)
    except disclose.DisclosureError as exc:
        raise ProofError(f"disclosures rejected: {exc}") from exc
    return {**entry, "data": view, "redacted": redacted}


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
    """Return (old size, new size), or raise ProofError (and only ProofError)."""
    try:
        return _verify_consistency(bundle, verifiers)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ProofError(f"malformed proof: {exc}") from exc


def _verify_consistency(bundle: dict[str, Any], verifiers: tuple[Verifier, ...]) -> tuple[int, int]:
    if not isinstance(bundle, dict) or bundle.get("format") != CONSISTENCY_FORMAT:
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
