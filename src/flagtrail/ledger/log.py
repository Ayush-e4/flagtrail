"""The ledger: an append-only, signed, anchored Merkle log of JSON records."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .anchors import Anchor
from .canonical import canonicalize
from .merkle import MerkleTree, leaf_hash
from .note import Checkpoint, Signer, Verifier, verify_note
from .store import Row, SQLiteStore

FORMAT_VERSION = 1


class TamperDetected(Exception):
    """Raised when the writer finds its own history no longer matches what it signed."""


def utcnow() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def make_body(seq: int, at: str, kind: str, data: Any) -> bytes:
    return canonicalize({"v": FORMAT_VERSION, "seq": seq, "at": at, "kind": kind, "data": data})


@dataclass(frozen=True)
class Entry:
    seq: int
    at: str
    kind: str
    data: Any
    body: bytes
    leaf_hash: bytes

    @classmethod
    def from_body(cls, body: bytes) -> Entry:
        obj = json.loads(body)
        return cls(obj["seq"], obj["at"], obj["kind"], obj["data"], body, leaf_hash(body))

    def to_dict(self) -> dict[str, Any]:
        return {"seq": self.seq, "at": self.at, "kind": self.kind, "data": self.data,
                "leaf_hash": self.leaf_hash.hex()}


class Ledger:
    def __init__(self, store: SQLiteStore, *, origin: str | None = None,
                 signer: Signer | None = None, anchors: Sequence[Anchor] = (),
                 verifiers: Sequence[Verifier] | None = None) -> None:
        """``origin`` and ``verifiers`` are pinned by the caller, never read from the DB."""
        self.store = store
        self.signer = signer
        self.anchors = list(anchors)
        self.verifiers = list(verifiers) if verifiers is not None else (
            [signer.verifier()] if signer else [])
        self.anchor_errors: dict[str, str] = {}
        self._lock = threading.RLock()
        self._publish_lock = threading.Lock()

        stored = store.get_meta("origin")
        if stored is None:
            if store.count():
                raise TamperDetected("the trail has entries but its origin was removed")
            if not origin:
                raise ValueError("a new trail needs an origin (run `flagtrail init`)")
            store.set_meta("origin", origin)
            store.set_meta("format", str(FORMAT_VERSION))
            stored = origin
        elif origin is not None and origin != stored:
            raise TamperDetected(f"the trail now calls itself {stored!r}, but it is {origin!r}; "
                                 "its identity was changed")
        self.origin = origin or stored
        # Rebuild from the bodies, not from stored leaf hashes: what we sign
        # must be derived from the data itself.
        self.tree = MerkleTree(leaf_hash(r.body) for r in store.rows())

    @classmethod
    def open(cls, path: str | Path, **kwargs: Any) -> Ledger:
        return cls(SQLiteStore(path), **kwargs)

    def close(self) -> None:
        self.store.close()

    # -- reading -------------------------------------------------------------

    @property
    def size(self) -> int:
        return self.tree.size

    def root(self, size: int | None = None) -> bytes:
        return self.tree.root(size)

    def get(self, seq: int) -> Entry | None:
        row = self.store.get(seq)
        return Entry.from_body(row.body) if row else None

    def entries(self, start: int = 0, end: int | None = None, **filters: Any) -> Iterator[Entry]:
        for row in self.store.rows(start, end, **filters):
            yield Entry.from_body(row.body)

    def latest_checkpoint(self) -> str | None:
        return self.store.latest_checkpoint()

    def signed_consistency_proof(self, old_size: int, new_size: int) -> list[bytes] | None:
        """RFC 9162 consistency proof between two sizes no larger than the latest signed
        checkpoint, or None: unsigned growth is nobody's business yet."""
        with self._lock:
            note = self.store.latest_checkpoint()
            signed = int(note.split("\n", 2)[1]) if note else 0
            if not 1 <= old_size <= new_size <= signed:
                return None
            return self.tree.consistency_proof(old_size, new_size)

    # -- writing -------------------------------------------------------------

    def append(self, kind: str, data: Any, *, at: str | None = None) -> Entry:
        if not kind:
            raise ValueError("kind is required")
        with self._lock:
            seq = self.tree.size
            if self.store.next_seq() != seq:
                raise TamperDetected(
                    f"store has rows up to {self.store.next_seq() - 1}, expected {seq - 1}"
                )
            at = at or utcnow()
            body = make_body(seq, at, kind, data)
            lh = leaf_hash(body)
            self.store.append(Row(seq, at, kind, body, lh))
            self.tree.append_leaf_hash(lh)
            return Entry(seq, at, kind, json.loads(body)["data"], body, lh)

    def checkpoint(self, *, force: bool = False) -> str | None:
        """Sign the current tree head, store it and publish it to every anchor.

        Before signing, the writer checks that its tree still extends the
        newest checkpoint it can find. It never signs over a history that was
        changed underneath it. Returns None if nothing new needs sealing.
        """
        if self.signer is None:
            raise RuntimeError("ledger was opened without a signing key")
        with self._publish_lock:  # one checkpoint at a time, in order
            with self._lock:  # appends wait only for the guard and the signature
                latest = self._guard()
                if latest is not None and latest.size == self.size and not force:
                    return None
                note = Checkpoint(self.origin, self.size, self.root()).sign(self.signer)
                self.store.add_checkpoint(self.size, note, utcnow())
            for anchor in self.anchors:  # slow anchors (git push, webhooks) don't block capture
                try:
                    anchor.publish(note)
                    self.anchor_errors.pop(anchor.name, None)
                except Exception as exc:  # an anchor outage must not stop capture
                    self.anchor_errors[anchor.name] = f"{type(exc).__name__}: {exc}"
            return note

    def _guard(self) -> Checkpoint | None:
        """Fail closed: the newest checkpoint in every source must be ours and must match.

        A junk, untrusted or foreign checkpoint anywhere is treated as tampering,
        so an attacker can't make the writer ignore its own history.
        """
        candidates: list[tuple[str, Any]] = [("database", self.store.latest_checkpoint())]
        for anchor in self.anchors:
            if not getattr(anchor, "readable", True):
                continue
            try:
                rec = anchor.newest()
            except Exception as exc:
                raise TamperDetected(f"cannot read anchor {anchor.name}: {exc}") from exc
            if rec is not None:
                if rec.error or rec.text is None:
                    raise TamperDetected(f"anchor {anchor.name}: {rec.name}: {rec.error}")
                candidates.append((anchor.name, rec.text))
        newest: Checkpoint | None = None
        for source, note in candidates:
            if note is None:
                continue
            try:
                text, good = verify_note(note, *self.verifiers)
                cp = Checkpoint.parse_body(text)
            except (ValueError, TypeError) as exc:
                raise TamperDetected(f"{source} holds an unreadable checkpoint: {exc}") from exc
            if not good:
                raise TamperDetected(f"{source} holds a checkpoint no trusted key signed")
            if cp.origin != self.origin:
                raise TamperDetected(f"{source} holds a checkpoint for another log ({cp.origin!r})")
            if cp.size > self.size or self.tree.root(cp.size) != cp.root:
                raise TamperDetected(
                    f"history no longer matches the checkpoint at size {cp.size} in {source}; "
                    "refusing to sign. Run `flagtrail verify` to locate the change.")
            if newest is None or cp.size > newest.size:
                newest = cp
        return newest

    def verifier(self) -> Verifier:
        if self.signer is None:
            raise RuntimeError("ledger was opened without a signing key")
        return self.signer.verifier()
