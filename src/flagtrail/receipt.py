"""Receipts: prove what one identity was served for one flag, and nothing else.

    flagtrail receipt Production new_pricing customer-4821 --at 2026-11-26T14:02Z

A receipt is an attestation of the flag (every entry of the period, so nothing
can be left out) that also opens, in each snapshot of the environment:

* the flag's hashing key and variants in allocation order, and the index of
  identities with an override on it (VRF outputs: a count, never names);
* every segment that overrides the flag: its rules, id and override key;
* this identity's own override, if it has one;
* the two settings that decide how identities are hashed and seen;

plus a VRF proof for this identity, which settles whether it is in the index.
Other flags, identities, segments, actors and environments stay salted digests.
receipt_verify.py turns it into a verdict.
"""

from __future__ import annotations

from typing import Any

from .attest import attestation
from .flagsmith import identities
from .ledger import Entry, Ledger, ProofError, vrf
from .ledger.disclose import Path
from .receipt_eval import check_traits
from .receipt_verify import COUNTED, FORMAT, verify_receipt

SETTINGS = ("use_identity_overrides_in_local_eval", "use_identity_composite_key_for_hashing")


def opened(e: Entry, flag: str, who: set[str], keys_seen: set[str],
           seen: list[bool]) -> list[Path]:
    """What a receipt (or blast radius) opens in one snapshot to evaluate ``flag`` for the
    identities ``who``; notes each index key, and whether the flag existed."""
    state = e.data.get("state") or {}
    f = (state.get("flags") or {}).get(flag) or {}
    seen.append(bool(f))
    out: list[Path] = [("state", "settings", s) for s in SETTINGS]
    ev = state.get("eval")
    if isinstance(ev, dict):
        out += [("state", "eval", "env_key"), ("state", "eval", "index_key"),
                ("state", "eval", "flags", flag)]
        if isinstance(ev.get("index_key"), str):
            keys_seen.add(ev["index_key"])
        for s in f.get("segment_overrides") or {}:
            out += [("state", "segments", s), ("state", "eval", "segments", s, "key"),
                    ("state", "eval", "segments", s, "overrides", flag)]
    out += [("state", "flags", flag, "identity_overrides", i)
            for i in sorted(who & set(f.get("identity_overrides") or {}))]
    return out


def receipt(ledger: Ledger, environment: str, flag: str, identifier: str, start: str,
            end: str | None = None, *, traits: dict[str, Any] | None = None,
            key: str | None = None) -> dict[str, Any]:
    """``traits`` (and ``key``, where Flagsmith hashes by internal identity id) are
    stated by the caller: the trail doesn't hold them."""
    if ledger.signer is None:
        raise ProofError("receipts need the trail's signing key: the identity index is keyed by it")
    if not identifier:
        raise ValueError("name the identity")
    traits = check_traits(dict(traits or {}))
    sk = identities.secret(ledger.signer)
    keys_seen: set[str] = set()
    seen: list[bool] = []

    def extra(e: Entry) -> list[Path]:
        return opened(e, flag, {identifier}, keys_seen, seen)

    att = attestation(ledger, environment, flag, start, end, segments=True, count=COUNTED,
                      extra=extra)
    if not any(seen):
        raise ProofError(f"{environment!r} had no flag {flag!r} in that period")
    mine = vrf.public_key(sk).hex()
    proofs = {mine: identities.prove(sk, att["environment_id"], identifier)} \
        if mine in keys_seen else {}  # snapshots indexed under an older key stay unprovable
    ident: dict[str, Any] = {"identifier": identifier, "traits": traits}
    if key is not None:
        ident["key"] = key
    return {"format": FORMAT, "identity": ident, "index_proofs": proofs, "attestation": att}


__all__ = ["FORMAT", "receipt", "verify_receipt"]
