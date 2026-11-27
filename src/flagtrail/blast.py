"""Blast radius: what a population was served for one flag over a window, and for how long.

    flagtrail blast Production new_checkout --from 2026-11-26T02:00Z --to 2026-11-26T02:30Z

A receipt for many identities at once (see receipt.py): one attestation of the
flag that also opens, in each snapshot, what Flagsmith's evaluation needs (the
flag's keys and split, its overriding segments with their rules, two settings)
and the population's own identity overrides; plus a VRF proof per identity,
which settles whether it has an override. Other identities, flags, segments
and environments stay salted digests. blast_verify.py counts who got what.
"""

from __future__ import annotations

from typing import Any

from .attest import attestation
from .blast_verify import FORMAT, MAX_IDENTITIES, verify_blast
from .flagsmith import identities
from .ledger import Entry, Ledger, ProofError, vrf
from .ledger.disclose import Path
from .receipt import opened
from .receipt_eval import check_traits
from .receipt_verify import COUNTED


def blast(ledger: Ledger, environment: str, flag: str, start: str, end: str | None,
          people: list[dict[str, Any]], source: str) -> dict[str, Any]:
    """``people``: [{identifier, traits, key?}], stated by the caller (``source`` says how)."""
    if ledger.signer is None:
        raise ProofError("a blast radius needs the trail's signing key: the identity index is "
                         "keyed by it")
    if not 1 <= len(people) <= MAX_IDENTITIES:
        raise ValueError(f"a population has 1 to {MAX_IDENTITIES} identities")
    pop = [{"identifier": p["identifier"], "traits": check_traits(dict(p.get("traits") or {})),
            **({"key": str(p["key"])} if p.get("key") is not None else {})} for p in people]
    who = {p["identifier"] for p in pop}
    if len(who) != len(pop):
        raise ValueError("an identity is listed twice")
    sk = identities.secret(ledger.signer)
    keys_seen: set[str] = set()
    seen: list[bool] = []

    def extra(e: Entry) -> list[Path]:
        return opened(e, flag, who, keys_seen, seen)

    att = attestation(ledger, environment, flag, start, end, segments=True, count=COUNTED,
                      extra=extra)
    if not any(seen):
        raise ProofError(f"{environment!r} had no flag {flag!r} in that period")
    mine = vrf.public_key(sk).hex()
    proofs = {p["identifier"]: {mine: identities.prove(sk, att["environment_id"], p["identifier"])}
              for p in pop} if mine in keys_seen else {}
    return {"format": FORMAT, "population": {"source": source, "identities": pop},
            "index_proofs": proofs, "attestation": att}


__all__ = ["FORMAT", "blast", "verify_blast"]
