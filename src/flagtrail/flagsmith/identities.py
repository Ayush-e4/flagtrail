"""A private index of the identities that have overrides, for per-user receipts.

Each snapshot lists, for every flag, ``VRF(key, environment + identifier)`` for
the identities with an override on it. Only flagtrail's key can compute these,
so the list reveals how many there are and nothing about who. A receipt for
one identity carries a VRF proof for it, which settles whether it is on the
list: whether it had an override, without naming anyone else.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Any

from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from ..ledger import canonicalize, vrf

LABEL = b"flagtrail-identity-index-v1\x00"


def secret(signer: Any) -> bytes:
    """The index key, derived from (and only from) the log's signing key."""
    seed = signer.private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    return hashlib.sha512(LABEL + seed).digest()[:32]


def alpha(env_id: int, identifier: str) -> bytes:
    return canonicalize(["flagtrail-identity-v1", env_id, identifier])


def tag(beta: bytes) -> str:
    """An index entry: the first 128 bits of the VRF output."""
    return beta[:16].hex()


@lru_cache(maxsize=65536)
def _tag(sk: bytes, env_id: int, identifier: str) -> str:
    return tag(vrf.output(sk, alpha(env_id, identifier)))


def index(state: dict[str, Any], sk: bytes, env_id: int) -> dict[str, Any]:
    """The state with ``eval.index_key`` and each flag's ``eval.flags.F.identities``."""
    ev = {**state["eval"], "index_key": vrf.public_key(sk).hex()}
    flags = {f: dict(v) for f, v in ev["flags"].items()}
    for name, flag in state["flags"].items():
        who = flag.get("identity_overrides") or {}
        if who:
            flags.setdefault(name, {})["identities"] = sorted(_tag(sk, env_id, i) for i in who)
    return {**state, "eval": {**ev, "flags": flags}}


def prove(sk: bytes, env_id: int, identifier: str) -> str:
    return vrf.prove(sk, alpha(env_id, identifier)).hex()
