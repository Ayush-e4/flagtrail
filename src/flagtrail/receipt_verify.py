"""Checking a receipt (see receipt.py): pure, offline, and fail closed.

A receipt answers, from signed entries alone, what one identity was served for
one flag over a period:

1. **Its own override, or proof it had none.** Each snapshot lists the identities
   with an override as VRF outputs; the receipt's VRF proof shows whether this
   identity is on that list, so an override can't be withheld, and nobody else
   on the list can be learnt or guessed.
2. **Everything else that decides it:** the flag, its split in allocation order,
   and every segment that overrides it, with that segment's rules. The verifier
   evaluates these as Flagsmith does (receipt_eval.py).

The identity's traits are stated by whoever made the receipt: they aren't in
the trail. The verdict lists which traits the outcome depended on.
"""

from __future__ import annotations

import functools
import re
from typing import Any

from .attest_verify import SNAPSHOT, _q, open_attestation
from .flagsmith import identities
from .ledger import ProofError, canonicalize, vrf
from .receipt_eval import Unsupported, _get, _utf16, check_traits, context, evaluate
from .receipt_portable import text_ok

FORMAT = "flagtrail-receipt-v1"
COUNTED = ("identity_overrides",)
_HEX = re.compile(r"(?:[0-9a-f]{2})+")


class _Withheld(Unsupported):
    """Already reported as a problem."""


def verify_receipt(bundle: Any, *verifiers: Any, expect: dict[str, Any] | None = None
                   ) -> dict[str, Any]:
    """The receipt's verdict, or ProofError (and only ProofError).

    ``expect`` may hold ``identity``, ``flag`` and ``environment``."""
    try:
        result = _verify(bundle, verifiers)
    except ProofError:
        raise
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as exc:
        raise ProofError(f"malformed receipt: {exc}") from exc
    if expect:
        _bind(result, expect)
    return result


def _bind(r: dict[str, Any], expect: dict[str, Any]) -> None:
    env = r["environment"]
    if expect.get("identity") is not None and expect["identity"] != r["identity"]["identifier"]:
        raise ProofError(f"this receipt is for identity {_q(r['identity']['identifier'])}, "
                         f"not {_q(expect['identity'])}")
    if expect.get("flag") is not None and expect["flag"] != r["flag"]:
        raise ProofError(f"this receipt is about flag {_q(r['flag'])}, not {_q(expect['flag'])}")
    names = {str(env["id"]), str(env["name"]), f"{env['project']}/{env['name']}"}
    if expect.get("environment") is not None and str(expect["environment"]).strip() not in names:
        raise ProofError(f"this receipt is about {env['project']}/{env['name']}, not "
                         f"{expect['environment']}")


def _identity(b: dict[str, Any]) -> dict[str, Any]:
    ident = b["identity"]
    if not isinstance(ident, dict) or not isinstance(ident.get("identifier"), str) \
            or not ident["identifier"]:
        raise ProofError("a receipt must name its identity")
    if set(ident) - {"identifier", "traits", "key"}:
        raise ProofError("unknown field in the receipt's identity")
    if "key" in ident and not (isinstance(ident["key"], str) and ident["key"]):
        raise ProofError("a stated identity key must be a non-empty string")
    if not text_ok(ident["identifier"]) or not text_ok(ident.get("key", "")):
        raise ProofError("the identity has characters a receipt can't evaluate")
    return {"identifier": ident["identifier"], "traits": check_traits(ident.get("traits", {})),
            **({"key": ident["key"]} if "key" in ident else {})}


@functools.lru_cache(maxsize=1 << 16)
def _beta(pk: str, pi: str, alpha: bytes) -> bytes | None:
    """A pure function, so blast radius checks each identity's proof once, not per snapshot."""
    return vrf.verify(bytes.fromhex(pk), bytes.fromhex(pi), alpha)


def _listed(state: dict[str, Any], flag: str, ident: str, env_id: int, proofs: Any,
            seq: int, problems: list[str]) -> Any:
    """This identity's override if it has one, None if it provably has none."""
    ev = state["eval"]
    pk = ev.get("index_key")
    mine = state["flags"][flag].get("identity_overrides") or {}
    pi = proofs.get(pk) if isinstance(proofs, dict) and isinstance(pk, str) else None
    beta = _beta(pk, pi, identities.alpha(env_id, ident)) \
        if isinstance(pi, str) and _HEX.fullmatch(pi) and _HEX.fullmatch(pk) else None
    if beta is None:
        raise Unsupported("no valid index proof for this identity, so an override can't be "
                          "ruled out")
    index = _get(_get(ev.get("flags"), flag), "identities") or []
    if not isinstance(mine, dict) or not isinstance(index, list) \
            or not all(isinstance(t, str) for t in index):
        raise Unsupported("a malformed identity index")
    if identities.tag(beta) in index:
        if ident not in mine:
            problems.append(f"snapshot {seq} withholds this identity's override")
            raise _Withheld
        if not isinstance(mine[ident], dict):
            raise Unsupported("a malformed identity override")
        return mine[ident]
    if ident in mine:
        raise Unsupported("an override shown for this identity isn't in the snapshot's index")
    return None


def _served(e: dict[str, Any], flag: str, ident: dict[str, Any], env: dict[str, Any],
            proofs: Any, problems: list[str], read: set[str]) -> dict[str, Any] | None:
    state, seq = e["data"].get("state"), e["seq"]
    try:
        if not isinstance(state, dict) or not isinstance(state.get("eval"), dict) \
                or not isinstance((state.get("flags") or {}).get(flag), dict):
            raise Unsupported("it does not disclose the flag's evaluation keys")
        settings = state.get("settings")
        if _get(settings, "use_identity_overrides_in_local_eval") is not True:
            problems.append(f"snapshot {seq} doesn't show Flagsmith including identity overrides "
                            "in what flagtrail records, so an override can't be ruled out")
        override = _listed(state, flag, ident["identifier"], env["id"], proofs, seq, problems)
        if override is not None:
            if override.get("variants"):
                raise Unsupported("an identity override with variants")
            return {"enabled": override.get("enabled") is True, "value": override.get("value"),
                    "reason": "IDENTITY_OVERRIDE"}
        if _get(settings, "use_identity_composite_key_for_hashing") is True:
            key = f"{state['eval'].get('env_key')}_{ident['identifier']}"
        elif "key" in ident:
            key = ident["key"]  # Flagsmith hashes by its internal identity id here
        else:
            raise Unsupported("Flagsmith hashes this environment's identities by internal id: "
                              "state it as the identity key")
        ctx, used = context(state, flag, env["name"], {
            "identifier": ident["identifier"], "key": key, "traits": ident["traits"]})
        read |= used
        return evaluate(ctx, flag)
    except _Withheld:
        return None
    except Unsupported as exc:
        problems.append(f"snapshot {seq} can't be evaluated: {exc}")
        return None


def _verify(b: Any, verifiers: tuple[Any, ...]) -> dict[str, Any]:
    if not isinstance(b, dict) or b.get("format") != FORMAT:
        raise ProofError("not a flagtrail receipt")
    ident = _identity(b)
    att, entries = open_attestation(b["attestation"], verifiers, COUNTED)
    flag, env = att["flag"], att["environment"]
    problems, served, read = list(att["problems"]), [], set()  # type: ignore[var-annotated]
    last = b""
    for e in entries:
        d = e["data"]
        if e["kind"] != SNAPSHOT or not isinstance(d, dict) or d.get("environment_id") != env["id"] \
                or type(d.get("environment_id")) is not type(env["id"]):
            continue
        now = _served(e, flag, ident, env, b.get("index_proofs"), problems, read)
        if canonicalize(now) != last:  # as JSON: true is not 1
            served.append({"seq": e["seq"], "at": e["at"], "served": now})
            last = canonicalize(now)
    return {
        "format": FORMAT, "origin": att["origin"], "signed_size": att["signed_size"],
        "identity": ident, "flag": flag, "environment": env, "window": att["window"],
        "served": served, "traits_used": sorted(read, key=_utf16),
        "traits_unstated": sorted(read - set(ident["traits"]), key=_utf16),  # read as not set
        "complete": not problems, "problems": problems,
        "entries_checked": att["entries_checked"], "alerts_in_period": att["alerts_in_period"],
        "covers": att["covers"],
    }
