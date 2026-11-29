"""What the MCP tools do: read a running flagtrail's API, check its proofs locally.

Nothing here trusts the server for a verdict. Proofs are checked against the
origin and keys pinned in this process. With a witness file, every proof is
also tied to a checkpoint the witness has seen grow append-only, which catches
a host owner who re-signs a rewritten history with the real key.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
from typing import Any, ClassVar

from . import http, posture
from .attest import verify_attestation
from .ledger import (
    Checkpoint,
    ProofError,
    Verifier,
    WitnessFile,
    verify_consistency_bundle,
    verify_inclusion_bundle,
)
from .ledger.proofs import CONSISTENCY_FORMAT
from .mcp_window import from_first_snapshot
from .witness import witness

MAX_LIMIT = 200
MAX_BYTES = 16 * 1024 * 1024


class TrailAPIError(RuntimeError):
    def __init__(self, path: str, code: int, detail: str) -> None:
        super().__init__(f"flagtrail API {path}: HTTP {code}: {detail}")
        self.code = code


class TrailClient:
    """The flagtrail HTTP API. The token only goes to the configured server, and
    only over https unless that server is on this machine (or http is allowed)."""

    def __init__(self, base_url: str, token: str | None, timeout: float = 15.0,
                 allow_http: bool = False) -> None:
        self.base = http.check_url(base_url.rstrip("/"))
        scheme, host, _ = http.origin(self.base)
        if token and scheme == "http" and host not in posture.LOOPBACK and not allow_http:
            raise ValueError(f"refusing to send the API token over plain http to {host}; use https "
                             "or set FLAGTRAIL_MCP_ALLOW_HTTP=1 on a trusted network")
        self.token, self.timeout = token, timeout

    def raw(self, path: str, payload: Any = None) -> bytes:
        headers = {"Authorization": f"Bearer {self.token}"} if self.token else {}
        body = None if payload is None else json.dumps(payload).encode()
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            return http.request(f"{self.base}{path}", method="GET" if body is None else "POST",
                                body=body, headers=headers, timeout=self.timeout,
                                max_bytes=MAX_BYTES)
        except urllib.error.HTTPError as exc:
            try:
                detail = str(json.loads(exc.read(4096)).get("detail"))[:300]
            except (ValueError, AttributeError, OSError):
                detail = str(exc.reason)
            raise TrailAPIError(path, exc.code, detail) from None

    def get(self, path: str, **params: Any) -> Any:
        query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        return json.loads(self.raw(path + (f"?{query}" if query else "")))


def _limit(n: int) -> int:
    return max(1, min(int(n), MAX_LIMIT))


def _alert(e: dict[str, Any]) -> dict[str, Any]:
    d = e.get("data") or {}
    return {"seq": e["seq"], "at": e["at"], "code": d.get("code"), "severity": d.get("severity"),
            "title": d.get("title"), "detail": d.get("detail"), "about_seq": d.get("about")}


KEEP = ("actor", "environment", "project", "feature", "before", "after", "changed", "event",
        "changes", "explained_by", "log", "audit_id", "freshness")  # snapshots and audit records too


def _change(e: dict[str, Any]) -> dict[str, Any]:
    d = e.get("data") or {}
    return {"seq": e["seq"], "at": e["at"], "kind": e["kind"], "tampered": e.get("tampered"),
            **{k: d[k] for k in KEEP if k in d}}


class Tools:
    """Tool implementations, separate from MCP wiring so they can be tested directly."""

    def __init__(self, client: TrailClient, origin: str | None, keys: list[str],
                 witness_file: str | None = None) -> None:
        self.client, self.origin = client, origin
        self.verifiers = [Verifier.parse(k) for k in keys]
        self.witness = WitnessFile(witness_file) if witness_file else None

    def trail_status(self) -> dict[str, Any]:
        s = self.client.get("/api/status")
        verified = s.get("verified") or {}
        return {
            "intact": s.get("ok"),  # None: not verified yet (just started); retry shortly
            "origin": s.get("origin"), "entries": s.get("size"),
            "sealed": verified.get("sealed_size"), "problems": verified.get("problems", [])[:20],
            "signing_paused": s.get("sealing_blocked"), "last_error": s.get("last_error"),
            "anchors": s.get("anchors"), "posture": s.get("posture"),
            "environments": s.get("environments"),
            "origin_matches_pinned": None if self.origin is None else s.get("origin") == self.origin,
        }

    def list_alerts(self, limit: int = 20) -> list[dict[str, Any]]:
        page = self.client.get("/api/entries", kind="flagtrail.alert", limit=_limit(limit))
        return [_alert(e) for e in page["entries"]]

    def recent_changes(self, limit: int = 20) -> list[dict[str, Any]]:
        page = self.client.get("/api/entries", kind="flagsmith.flag", limit=_limit(limit))
        return [_change(e) for e in page["entries"]]

    def flag_history(self, flag: str, environment: str | None = None,
                     limit: int = 50) -> list[dict[str, Any]]:
        path = f"/api/flags/{urllib.parse.quote(flag, safe='')}/history"
        hist = self.client.get(path, environment=environment, limit=_limit(limit))
        return [_change(e) for e in hist.get("history", [])]

    def state_at(self, environment: str, time: str) -> dict[str, Any]:
        r = self.client.get("/api/at", environment=environment, time=time)
        r.pop("proof", None)  # large; verify_entry(snapshot_seq) checks it
        return dict(r)

    def what_changed(self, environment: str, start: str, end: str | None = None) -> dict[str, Any]:
        return dict(self.client.get("/api/diff", environment=environment, **{"from": start, "to": end}))

    def get_entry(self, seq: int) -> dict[str, Any]:
        return dict(self.client.get(f"/api/entries/{int(seq)}"))

    NO_TRUST: ClassVar[dict[str, Any]] = {
        "verified": False, "reason": "no pinned trust: set FLAGTRAIL_ORIGIN and "
        "FLAGTRAIL_TRUSTED_KEYS for the MCP server (the values `flagtrail init` printed)"}

    @from_first_snapshot
    def proven_flag_timeline(self, environment: str, flag: str, start: str,
                             end: str | None = None) -> dict[str, Any]:
        """Fetch an attestation and check it here: the flag's complete served history."""
        if not self.verifiers or not self.origin:
            return dict(self.NO_TRUST)
        try:
            bundle = self.client.get("/api/attest", environment=environment, flag=flag,
                                     **{"from": start, "to": end})
        except TrailAPIError as exc:
            if exc.code not in (404, 422):
                raise
            return {"verified": False, "reason": str(exc)}
        try:
            if bundle.get("origin") != self.origin:
                raise ProofError(f"attestation is for log {bundle.get('origin')!r}")
            result = verify_attestation(bundle, *self.verifiers, expect={  # the question asked
                "flag": flag, "environment": environment, "from": start, "to": end})
            witnessed, note = self._witnessed(bundle["checkpoint"])
        except (ProofError, ValueError, TrailAPIError, AttributeError, TypeError, KeyError) as exc:
            return {"verified": False, "reason": f"ATTESTATION REJECTED: {exc}"}
        meaning = ("every entry from the snapshot before the window to the end of it was checked; "
                   + ("the timeline is complete" if result["complete"] else
                      "the timeline is NOT complete, see problems"))
        meaning += "" if witnessed else f". Not witnessed: {note}"
        return {"verified": True, "witnessed": witnessed, **result, "meaning": meaning}

    def verify_entry(self, seq: int) -> dict[str, Any]:
        if not self.verifiers or not self.origin:
            return dict(self.NO_TRUST)
        try:
            bundle = self.client.get(f"/api/entries/{int(seq)}/proof")
        except TrailAPIError as exc:
            if exc.code != 404:
                raise
            return {"verified": False, "reason": "no proof yet: entries are signed within "
                    "seconds, try again shortly"}
        try:
            if bundle.get("origin") != self.origin:
                raise ProofError(f"proof is for log {bundle.get('origin')!r}, not {self.origin!r}")
            entry = verify_inclusion_bundle(bundle, *self.verifiers)
            if entry.get("seq") != int(seq):
                raise ProofError("proof is for another entry")
            witnessed, note = self._witnessed(bundle["checkpoint"])
        except (ProofError, ValueError, TrailAPIError, AttributeError, TypeError, KeyError) as exc:
            return {"verified": False, "reason": f"PROOF REJECTED: {exc}"}
        meaning = ("this exact entry is in the log signed by a pinned key, unchanged since it was "
                   "signed")
        meaning += (", and that log only ever grew since this witness first saw it" if witnessed
                    else f". Not witnessed: {note}")
        return {"verified": True, "witnessed": witnessed, "origin": self.origin,
                "tree_size": bundle.get("tree_size"), "entry": entry, "meaning": meaning}

    def _witnessed(self, note: str) -> tuple[bool, str]:
        """Advance the witness, then prove the proof's checkpoint is part of what it holds."""
        if self.witness is None:
            return False, ("whoever holds the signing key could have re-signed a rewritten "
                           "history; set FLAGTRAIL_WITNESS_FILE to rule that out")
        result = witness(self.client.raw, self.witness, self.verifiers, self.origin or "")
        if not result.ok:
            raise ProofError(f"witness check failed, {result.code}: {result.message}")
        if result.code == "FIRST_SEEN":  # nothing earlier to hold the log to: trust on first use
            return False, ("this witness has just started (no earlier history to compare with); "
                           "later checks are covered. If its state file should exist, find out why "
                           "it doesn't")
        held = self.witness.newest()
        held_note = held.text if held and held.text else ""
        cp = Checkpoint.verify(note, *self.verifiers)
        top = Checkpoint.verify(held_note, *self.verifiers)
        if cp.size > top.size:
            raise ProofError("the proof's checkpoint is newer than the witnessed log")
        if cp.size == top.size:
            if cp.root != top.root:
                raise ProofError("the proof's checkpoint conflicts with the witnessed log (a fork)")
            return True, ""
        reply = self.client.get("/api/consistency", **{"from": cp.size, "to": top.size})
        verify_consistency_bundle({"format": CONSISTENCY_FORMAT, "old": note, "new": held_note,
                                   "proof": reply.get("proof")}, *self.verifiers)
        return True, ""
