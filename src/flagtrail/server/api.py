"""The authenticated read API. Every route is bounded: no request can make the
server read, compute or copy an unbounded amount."""

from __future__ import annotations

import threading
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.params import Depends
from fastapi.responses import JSONResponse, PlainTextResponse

from .. import attest, incident, queries
from .. import experiment as exp
from .. import postmortem as pm
from .. import receipt as rcpt
from ..attacks import ATTACKS, run_attack
from ..ledger import disclose, inclusion_bundle
from ..ledger.proofs import ProofError
from ..runtime import Runtime
from .status import metrics, status

MAX_ATTACK_DB_BYTES = 256 * 1024 * 1024  # the gallery copies the trail; keep that bounded
TEXT = Query(max_length=500)
REVEAL = Query(None, max_length=50)  # at most 50 paths


def _one_at_a_time(lock: threading.Lock, what: str) -> None:
    if not lock.acquire(blocking=False):
        raise HTTPException(429, f"another {what} is already running; try again shortly")


def add_api_routes(app: FastAPI, rt: Runtime, guarded: list[Depends]) -> None:
    export_lock, attack_lock, attest_lock = threading.Lock(), threading.Lock(), threading.Lock()

    @app.get("/metrics", response_class=PlainTextResponse, dependencies=guarded)
    def prometheus() -> str:
        return metrics(rt)

    @app.get("/api/status", dependencies=guarded)
    def api_status() -> dict[str, Any]:
        return status(rt)

    @app.get("/api/entries", dependencies=guarded)
    def entries(limit: int = Query(100, ge=1, le=500), before: int | None = Query(None, ge=0),
                kind: str | None = Query(None, max_length=100)) -> dict[str, Any]:
        rows = rt.ledger.store.rows(0, before, kind=kind, newest_first=True, limit=limit)
        report = rt.watcher.report
        tampered = report.tampered_seqs() if report else set()
        sealed = report.sealed_size if report else 0
        out = []
        for r in rows:
            try:
                e = queries.summarize(rt.ledger.get(r.seq).to_dict())  # type: ignore[union-attr]
            except Exception:
                e = {"seq": r.seq, "at": r.at, "kind": r.kind, "data": None, "corrupt": True}
            e["tampered"] = r.seq in tampered
            e["sealed"] = r.seq < sealed
            out.append(e)
        return {"entries": out, "size": rt.ledger.size}

    @app.get("/api/entries/{seq}", dependencies=guarded)
    def entry(seq: int) -> dict[str, Any]:
        try:
            e = rt.ledger.get(seq) if seq >= 0 else None
        except (ValueError, KeyError, TypeError):
            raise HTTPException(409, "entry is corrupt; run a verification") from None
        if e is None:
            raise HTTPException(404, "no such entry")
        return e.to_dict()

    @app.get("/api/entries/{seq}/proof", dependencies=guarded)
    def proof(seq: int, reveal: list[str] | None = REVEAL) -> JSONResponse:
        """``reveal`` (repeatable): disclose only these paths of the entry's data."""
        try:
            paths = [disclose.parse_path(p[:500]) for p in reveal] if reveal else None
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        try:
            bundle = inclusion_bundle(rt.ledger, seq, paths)
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError:  # Entry.from_row: the row is damaged
            raise HTTPException(409, "entry is corrupt; run a verification") from None
        return JSONResponse(bundle, headers={
            "Content-Disposition": f'attachment; filename="flagtrail-proof-{int(seq)}.json"'})

    @app.get("/api/at", dependencies=guarded)
    def at(environment: str = TEXT, time: str = Query(max_length=64)) -> dict[str, Any]:
        try:
            result = queries.state_at(rt.ledger, environment, time)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if result is None:
            raise HTTPException(404, "no snapshot of that environment before that time")
        return result

    @app.get("/api/diff", dependencies=guarded)
    def state_diff(environment: str = TEXT, start: str = Query(alias="from", max_length=64),
                   end: str | None = Query(None, alias="to", max_length=64)) -> dict[str, Any]:
        try:
            result = incident.state_diff(rt.ledger, environment, start, end)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        if result is None:
            raise HTTPException(404, "no snapshot of that environment at one of those times")
        return result

    @app.get("/api/attest", dependencies=guarded)
    def attestation(environment: str = TEXT, flag: str = Query(max_length=500),
                    start: str = Query(alias="from", max_length=64),
                    end: str | None = Query(None, alias="to", max_length=64),
                    segments: bool = False, identities: bool = False) -> JSONResponse:
        _one_at_a_time(attest_lock, "attestation")
        try:
            bundle = attest.attestation(rt.ledger, environment, flag, start, end,
                                        segments=segments, identities=identities)
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            attest_lock.release()
        return JSONResponse(bundle, headers={
            "Content-Disposition": 'attachment; filename="flagtrail-attestation.json"'})

    @app.get("/api/experiments/proof", dependencies=guarded)
    def experiment_proof(environment: str = TEXT,
                         experiment: str = Query(max_length=500)) -> JSONResponse:
        _one_at_a_time(attest_lock, "attestation")
        try:
            bundle = exp.experiment_proof(rt.ledger, environment, experiment)
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            attest_lock.release()
        return JSONResponse(bundle, headers={
            "Content-Disposition": 'attachment; filename="flagtrail-experiment.json"'})

    @app.get("/api/receipts", dependencies=guarded)
    def receipt(environment: str = TEXT, flag: str = Query(max_length=500),
                identity: str = Query(max_length=500),
                start: str = Query(alias="from", max_length=64),
                end: str | None = Query(None, alias="to", max_length=64)) -> JSONResponse:
        """Traits are not taken here: a receipt states them, and the verifier shows
        which ones the outcome depended on."""
        _one_at_a_time(attest_lock, "attestation")
        try:
            bundle = rcpt.receipt(rt.ledger, environment, flag, identity, start, end)
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            attest_lock.release()
        return JSONResponse(bundle, headers={
            "Content-Disposition": 'attachment; filename="flagtrail-receipt.json"'})

    @app.get("/api/postmortem", dependencies=guarded)
    def postmortem(environment: str = TEXT, start: str = Query(alias="from", max_length=64),
                   end: str | None = Query(None, alias="to", max_length=64)) -> JSONResponse:
        _one_at_a_time(attest_lock, "attestation")
        try:
            bundle = pm.postmortem(rt.ledger, environment, start, end)
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            attest_lock.release()
        return JSONResponse(bundle, headers={
            "Content-Disposition": 'attachment; filename="flagtrail-postmortem.json"'})

    @app.get("/api/flags/{flag}/history", dependencies=guarded)
    def history(flag: str, environment: str | None = Query(None, max_length=500),
                limit: int = Query(50, ge=1, le=500)) -> dict[str, Any]:
        if len(flag) > 1000:
            raise HTTPException(422, "flag name too long")
        return {"flag": flag, "history": queries.flag_history(rt.ledger, flag, environment, limit)}

    @app.get("/api/export", dependencies=guarded)
    def export(start: str | None = Query(None, max_length=64),
               end: str | None = Query(None, max_length=64)) -> JSONResponse:
        _one_at_a_time(export_lock, "export")
        try:
            report = rt.watcher.verify()
            pack = queries.evidence_pack(rt.ledger, report, [v.encode() for v in rt.verifiers],
                                         start, end)
        except OverflowError as exc:
            raise HTTPException(413, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            export_lock.release()
        return JSONResponse(pack, headers={
            "Content-Disposition": 'attachment; filename="flagtrail-evidence.json"'})

    @app.get("/api/attacks", dependencies=guarded)
    def attacks() -> dict[str, Any]:
        return {"enabled": rt.config.demo,
                "attacks": [{"id": k, "title": t} for k, (t, _) in ATTACKS.items()]}

    @app.post("/api/attacks/{name}", dependencies=guarded)
    def attack(name: str) -> dict[str, Any]:
        if not rt.config.demo:
            raise HTTPException(403, "attack gallery is disabled; set FLAGTRAIL_DEMO=1")
        if name not in ATTACKS:
            raise HTTPException(404, "unknown attack")
        if rt.config.db_path.stat().st_size > MAX_ATTACK_DB_BYTES:
            raise HTTPException(413, "the trail is too large to copy for a demo attack")
        _one_at_a_time(attack_lock, "attack")
        try:
            return run_attack(rt.ledger, name, rt.verifiers, rt.anchors)
        finally:
            attack_lock.release()
