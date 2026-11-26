"""HTTP server: Flagsmith webhooks in, dashboard and verification API out."""

from __future__ import annotations

import hmac
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .. import __version__, queries
from ..attacks import ATTACKS, run_attack
from ..flagsmith.webhooks import SIGNATURE_HEADER, WebhookError
from ..ledger import inclusion_bundle
from ..ledger.proofs import ProofError
from ..runtime import Runtime
from .status import metrics, status

STATIC = Path(__file__).parent / "static"
MAX_WEBHOOK_BYTES = 1_000_000


def create_app(rt: Runtime, *, start_watcher: bool = True) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        if start_watcher:
            rt.start()
        yield
        if start_watcher:
            rt.stop()

    app = FastAPI(title="flagtrail", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs", openapi_url="/api/openapi.json")

    def auth(request: Request) -> None:
        token = rt.config.api_token
        if not token:
            return
        given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "missing or bad API token")

    guarded = [Depends(auth)]

    @app.post("/webhooks/flagsmith", status_code=202)
    async def webhook(request: Request) -> dict[str, Any]:
        body = await request.body()
        if len(body) > MAX_WEBHOOK_BYTES:
            raise HTTPException(413, "payload too large")
        try:
            entry = rt.recorder.ingest_webhook(body, request.headers.get(SIGNATURE_HEADER))
        except WebhookError as exc:
            raise HTTPException(401, str(exc)) from exc
        if entry is None:  # 2xx so Flagsmith stops retrying, but nothing is recorded
            return {"duplicate": True}
        return {"seq": entry.seq, "kind": entry.kind}

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"ok": True, "version": __version__, "size": rt.ledger.size}

    @app.get("/metrics", response_class=PlainTextResponse, dependencies=guarded)
    def prometheus() -> str:
        return metrics(rt)

    @app.get("/api/status", dependencies=guarded)
    def api_status() -> dict[str, Any]:
        return status(rt)

    @app.get("/api/entries", dependencies=guarded)
    def entries(limit: int = 100, before: int | None = None, kind: str | None = None) -> dict[str, Any]:
        limit = max(1, min(limit, 500))
        end = before if before is not None else None
        rows = rt.ledger.store.rows(0, end, kind=kind, newest_first=True, limit=limit)
        tampered = rt.watcher.report.tampered_seqs() if rt.watcher.report else set()
        sealed = rt.watcher.report.sealed_size if rt.watcher.report else 0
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
        e = rt.ledger.get(seq)
        if e is None:
            raise HTTPException(404, "no such entry")
        return e.to_dict()

    @app.get("/api/entries/{seq}/proof", dependencies=guarded)
    def proof(seq: int) -> JSONResponse:
        try:
            bundle = inclusion_bundle(rt.ledger, seq)
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        return JSONResponse(bundle, headers={
            "Content-Disposition": f'attachment; filename="flagtrail-proof-{seq}.json"'})

    @app.get("/api/at", dependencies=guarded)
    def at(environment: str, time: str) -> dict[str, Any]:
        result = queries.state_at(rt.ledger, environment, time)
        if result is None:
            raise HTTPException(404, "no snapshot of that environment before that time")
        return result

    @app.get("/api/flags/{flag}/history", dependencies=guarded)
    def history(flag: str, environment: str | None = None) -> dict[str, Any]:
        return {"flag": flag, "history": queries.flag_history(rt.ledger, flag, environment)}

    @app.get("/api/checkpoint", response_class=PlainTextResponse)
    def checkpoint() -> str:
        note = rt.ledger.latest_checkpoint()
        if note is None:
            raise HTTPException(404, "not sealed yet")
        return note

    @app.get("/api/export", dependencies=guarded)
    def export(start: str | None = None, end: str | None = None) -> JSONResponse:
        report = rt.watcher.verify()
        pack = queries.evidence_pack(rt.ledger, report, [v.encode() for v in rt.verifiers],
                                     start, end)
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
        return run_attack(rt.ledger, name, rt.verifiers, rt.anchors)

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    return app
