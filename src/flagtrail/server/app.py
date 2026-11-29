"""HTTP server: Flagsmith webhooks in, dashboard and verification API out.

Open without a token: the signed webhook receiver, ``/healthz`` and the latest
signed checkpoint and consistency proofs (hashes only, public by design so
witnesses can check the log only ever grows). Everything
else needs ``Authorization: Bearer $FLAGTRAIL_API_TOKEN``. The server refuses to
start on a non-loopback address without one (see ``runtime.check_access``).
"""

from __future__ import annotations

import base64
import hmac
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles

from .. import __version__
from ..flagsmith.webhooks import SIGNATURE_HEADER, MalformedWebhook, WebhookError
from ..runtime import Runtime
from .api import add_api_routes

STATIC = Path(__file__).parent / "static"
MAX_WEBHOOK_BYTES = 1_000_000
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; "
                               "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    "Cross-Origin-Opener-Policy": "same-origin",
}


async def read_capped(request: Request, limit: int) -> bytes:
    """Read a body without ever holding more than ``limit`` bytes."""
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > limit):
        raise HTTPException(413, "payload too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise HTTPException(413, "payload too large")
    return bytes(body)


def create_app(rt: Runtime, *, start_watcher: bool = True) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
        if start_watcher:
            rt.start()
        yield
        if start_watcher:
            rt.stop()

    docs = rt.config.demo  # the API schema is only published in demo mode
    app = FastAPI(title="flagtrail", version=__version__, lifespan=lifespan,
                  docs_url="/api/docs" if docs else None, redoc_url=None,
                  openapi_url="/api/openapi.json" if docs else None)

    @app.middleware("http")
    async def headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        elif request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"  # an upgrade must never mix old and new code
        return response

    def auth(request: Request) -> None:
        token = rt.config.api_token
        if not token:
            return
        given = request.headers.get("authorization", "").removeprefix("Bearer ").strip()
        if not hmac.compare_digest(given.encode(), token.encode()):
            raise HTTPException(401, "missing or bad API token",
                                headers={"WWW-Authenticate": "Bearer"})

    @app.post("/webhooks/flagsmith", status_code=202)
    async def webhook(request: Request) -> dict[str, Any]:
        body = await read_capped(request, MAX_WEBHOOK_BYTES)
        try:
            entry = rt.recorder.ingest_webhook(body, request.headers.get(SIGNATURE_HEADER))
        except MalformedWebhook as exc:
            raise HTTPException(400, str(exc)) from exc
        except WebhookError as exc:
            raise HTTPException(401, str(exc)) from exc
        if entry is None:  # 2xx so Flagsmith stops retrying, but nothing is recorded
            return {"duplicate": True}
        return {"seq": entry.seq, "kind": entry.kind}

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        report = rt.watcher.report
        return {"ok": report.ok if report else None, "version": __version__}

    @app.get("/api/checkpoint", response_class=PlainTextResponse)
    def checkpoint() -> str:
        note = rt.ledger.latest_checkpoint()
        if note is None:
            raise HTTPException(404, "not sealed yet")
        return note

    @app.get("/api/consistency")
    def consistency(start: int = Query(alias="from", ge=1),
                    end: int = Query(alias="to", ge=1)) -> dict[str, Any]:
        """Proof that the log at size ``to`` extends the log at size ``from``: hashes only,
        so public like the checkpoint. Witnesses pair it with checkpoints they hold."""
        proof = rt.ledger.signed_consistency_proof(start, end)
        if proof is None:
            raise HTTPException(404, "no such signed sizes in this log")
        return {"from": start, "to": end, "proof": [base64.b64encode(h).decode() for h in proof]}

    add_api_routes(app, rt, [Depends(auth)])
    if (STATIC / "index.html").is_file():  # the dashboard is optional: the API works without it
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC / "index.html")

    return app
