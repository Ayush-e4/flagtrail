"""Coppervale (a business bank) and Pinewick (a furniture store): two fictional
apps that read their features from Flagsmith, so the demo can show what a silent
flag change does to real customers. Served together on :8090, with a start page
that explains the demo."""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response
from fastapi.staticfiles import StaticFiles

from . import catalog, coppervale, flags, pinewick, store
from .common import HERE, templates, usd
from .people import SHOPPERS

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("showcase")

# Last night's order that gets disputed: the buyer paid $1,490 while a friend paid $1,290.
# Flagsmith hashes each shopper into a group, so the buyer is Ava if the hash puts her in
# the $1,490 group on this stack, otherwise the first shopper it puts there.
LAST_NIGHT = timedelta(hours=19)  # the order is from the evening before the demo
TEST_PRICE_CENTS = 149_000
BUYERS = ["ava-morgan", *(s["id"] for s in SHOPPERS if s["id"] != "ava-morgan")]


@asynccontextmanager
async def lifespan(_: FastAPI):  # type: ignore[no-untyped-def]
    if not store.query("SELECT 1 FROM orders LIMIT 1"):
        for buyer in BUYERS:
            cents, _ = pinewick.price(catalog.CHAIR, buyer)
            if cents == TEST_PRICE_CENTS:
                break
        at = (datetime.now(timezone.utc) - LAST_NIGHT).strftime("%Y-%m-%dT%H:%M:%SZ")
        number = pinewick.place_order(buyer, [(catalog.CHAIR, "Oat bouclé", 1),
                                              ("moss-wool-throw", "Moss", 1)], at=at)
        log.info("order %s: %s paid %s for the chair", number, buyer, usd(cents))
    yield
    for app in ("coppervale", "pinewick"):
        flags.client(app).close()


app = FastAPI(title="Coppervale and Pinewick", docs_url=None, redoc_url=None, openapi_url=None,
              lifespan=lifespan)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
app.include_router(coppervale.router)
app.include_router(pinewick.router)


@app.get("/healthz")
def healthz() -> dict[str, bool]:
    return {"ok": True}


REPO = "https://github.com/Ayush-e4/flagtrail"
LINKS = {"flagsmith": os.environ.get("SHOWCASE_FLAGSMITH_URL", "http://localhost:8000"),
         "mailpit": os.environ.get("SHOWCASE_MAILPIT_URL", "http://localhost:8025"),
         "guide": f"{REPO}/blob/main/docs/showcase.md", "repo": REPO}


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> Response:
    return templates.TemplateResponse(request, "index.html", {"links": LINKS})
