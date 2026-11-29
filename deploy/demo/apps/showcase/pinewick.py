"""Pinewick: a fictional furniture store.

Flagsmith runs a price experiment on the Arlo lounge chair ($1,290 against
$1,490) and decides the delivery banner. Shoppers are Flagsmith identities; switch
between them in the footer to see both prices.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import catalog, flags, store
from .common import templates
from .people import SHOPPER, SHOPPERS

router = APIRouter(prefix="/pinewick")
TAX = 0.0825
FIRST_ORDER = 10482


def shopper(request: Request) -> dict[str, Any]:
    chosen = request.query_params.get("as") or request.cookies.get("pw_shopper") or "olivia-bennett"
    return SHOPPER.get(chosen, SHOPPER["olivia-bennett"])


def price(slug: str, identifier: str) -> tuple[int, str | None]:
    """A product's price for this shopper. The chair's comes from the experiment, which
    records that the shopper saw it."""
    p = catalog.PRODUCTS[slug]
    if p["price"] is not None:
        return int(p["price"]), None
    f = flags.experiment("pinewick", "lounge_chair_price", identifier,
                         {"city": SHOPPER[identifier]["city"]})
    return flags.number(getattr(f, "value", None), 1290) * 100, getattr(f, "variant", None)


def bag(identifier: str) -> list[dict[str, Any]]:
    lines = []
    for row in store.query("SELECT * FROM bag WHERE shopper = ? ORDER BY rowid", (identifier,)):
        p = catalog.product(row["slug"])
        if p:
            cents, _ = price(row["slug"], identifier)
            lines.append({**row, "product": p, "price": cents, "line": cents * row["qty"]})
    return lines


def totals(subtotal: int) -> dict[str, int]:
    tax = round(subtotal * TAX)
    return {"subtotal": subtotal, "tax": tax, "total": subtotal + tax}


def page(request: Request, name: str, **ctx: Any) -> Response:
    s = shopper(request)
    f = flags.for_customer("pinewick", s["id"], {"city": s["city"]})
    banner = f.get_feature_value("delivery_banner") if f.is_feature_enabled("delivery_banner") else None
    count = sum(r["qty"] for r in store.query("SELECT qty FROM bag WHERE shopper = ?", (s["id"],)))
    status = ctx.pop("status_code", 200)
    resp = templates.TemplateResponse(request, f"pinewick/{name}.html", {
        "shopper": s, "shoppers": SHOPPERS[:6], "banner": banner, "bag_count": count,
        "categories": catalog.CATEGORIES, "q": "", "problems": PROBLEMS, **ctx}, status_code=status)
    resp.set_cookie("pw_shopper", s["id"], httponly=True, samesite="lax")
    return resp


# -- browsing ------------------------------------------------------------------

def _product(request: Request, slug: str) -> Response:
    p = catalog.product(slug)
    if not p:
        return page(request, "missing", status_code=404)
    cents, _ = price(slug, shopper(request)["id"])
    pairs = [{**x, "shown_price": price(x["slug"], shopper(request)["id"])[0]} for x in catalog.pairs(slug)]
    return page(request, "product", product=p, price=cents, pairs=pairs, section=p["category"])


@router.get("", response_class=HTMLResponse)
def home(request: Request) -> Response:
    return _product(request, catalog.CHAIR)


@router.get("/p/{slug}", response_class=HTMLResponse)
def product_page(request: Request, slug: str) -> Response:
    return _product(request, slug)


def _listing(request: Request, title: str, items: list[dict[str, Any]], **ctx: Any) -> Response:
    who = shopper(request)["id"]
    shown = [{**p, "shown_price": price(p["slug"], who)[0]} for p in items]
    return page(request, "listing", title=title, items=shown, **ctx)


@router.get("/shop/{category}", response_class=HTMLResponse)
def category(request: Request, category: str) -> Response:
    if category not in catalog.CATEGORIES:
        return page(request, "missing", status_code=404)
    return _listing(request, catalog.CATEGORIES[category], catalog.in_category(category), section=category)


@router.get("/search", response_class=HTMLResponse)
def search(request: Request, q: str = "") -> Response:
    q = q.strip()[:80]
    return _listing(request, f"Results for “{q}”" if q else "Search", catalog.search(q), q=q, searched=True)


# -- bag and checkout ----------------------------------------------------------

@router.post("/bag")
def add(request: Request, slug: str = Form(...), option: str = Form(""), qty: int = Form(1)) -> Response:
    p = catalog.product(slug)
    if not p:
        return RedirectResponse("/pinewick", status_code=303)
    option = option if option in p["options"] else p["options"][0]
    store.execute("INSERT INTO bag VALUES (?, ?, ?, ?) ON CONFLICT(shopper, slug, option) "
                  "DO UPDATE SET qty = MIN(qty + excluded.qty, 9)",
                  (shopper(request)["id"], slug, option, max(1, min(qty, 9))))
    return RedirectResponse(f"/pinewick/bag?added={slug}", status_code=303)


@router.post("/bag/update")
def update(request: Request, slug: str = Form(...), option: str = Form(...),
           qty: int = Form(...)) -> Response:
    who = shopper(request)["id"]
    if qty <= 0:
        store.execute("DELETE FROM bag WHERE shopper = ? AND slug = ? AND option = ?", (who, slug, option))
    else:
        store.execute("UPDATE bag SET qty = ? WHERE shopper = ? AND slug = ? AND option = ?",
                      (min(qty, 9), who, slug, option))
    return RedirectResponse("/pinewick/bag", status_code=303)


@router.get("/bag", response_class=HTMLResponse)
def view_bag(request: Request, added: str | None = None) -> Response:
    lines = bag(shopper(request)["id"])
    return page(request, "bag", lines=lines, added=catalog.product(added) if added else None,
                **totals(sum(x["line"] for x in lines)))


def place_order(identifier: str, items: list[tuple[str, str, int]], at: str | None = None) -> str:
    """Write an order at the prices this shopper is served now; tell Flagsmith it was a purchase."""
    count = store.query("SELECT COUNT(*) AS n FROM orders")[0]["n"]
    number = f"PW-{FIRST_ORDER + count}"
    store.execute("INSERT INTO orders (number, shopper, at) VALUES (?, ?, ?)",
                  (number, identifier, at or store.now()))
    total = 0
    for slug, option, qty in items:
        cents, variant = price(slug, identifier)
        total += cents * qty
        store.execute("INSERT INTO order_items VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (number, slug, catalog.PRODUCTS[slug]["name"], option, cents, qty, variant))
    flags.track("pinewick", "purchase", identifier, total / 100)
    return number


@router.post("/checkout")
def checkout(request: Request) -> Response:
    who = shopper(request)["id"]
    lines = bag(who)
    if not lines:
        return RedirectResponse("/pinewick/bag", status_code=303)
    number = place_order(who, [(x["slug"], x["option"], x["qty"]) for x in lines])
    store.execute("DELETE FROM bag WHERE shopper = ?", (who,))
    return RedirectResponse(f"/pinewick/orders/{number}?placed=1", status_code=303)


# -- orders --------------------------------------------------------------------

def _order(number: str) -> dict[str, Any] | None:
    rows = store.query("SELECT * FROM orders WHERE number = ?", (number,))
    if not rows:
        return None
    items = store.query("SELECT * FROM order_items WHERE number = ? ORDER BY rowid", (number,))
    for it in items:
        it["product"] = catalog.product(it["slug"])
    o = {**rows[0], "items": items, "buyer": SHOPPER[rows[0]["shopper"]]}
    return {**o, **totals(sum(i["price_cents"] * i["qty"] for i in items))}


@router.get("/orders", response_class=HTMLResponse)
def orders(request: Request) -> Response:
    who = shopper(request)["id"]
    found = [_order(r["number"]) for r in store.query(
        "SELECT number FROM orders WHERE shopper = ? ORDER BY at DESC", (who,))]
    return page(request, "orders", orders=[o for o in found if o])


@router.get("/orders/{number}", response_class=HTMLResponse)
def order(request: Request, number: str, placed: int = 0, reported: int = 0) -> Response:
    o = _order(number)
    if not o:
        return page(request, "missing", status_code=404)
    return page(request, "order", order=o, placed=bool(placed), reported=bool(reported), error=None)


PROBLEMS = {"price": "The price I was charged looks wrong", "item": "An item is wrong or missing",
            "address": "The delivery address is wrong", "other": "Something else"}


@router.post("/orders/{number}/problem", response_class=HTMLResponse)
def report(request: Request, number: str, reason: str = Form(""), detail: str = Form("")) -> Response:
    o = _order(number)
    if not o:
        return page(request, "missing", status_code=404)
    if reason not in PROBLEMS or not detail.strip():
        return page(request, "order", order=o, placed=False, reported=False, status_code=422,
                    error="Choose what's wrong and tell us a little about it.")
    store.execute("UPDATE orders SET problem = ?, problem_detail = ?, problem_at = ? WHERE number = ?",
                  (PROBLEMS[reason], detail.strip()[:1000], store.now(), number))
    return RedirectResponse(f"/pinewick/orders/{number}?reported=1", status_code=303)
