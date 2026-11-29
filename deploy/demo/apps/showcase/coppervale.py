"""Coppervale Business: a fictional business bank. Whitfield Design Co. is signed in.

Flagsmith decides the daily transfer limit, whether transfers are screened for
fraud, whether same-day wires are offered and any service notice. Every page asks
Flagsmith what it serves Whitfield Design Co. right now.
"""

from __future__ import annotations

import csv
import io
import re
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

from . import flags, store
from .common import ET, templates, usd, when
from .people import FINANCE_LEAD, WHITFIELD

router = APIRouter(prefix="/coppervale")
ACCOUNTS = {"operating": ("Operating", "··4821", 128_490_612),
            "reserve": ("Reserve", "··9034", 64_231_055)}
WIRE_FEE_CENTS = 2500
BILL = {"payee": "brightwater", "amount": "18,275.00", "note": "Freight, November"}


def account() -> dict[str, Any]:
    """What Flagsmith serves Whitfield Design Co. right now, and its money."""
    f = flags.for_customer("coppervale", WHITFIELD["id"],
                           {"tier": WHITFIELD["tier"], "company": WHITFIELD["company"]})
    limit = flags.number(f.get_feature_value("daily_transfer_limit"), 0) * 100 \
        if f.is_feature_enabled("daily_transfer_limit") else 0
    rows = store.query("SELECT * FROM transfers WHERE account = ? ORDER BY at DESC, id DESC",
                       (WHITFIELD["id"],))
    live = [r for r in rows if r["limit_cents"] is not None and r["status"] != "cancelled"]
    today = datetime.now(ET).date()
    used = sum(r["amount_cents"] + r["fee_cents"] for r in live if when(r["at"]).date() == today)
    balances = {k: base - sum(r["amount_cents"] + r["fee_cents"] for r in live if r["source"] == k)
                for k, (_, _, base) in ACCOUNTS.items()}
    notice = f.get_feature_value("service_notice") if f.is_feature_enabled("service_notice") else None
    return {"company": WHITFIELD["company"], "person": FINANCE_LEAD, "limit": limit, "used": used,
            "remaining": max(limit - used, 0), "screening": f.is_feature_enabled("fraud_screening"),
            "wire": f.is_feature_enabled("same_day_wire"), "notice": notice, "balances": balances,
            "total": sum(balances.values()), "accounts": ACCOUNTS, "rows": rows,
            "payees": store.query("SELECT * FROM payees ORDER BY name"), "wire_fee": WIRE_FEE_CENTS,
            "card_locked": store.setting("card_locked") == "1"}


def page(request: Request, name: str, nav: str, **extra: Any) -> Response:
    status = extra.pop("status_code", 200)
    return templates.TemplateResponse(request, f"coppervale/{name}.html",
                                      {**account(), "page": nav, **extra}, status_code=status)


@router.get("", response_class=HTMLResponse)
def home(request: Request) -> Response:
    return page(request, "home", "home", bill=BILL)


# -- payments ------------------------------------------------------------------

@router.get("/send", response_class=HTMLResponse)
def send(request: Request, sent: int | None = None, cancelled: int | None = None,
         payee: str = "northline", amount: str = "24,500.00", note: str = "Invoice NS-2318",
         source: str = "operating") -> Response:
    done = store.query("SELECT * FROM transfers WHERE id = ?", (sent or cancelled or 0,))
    return page(request, "send", "send", sent=done[0] if done and sent else None,
                cancelled=done[0] if done and cancelled else None, error=None,
                form={"payee": payee, "amount": amount, "method": "ach", "note": note, "source": source})


@router.post("/send", response_class=HTMLResponse)
def send_post(request: Request, payee: str = Form(...), amount: str = Form(...),
              method: str = Form("ach"), note: str = Form(""), source: str = Form("operating")) -> Response:
    ctx = account()
    form = {"payee": payee, "amount": amount, "method": method, "note": note[:140], "source": source}
    names = {p["key"]: p["name"] for p in ctx["payees"]}
    error = None
    try:
        cents = round(float(amount.replace(",", "").replace("$", "").strip()) * 100)
    except ValueError:
        cents, error = 0, "Enter an amount, like 24,500.00."
    fee = WIRE_FEE_CENTS if method == "wire" and ctx["wire"] else 0
    if not error and (payee not in names or source not in ACCOUNTS or cents <= 0):
        error = "Choose an account, a recipient and an amount above zero."
    elif not error and cents + fee > ctx["balances"][source]:
        error = f"{ACCOUNTS[source][0]} {ACCOUNTS[source][1]} has {usd(ctx['balances'][source])} available."
    elif not error and cents + fee > ctx["remaining"]:
        error = (f"This is over your daily transfer limit of {usd(ctx['limit'], whole=True)}. "
                 f"You can send up to {usd(ctx['remaining'])} more today.")
    if error:
        return page(request, "send", "send", sent=None, cancelled=None, error=error, form=form,
                    status_code=422)
    tid = store.execute(
        "INSERT INTO transfers (account, source, recipient, note, amount_cents, fee_cents, method, "
        "limit_cents, screened, status, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (WHITFIELD["id"], source, names[payee], form["note"] or "Transfer", cents, fee,
         "Wire" if fee else "ACH", ctx["limit"], int(ctx["screening"]),
         "completed" if fee else "pending", store.now()))
    return RedirectResponse(f"/coppervale/send?sent={tid}", status_code=303)


@router.post("/transfers/{tid}/cancel")
def cancel(tid: int) -> Response:
    """A pending ACH transfer can be cancelled until it goes out."""
    store.execute("UPDATE transfers SET status = 'cancelled' WHERE id = ? AND status = 'pending'", (tid,))
    return RedirectResponse(f"/coppervale/send?cancelled={tid}", status_code=303)


# -- cards ---------------------------------------------------------------------

@router.get("/cards", response_class=HTMLResponse)
def cards(request: Request, show: int = 0) -> Response:
    return page(request, "cards", "cards", show=bool(show))


@router.post("/cards/lock")
def lock(locked: str = Form(...), back: str = Form("/coppervale/cards")) -> Response:
    store.set_setting("card_locked", "1" if locked == "1" else "0")
    return RedirectResponse(back if back.startswith("/coppervale") else "/coppervale/cards", status_code=303)


# -- payees --------------------------------------------------------------------

@router.get("/payees", response_class=HTMLResponse)
def payees(request: Request, added: str | None = None) -> Response:
    return page(request, "payees", "payees", added=added, error=None, form={"name": "", "last4": ""})


@router.post("/payees", response_class=HTMLResponse)
def add_payee(request: Request, name: str = Form(""), last4: str = Form("")) -> Response:
    name, last4 = name.strip()[:60], last4.strip()
    if not name or not re.fullmatch(r"[0-9]{4}", last4):
        return page(request, "payees", "payees", added=None, form={"name": name, "last4": last4},
                    error="Enter the payee's name and the last 4 digits of their account.",
                    status_code=422)
    key = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40] or "payee"
    if store.query("SELECT 1 FROM payees WHERE key = ?", (key,)):
        key = f"{key}-{last4}"
    store.execute("INSERT OR REPLACE INTO payees VALUES (?, ?, ?, ?)",
                  (key, name, f"Checking ··{last4}", store.now()[:10]))
    return RedirectResponse(f"/coppervale/payees?added={key}", status_code=303)


# -- statements ----------------------------------------------------------------

def _statement(rows: list[dict[str, Any]], source: str) -> list[dict[str, Any]]:
    return [r for r in rows if source in ("all", r["source"])]


@router.get("/statements", response_class=HTMLResponse)
def statements(request: Request) -> Response:
    source = request.query_params.get("account", "all")
    source = source if source in (*ACCOUNTS, "all") else "all"
    ctx = account()
    return page(request, "statements", "statements", source=source,
                lines=_statement(ctx["rows"], source))


def cell(text: str) -> str:
    """Text a person typed (a payee, a memo) as a CSV cell a spreadsheet won't run as a formula."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/statements.csv")
def statements_csv(request: Request) -> Response:
    source = request.query_params.get("account", "all")
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["date", "account", "description", "memo", "method", "status", "amount_usd"])
    for r in _statement(account()["rows"], source if source in (*ACCOUNTS, "all") else "all"):
        signed = -(r["amount_cents"] + r["fee_cents"])
        w.writerow([r["at"][:10], ACCOUNTS[r["source"]][0], cell(r["recipient"]), cell(r["note"]),
                    r["method"], r["status"], f"{signed / 100:.2f}"])
    return Response(out.getvalue(), media_type="text/csv", headers={
        "Content-Disposition": 'attachment; filename="coppervale-statement.csv"'})

