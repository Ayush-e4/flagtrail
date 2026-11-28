"""One-shot: set up Coppervale and Pinewick in the demo Flagsmith. Safe to re-run.

Runs before flagtrail's own setup, so `flagtrail connect` registers webhooks for
these environments too. It does what a team would do in Flagsmith's dashboard:

* Coppervale (a business bank): a daily transfer limit, with a higher one for
  enterprise accounts, fraud screening, same-day wires and a service notice;
  and the business accounts that use it.
* Pinewick (a furniture store): a price experiment on the Arlo lounge chair,
  $1,290 against $1,490, split 50/50; a delivery banner; and shoppers. The
  experiment is registered here and started by `python -m showcase.seed start`
  once flagtrail is running, so flagtrail can prove it was pre-registered.

Writes each environment's key to /config/config.json for the apps. Demo only.
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .people import ACCOUNTS, SHOPPERS

FLAGSMITH = os.environ.get("FLAGSMITH_URL", "http://flagsmith:8000").rstrip("/")
EMAIL = os.environ.get("DEMO_ADMIN_EMAIL", "admin@flagtrail.demo")
PASSWORD = os.environ.get("DEMO_ADMIN_PASSWORD", "flagtrail-demo-password")
CONFIG = Path(os.environ.get("SHOWCASE_CONFIG", "/config/config.json"))

LIMIT_FLAG, ENTERPRISE_LIMIT = "daily_transfer_limit", "250000"
PRICE_FLAG, CONTROL_PRICE, TEST_PRICE = "lounge_chair_price", "1290", "1490"
EXPERIMENT = "Arlo lounge chair price"
HYPOTHESIS = ("Pricing the Arlo lounge chair at $1,490 instead of $1,290 raises revenue "
              "per visitor by at least 8%")


def say(msg: str) -> None:
    print(f"[showcase] {msg}", flush=True)


def call(method: str, path: str, body: Any = None, *, token: str | None = None,
         env_key: str | None = None) -> Any:
    req = urllib.request.Request(f"{FLAGSMITH}/api/v1/{path.lstrip('/')}", method=method,  # noqa: S310
                                 data=json.dumps(body).encode() if body is not None else None)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Token {token}")
    if env_key:
        req.add_header("X-Environment-Key", env_key)
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - fixed http(s) base
        raw = resp.read()
    return json.loads(raw) if raw else None


def results(page: Any) -> list[dict[str, Any]]:
    return page["results"] if isinstance(page, dict) and "results" in page else list(page)


def wait_for_flagsmith() -> None:
    for _ in range(120):
        try:
            urllib.request.urlopen(f"{FLAGSMITH}/health/liveness/", timeout=5)  # noqa: S310
            return
        except (urllib.error.URLError, OSError):
            time.sleep(2)
    sys.exit("[showcase] Flagsmith did not come up")


def login() -> str:
    try:
        return str(call("POST", "auth/login/", {"email": EMAIL, "password": PASSWORD})["key"])
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 401, 403):
            raise
    say(f"creating Flagsmith user {EMAIL}")
    call("POST", "auth/users/", {"email": EMAIL, "password": PASSWORD, "re_password": PASSWORD,
                                 "first_name": "Emily", "last_name": "Carter"})
    return str(call("POST", "auth/login/", {"email": EMAIL, "password": PASSWORD})["key"])


def find(token: str, list_path: str, name: str, create_path: str, body: dict[str, Any]) -> dict[str, Any]:
    for item in results(call("GET", list_path, token=token)):
        if item.get("name") == name:
            return item
    say(f"creating {name!r}")
    return dict(call("POST", create_path, {"name": name, **body}, token=token))


def feature(token: str, pid: int, name: str, body: dict[str, Any]) -> dict[str, Any]:
    return find(token, f"projects/{pid}/features/?page_size=100", name,
                f"projects/{pid}/features/", body)


def project(token: str, org: int, name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    p = find(token, f"projects/?organisation={org}", name, "projects/", {"organisation": org})
    env = find(token, f"environments/?project={p['id']}", "Production", "environments/",
               {"project": p["id"]})
    return p, env


def identify(env_key: str, identifier: str, traits: dict[str, Any]) -> None:
    """What an app's SDK does when a customer signs in: Flagsmith learns the identity."""
    call("POST", "identities/", {"identifier": identifier, "traits": [
        {"trait_key": k, "trait_value": v} for k, v in traits.items()]}, env_key=env_key)


def seed_coppervale(token: str, org: int) -> dict[str, Any]:
    p, env = project(token, org, "Coppervale")
    pid, key = p["id"], env["api_key"]
    limit = feature(token, pid, LIMIT_FLAG, {"default_enabled": True, "type": "STANDARD",
                                             "initial_value": "50000",
                                             "description": "Daily outgoing transfer limit, USD"})
    feature(token, pid, "fraud_screening", {"default_enabled": True, "type": "STANDARD",
                                            "description": "Screen every transfer before it leaves"})
    feature(token, pid, "same_day_wire", {"default_enabled": True, "type": "STANDARD",
                                          "description": "Offer same-day wires"})
    feature(token, pid, "service_notice", {
        "default_enabled": False, "type": "STANDARD",
        "initial_value": "Scheduled maintenance Sunday 2:00 to 3:00 AM ET. "
                         "Transfers sent in that hour may arrive later than usual.",
        "description": "A notice shown across the app"})
    seg = find(token, f"projects/{pid}/segments/?page_size=100", "enterprise_accounts",
               f"projects/{pid}/segments/", {"project": pid, "rules": [{
                   "type": "ALL", "conditions": [], "rules": [{"type": "ANY", "rules": [], "conditions": [
                       {"operator": "EQUAL", "property": "tier", "value": "enterprise"}]}]}]})
    done = {fs["segment"] for fs in results(call(
        "GET", f"features/feature-segments/?environment={env['id']}&feature={limit['id']}", token=token))}
    if seg["id"] not in done:
        say("enterprise accounts get a $250,000 daily limit")
        call("POST", f"environments/{key}/features/{limit['id']}/create-segment-override/", {
            "feature_segment": {"segment": seg["id"]}, "enabled": True,
            "feature_state_value": {"type": "unicode", "string_value": ENTERPRISE_LIMIT}}, token=token)
    for a in ACCOUNTS:
        identify(key, a["id"], {"tier": a["tier"], "company": a["company"]})
    say(f"Coppervale: {len(ACCOUNTS)} business accounts")
    return {"project": pid, "environment_key": key}


def seed_pinewick(token: str, org: int) -> dict[str, Any]:
    p, env = project(token, org, "Pinewick")
    pid, key = p["id"], env["api_key"]
    price = feature(token, pid, PRICE_FLAG, {
        "type": "MULTIVARIATE", "initial_value": CONTROL_PRICE,
        "description": "Price of the Arlo lounge chair, USD",
        "multivariate_options": [{"type": "unicode", "string_value": TEST_PRICE,
                                  "default_percentage_allocation": 0}]})
    feature(token, pid, "delivery_banner", {
        "default_enabled": True, "type": "STANDARD",
        "initial_value": "Free white-glove delivery on orders over $1,000",
        "description": "The banner across the top of the store"})
    metric = find(token, f"environments/{key}/experiment-metrics/", "purchase",
                  f"environments/{key}/experiment-metrics/", {
                      "aggregation": "occurrence", "direction": "up",
                      "definition": {"version": 1, "event": "purchase"}})
    registered = [x for x in results(call("GET", f"environments/{key}/experiments/", token=token))
                  if x.get("name") == EXPERIMENT]
    if not registered:
        price = next(f for f in results(call("GET", f"projects/{pid}/features/?page_size=100",
                                             token=token)) if f["id"] == price["id"])
        say(f"registering the experiment {EXPERIMENT!r}, 50/50 (started once flagtrail has seen it)")
        call("POST", f"environments/{key}/experiments/", {
            "feature": price["id"], "name": EXPERIMENT, "hypothesis": HYPOTHESIS,
            "metrics": [{"metric": metric["id"], "expected_direction": "increase"}],
            "experiment_rollout": {
                "enabled": True, "rollout_percentage": 100,
                "feature_state_value": {"type": "string", "value": CONTROL_PRICE},
                "multivariate_feature_state_values": [{
                    "multivariate_feature_option": price["multivariate_options"][0]["id"],
                    "percentage_allocation": 50}]}}, token=token)
    for s in SHOPPERS:
        identify(key, s["id"], {"city": s["city"]})
    say(f"Pinewick: {len(SHOPPERS)} shoppers")
    return {"project": pid, "environment_key": key}


def organisation(token: str, name: str) -> int:
    """Each company is its own Flagsmith organisation (the open-source plan allows one
    project per organisation). One login owns both, so one flagtrail watches both."""
    org = next((o for o in results(call("GET", "organisations/", token=token)) if o["name"] == name), None)
    if org is None:
        say(f"creating organisation {name!r}")
        org = call("POST", "organisations/", {"name": name}, token=token)
    return int(org["id"])


def start_experiment() -> None:
    """Run after flagtrail is up, so the trail holds the plan from before the start: an
    experiment flagtrail first saw already running can never be proven clean."""
    token = login()
    key = json.loads(CONFIG.read_text(encoding="utf-8"))["pinewick"]["environment_key"]
    for x in results(call("GET", f"environments/{key}/experiments/", token=token)):
        if x.get("name") == EXPERIMENT and x.get("status") == "created":
            time.sleep(float(os.environ.get("SHOWCASE_START_AFTER", "15")))  # flagtrail's first snapshot
            say(f"starting the experiment {EXPERIMENT!r}")
            call("POST", f"environments/{key}/experiments/{x['id']}/start/", token=token)


def main() -> None:
    wait_for_flagsmith()
    if sys.argv[1:] == ["start"]:
        start_experiment()
        return
    token = login()
    config = {"flagsmith_api": f"{FLAGSMITH}/api/v1/",
              "coppervale": seed_coppervale(token, organisation(token, "Coppervale")),
              "pinewick": seed_pinewick(token, organisation(token, "Pinewick"))}
    CONFIG.write_text(json.dumps(config, indent=2), encoding="utf-8")
    say("ready")


if __name__ == "__main__":
    main()
