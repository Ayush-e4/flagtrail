"""One-shot bootstrap for the demo stack (compose.yaml). Safe to re-run.

1. Creates a Flagsmith admin, organisation, project, environments and flags.
2. Writes the secrets flagtrail needs to /secrets (one file each, mode 600).
3. Creates the trail (`flagtrail init`) and registers webhooks (`flagtrail connect`).

Demo only: in production you create the trail and key yourself, see SECURITY.md.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

FLAGSMITH = os.environ.get("FLAGTRAIL_FLAGSMITH_URL", "http://flagsmith:8000").rstrip("/")
EMAIL = os.environ.get("DEMO_ADMIN_EMAIL", "admin@flagtrail.demo")
PASSWORD = os.environ.get("DEMO_ADMIN_PASSWORD", "flagtrail-demo-password")
ORIGIN = os.environ.get("DEMO_ORIGIN", "demo.flagtrail.local/flagsmith")
HOOK_URL = os.environ.get("DEMO_HOOK_URL", "http://flagtrail.internal:8080")
SECRETS = Path(os.environ.get("DEMO_SECRETS_DIR", "/secrets"))
DATA = Path(os.environ.get("FLAGTRAIL_DATA_DIR", "/data"))
FLAGS = [  # name, enabled, value
    ("new_checkout", False, None),
    ("banner_text", True, "Welcome to the demo shop"),
    ("maintenance_mode", False, None),
]


def say(msg: str) -> None:
    print(f"[setup] {msg}", flush=True)


def call(method: str, path: str, body: dict[str, Any] | None = None,
         token: str | None = None) -> Any:
    url = f"{FLAGSMITH}/api/v1/{path.lstrip('/')}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, method=method, data=data)  # noqa: S310 - fixed http(s) base
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Token {token}")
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
    sys.exit("[setup] Flagsmith did not come up")


def admin_token() -> str:
    try:
        return str(call("POST", "auth/login/", {"email": EMAIL, "password": PASSWORD})["key"])
    except urllib.error.HTTPError as exc:
        if exc.code not in (400, 401, 403):
            raise
    say(f"creating Flagsmith admin {EMAIL}")
    call("POST", "auth/users/", {"email": EMAIL, "password": PASSWORD, "re_password": PASSWORD,
                                 "first_name": "Demo", "last_name": "Admin"})
    return str(call("POST", "auth/login/", {"email": EMAIL, "password": PASSWORD})["key"])


def find_or_create(token: str, list_path: str, create_path: str, name: str,
                   body: dict[str, Any]) -> dict[str, Any]:
    for item in results(call("GET", list_path, token=token)):
        if item.get("name") == name:
            return item
    say(f"creating {create_path.split('/')[-2]} {name!r}")
    return dict(call("POST", create_path, {"name": name, **body}, token=token))


def seed_flagsmith(token: str) -> None:
    org = find_or_create(token, "organisations/", "organisations/", "Demo Org", {})
    project = find_or_create(token, f"projects/?organisation={org['id']}", "projects/",
                             "Demo Shop", {"organisation": org["id"]})
    envs = {name: find_or_create(token, f"environments/?project={project['id']}", "environments/",
                                 name, {"project": project["id"]})
            for name in ("Development", "Production")}
    enable_v2(token, envs["Production"]["api_key"])  # one environment of each kind
    for name, enabled, value in FLAGS:
        body: dict[str, Any] = {"default_enabled": enabled, "type": "STANDARD"}
        if value is not None:
            body["initial_value"] = value
        find_or_create(token, f"projects/{project['id']}/features/?page_size=100",
                       f"projects/{project['id']}/features/", name, body)
    # for experiments: a multivariate flag to test, and a metric to judge it by
    find_or_create(token, f"projects/{project['id']}/features/?page_size=100",
                   f"projects/{project['id']}/features/", "checkout_button", {
                       "type": "MULTIVARIATE", "initial_value": "blue", "multivariate_options": [
                           {"type": "unicode", "string_value": "green",
                            "default_percentage_allocation": 0}]})
    seed_pricing(token, project["id"], envs["Development"])
    key = envs["Development"]["api_key"]
    find_or_create(token, f"environments/{key}/experiment-metrics/",
                   f"environments/{key}/experiment-metrics/", "purchase", {
                       "aggregation": "occurrence", "direction": "up",
                       "definition": {"version": 1, "event": "purchase"}})


def seed_pricing(token: str, pid: int, env: dict[str, Any]) -> None:
    """For receipts: new_pricing is on for enterprise customers and a 20% rollout,
    and support switched it on by hand for one customer."""
    feature = find_or_create(token, f"projects/{pid}/features/?page_size=100",
                             f"projects/{pid}/features/", "new_pricing",
                             {"default_enabled": False, "type": "STANDARD"})
    rules = {"enterprise": {"operator": "EQUAL", "property": "plan", "value": "enterprise"},
             "pricing_rollout": {"operator": "PERCENTAGE_SPLIT", "property": None, "value": "20"}}
    done = {fs["segment"] for fs in results(call(
        "GET", f"features/feature-segments/?environment={env['id']}&feature={feature['id']}",
        token=token))}
    for name, condition in rules.items():
        seg = find_or_create(token, f"projects/{pid}/segments/?page_size=100",
                             f"projects/{pid}/segments/", name, {"project": pid, "rules": [
                                 {"type": "ALL", "rules": [{"type": "ANY", "rules": [],
                                                            "conditions": [condition]}],
                                  "conditions": []}]})
        if seg["id"] not in done:
            call("POST", f"environments/{env['api_key']}/features/{feature['id']}/"
                 "create-segment-override/", {"feature_segment": {"segment": seg["id"]}, "enabled": True,
                                              "feature_state_value": {"type": "unicode"}},
                 token=token)
    base = f"environments/{env['api_key']}/identities/"
    found = [i for i in results(call("GET", f"{base}?q=customer-777", token=token))
             if i["identifier"] == "customer-777"]
    if not found:
        say("creating identity 'customer-777', with new_pricing switched on by hand")
        ident = call("POST", base, {"identifier": "customer-777"}, token=token)
        call("POST", f"{base}{ident['id']}/featurestates/",
             {"feature": feature["id"], "enabled": True}, token=token)


def enable_v2(token: str, api_key: str) -> None:
    """Switch to feature versioning before flagtrail starts: Flagsmith writes no audit
    record for the switch, so doing it later raises HIDDEN_WRITE (correctly)."""
    if call("GET", f"environments/{api_key}/", token=token).get("use_v2_feature_versioning"):
        return
    say("enabling feature versioning (v2) on Production")
    call("POST", f"environments/{api_key}/enable-v2-versioning/", token=token)
    for _ in range(60):
        if call("GET", f"environments/{api_key}/", token=token).get("use_v2_feature_versioning"):
            return
        time.sleep(1)
    sys.exit("[setup] Flagsmith did not finish enabling feature versioning")


def write_secret(name: str, value: str, *, overwrite: bool = False) -> str:
    path = SECRETS / name
    if path.exists() and not overwrite:
        return path.read_text().strip()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(value + "\n")
    return value


def flagtrail(*args: str) -> str:
    out = subprocess.run(["flagtrail", *args], capture_output=True, text=True)
    if out.returncode:
        sys.exit(f"[setup] flagtrail {args[0]} failed:\n{out.stderr}{out.stdout}")
    return out.stdout


def main() -> None:
    wait_for_flagsmith()
    token = admin_token()
    seed_flagsmith(token)
    write_secret("flagsmith-token", token, overwrite=True)
    os.environ["FLAGTRAIL_FLAGSMITH_TOKEN"] = token
    os.environ["FLAGTRAIL_WEBHOOK_SECRET"] = write_secret("webhook-secret", secrets.token_hex(24))
    api_token = write_secret("api-token", secrets.token_urlsafe(32))
    if not (DATA / "trail.db").exists():
        report = flagtrail("init", "--origin", ORIGIN)
        trusted = next(line.split("=", 1)[1] for line in report.splitlines()
                       if "FLAGTRAIL_TRUSTED_KEYS=" in line)
        write_secret("trusted-keys", trusted, overwrite=True)
        say(f"created trail {ORIGIN}, verifier key {trusted}")
    print(flagtrail("connect", "--url", HOOK_URL), end="", flush=True)
    say("ready.")
    fs_port, ft_port = os.environ.get("FLAGSMITH_PORT", "8000"), os.environ.get("FLAGTRAIL_PORT", "8080")
    say(f"  Flagsmith  http://localhost:{fs_port}  ({EMAIL} / {PASSWORD})")
    say(f"  flagtrail  http://localhost:{ft_port}  (API token: {api_token})")


if __name__ == "__main__":
    main()
