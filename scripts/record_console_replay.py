"""Record the Console against a running flagtrail into a read-only replay for GitHub Pages.

    uv run python scripts/record_console_replay.py --token-file deploy/secrets/api-token
    # -> docs/console/: the Console's files, plus replay/*.json, the answers it was given

It browses every page of the Console in Chromium, with "now" pinned so each question can be
asked again, and saves each API answer under the name the Console's replay mode looks for.
The replay still checks every proof in the visitor's browser: only the questions are fixed.
Record the demo only: the answers are published as they are.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "src" / "flagtrail" / "server" / "static"
NAME = re.compile(r"[^A-Za-z0-9.-]+")
PROVEN = "Every line proven"
BLAST = re.compile(r"^(Proven against the signed log|No blast radius|Flagsmith has no identities)")


def replay_name(path: str) -> str:
    """The same name as replayName() in static/js/api.js."""
    name = NAME.sub("_", re.sub(r"^/api/", "", path)).rstrip("_")
    return f"{name[:180]}.json"


def page_html(now: str) -> str:
    html = (STATIC / "index.html").read_text()
    html = html.replace('href="/static/', 'href="').replace('src="/static/', 'src="')
    meta = (f'<meta name="flagtrail-replay" content="replay/">\n<meta name="flagtrail-now" content="{now}">\n'
            '<meta name="robots" content="noindex">\n')
    return html.replace("<title>", f"{meta}<title>", 1).replace(
        "<title>flagtrail Console</title>", "<title>flagtrail Console: demo replay</title>")


def record(url: str, token: str, out: Path, now: str, identity: str) -> int:
    from playwright.sync_api import expect, sync_playwright

    replay = out / "replay"
    saved: dict[str, bytes] = {}

    def keep(response: object) -> None:
        r = response  # playwright.sync_api.Response
        parts = urlsplit(r.url)  # type: ignore[attr-defined]
        method = r.request.method  # type: ignore[attr-defined]
        attack = method == "POST" and parts.path.startswith("/api/attacks/")
        if not parts.path.startswith("/api/") or not (method == "GET" or attack) or r.status != 200:  # type: ignore[attr-defined]
            return
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        if attack:
            saved[f"post_{replay_name(path)}"] = r.body()  # type: ignore[attr-defined]
            return
        body = r.body()  # type: ignore[attr-defined]
        if "json" not in (r.headers.get("content-type") or ""):  # type: ignore[attr-defined]
            body = json.dumps(body.decode()).encode()  # the checkpoint is text: replay answers are JSON
        saved[replay_name(path)] = body

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_context(viewport={"width": 1400, "height": 900}).new_page()
        page.set_default_timeout(60_000)
        page.on("response", keep)
        base = f"{url}/?now={now}"
        page.goto(base)
        page.get_by_label("API token").fill(token)
        page.get_by_role("button", name="Sign in").click()
        key = page.get_by_label("Verifier key").input_value()
        origin = page.get_by_label("Log origin").input_value()
        page.get_by_role("button", name="Pin and continue").click()
        expect(page.get_by_text("Verified in this browser")).to_be_visible()
        status = json.loads(saved[replay_name("/api/status")])
        envs = json.loads(saved[replay_name("/api/environments")])["environments"]

        busy = page.get_by_text(re.compile(r"^(Loading…|Attacking…|Checking.*|Building and checking.*)$"))

        def settle() -> None:
            page.wait_for_load_state("networkidle")
            expect(busy).to_have_count(0)  # every question asked, every answer checked
            page.wait_for_load_state("networkidle")

        def visit(hash_: str, wait: str) -> None:
            page.goto(f"{base}#/{hash_}")
            expect(page.get_by_text(wait).first).to_be_visible()
            settle()

        visit("log", "Live log")
        entries = json.loads(saved[replay_name("/api/entries?limit=200")])["entries"]
        for e in [e for e in entries if e["kind"] != "flagtrail.heartbeat"][:120]:
            visit(f"log?seq={e['seq']}", f"Entry #{e['seq']}")
        visit("alerts", "Alerts")
        expect(page.locator(".log-row").first).to_be_visible()
        banner = page.get_by_role("link", name="Open incident")
        if banner.count():
            banner.first.click()
            expect(page.get_by_text(PROVEN).or_(page.get_by_text("does not check out")).first).to_be_visible()
            expect(page.get_by_text(BLAST).first).to_be_visible()
            settle()
        else:
            print("warning: no incident to record", file=sys.stderr)
        for env in envs:
            if not env.get("since"):
                continue
            visit(f"flags?environment={env['id']}", "Time machine")
            items = page.locator(".flag-item")
            expect(items.first.or_(page.get_by_text("This environment has no flags"))).to_be_visible()
            for i in range(items.count()):
                items.nth(i).click()
                settle()
                page.get_by_role("button", name="Prove this flag only").click()
                settle()
                page.locator("#rc-id").fill(identity)
                page.get_by_role("button", name="Make receipt").click()
                settle()
            page.get_by_role("button", name="Show").click()
            settle()
            visit(f"compliance?environment={env['id']}", "The report")
            visit(f"incident?environment={env['id']}", "Postmortem timeline")
        visit("experiments", "Experiments")
        visit("integrity", "Latest signed checkpoint")
        for row in page.locator(".attack").filter(has=page.get_by_role("button", name="Try it")).all():
            row.get_by_role("button", name="Try it").click()
            settle()  # "Attacking…" until the answer is in
        browser.close()

    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(STATIC, out)
    (out / "index.html").write_text(page_html(now))
    replay.mkdir()
    for name, body in sorted(saved.items()):
        (replay / name).write_bytes(body)
    (replay / replay_name("/api/replay-pin")).write_text(json.dumps({"origin": origin, "keys": [key]}))
    if key not in status.get("verifier_keys", []):
        print("warning: the pinned key is not one the trail reports", file=sys.stderr)
    print(f"recorded {len(saved)} answers into {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", default="http://localhost:8080")
    ap.add_argument("--token-file", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=ROOT / "docs" / "console")
    ap.add_argument("--now", default=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    ap.add_argument("--identity", default="acct-whitfield", help="who the recorded receipts are for")
    a = ap.parse_args()
    return record(a.url.rstrip("/"), a.token_file.read_text().strip(), a.out, a.now, a.identity)


if __name__ == "__main__":
    sys.exit(main())
