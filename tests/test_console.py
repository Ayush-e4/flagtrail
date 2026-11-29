"""The Console: served by flagtrail itself, within its CSP, with the same verifier as the extension."""

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from flagtrail.server.app import STATIC, create_app

ROOT = Path(__file__).resolve().parents[1]
MODULES = sorted((STATIC / "js").rglob("*.js"))


@pytest.fixture
def client(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    return TestClient(create_app(runtime, start_watcher=False))


def test_the_console_is_served_at_the_root(client):
    r = client.get("/")
    assert r.status_code == 200 and "flagtrail Console" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-cache"
    js = client.get("/static/js/app.js")
    assert js.status_code == 200 and "javascript" in js.headers["content-type"]
    assert js.headers["cache-control"] == "no-cache"
    assert client.get("/api/status").headers["cache-control"] == "no-store"


def test_the_console_needs_nothing_the_csp_forbids():
    """No inline script or style, no other origins: default-src 'self' would block them silently."""
    html = (STATIC / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), "inline <script>"
    assert "style=" not in html and "<style" not in html
    for f in [STATIC / "index.html", STATIC / "console.css", *MODULES]:
        text = f.read_text()
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg)", text), f"{f.name} loads from elsewhere"
        assert ".innerHTML" not in text and "insertAdjacentHTML" not in text, f"{f.name} builds markup from strings"


def test_every_module_import_resolves():
    for f in MODULES:
        for spec in re.findall(r"""(?:from|import)\s*\(?\s*["'](\.{1,2}/[^"']+)["']""", f.read_text()):
            assert (f.parent / spec).resolve().is_file(), f"{f.relative_to(STATIC)} imports missing {spec}"


def test_the_console_checks_proofs_with_the_extensions_verifier():
    """One verifier build, two copies: a stale one would check proofs by old rules."""
    ours = (STATIC / "vendor" / "flagtrail.js").read_bytes()
    theirs = ROOT / "extension" / "vendor" / "flagtrail.js"
    if not theirs.is_file():
        pytest.skip("extension not built")
    assert ours == theirs.read_bytes(), "run: npm --prefix extension run build"
