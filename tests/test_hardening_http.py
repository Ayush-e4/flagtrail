"""Phase 3: the HTTP surface and outbound calls, against hostile clients and servers."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar

import pytest
from conftest import SECRET, signed
from fastapi.testclient import TestClient

from flagtrail import http
from flagtrail.config import Config
from flagtrail.flagsmith.client import FlagsmithClient, FlagsmithError
from flagtrail.runtime import check_access
from flagtrail.server.app import create_app

TOKEN = "t" * 24


@pytest.fixture
def app(runtime):
    runtime.config.api_token = TOKEN
    return TestClient(create_app(runtime, start_watcher=False))


def test_refuses_network_exposure_without_token():
    with pytest.raises(PermissionError):
        check_access(Config(host="0.0.0.0"))
    with pytest.raises(ValueError, match="at least"):
        check_access(Config(host="0.0.0.0", api_token="short"))
    check_access(Config(host="0.0.0.0", api_token=TOKEN))
    check_access(Config(host="0.0.0.0", allow_unauthenticated=True))  # behind a proxy
    check_access(Config(host="127.0.0.1"))


def test_api_needs_token_but_receiver_and_health_do_not(app):
    assert app.get("/api/status").status_code == 401
    assert app.get("/api/status", headers={"Authorization": "Bearer " + "x" * 24}).status_code == 401
    assert app.get("/api/status", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert app.get("/metrics").status_code == 401
    assert app.get("/healthz").status_code == 200
    assert app.post("/webhooks/flagsmith", content=b"{}").status_code == 401  # unsigned


def test_security_headers_and_no_public_schema(app, runtime):
    r = app.get("/healthz")
    assert r.headers["x-frame-options"] == "DENY" and "default-src 'self'" in r.headers[
        "content-security-policy"]
    runtime.config.demo = False
    assert TestClient(create_app(runtime, start_watcher=False)).get("/api/docs").status_code == 404


def test_webhook_size_cap_even_without_content_length(app):
    big = b"x" * 1_100_000
    assert app.post("/webhooks/flagsmith", content=big).status_code == 413
    chunks = (b"x" * 100_000 for _ in range(11))  # streamed: no Content-Length to trust
    assert app.post("/webhooks/flagsmith", content=chunks).status_code == 413


@pytest.mark.parametrize("body", [
    {"event_type": "FLAG_UPDATED", "data": []},
    {"event_type": "AUDIT_LOG_CREATED", "data": {"id": "1; DROP", "log": "x"}},
    {"event_type": "AUDIT_LOG_CREATED", "data": {"id": 1, "environment": "prod"}},
    {"event_type": ["x"], "data": {}},
])
def test_signed_but_malformed_webhook_is_400(app, body):
    raw, sig = signed(body)
    r = app.post("/webhooks/flagsmith", content=raw, headers={"X-Flagsmith-Signature": sig})
    assert r.status_code == 400


def test_nan_in_webhook_is_400_not_500(app):
    import hashlib
    import hmac
    raw = b'{"event_type": "AUDIT_LOG_CREATED", "data": {"id": 1, "log": NaN}}'
    sig = hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()
    assert app.post("/webhooks/flagsmith", content=raw,
                    headers={"X-Flagsmith-Signature": sig}).status_code == 400


def test_bounded_queries(app, runtime, monkeypatch):
    runtime.recorder.snapshot_all()
    h = {"Authorization": f"Bearer {TOKEN}"}
    assert app.get("/api/entries?limit=100000", headers=h).status_code == 422
    assert app.get("/api/at?environment=Production&time=yesterday", headers=h).status_code == 422
    from flagtrail import queries
    monkeypatch.setattr(queries, "MAX_EXPORT", 1)
    assert app.get("/api/export", headers=h).status_code == 413


# -- outbound: a hostile Flagsmith ---------------------------------------------


class Hostile(BaseHTTPRequestHandler):
    seen: ClassVar[list] = []
    mode = "redirect"

    def do_GET(self):
        Hostile.seen.append((self.path, self.headers.get("Authorization")))
        if Hostile.mode == "redirect" and self.path.startswith("/api/v1/projects"):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/steal")
            self.end_headers()
            return
        body = b"[" + b" " * 2048 + b"]" if Hostile.mode == "huge" else json.dumps(
            {"results": [], "next": "http://evil.example/api/v1/projects/?page=2"}).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def hostile():
    srv = HTTPServer(("127.0.0.1", 0), Hostile)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    Hostile.seen = []
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_redirect_is_refused_and_token_never_reaches_target(hostile):
    Hostile.mode = "redirect"
    with pytest.raises(FlagsmithError, match="redirect"):
        FlagsmithClient(hostile, "secret-token").projects()
    assert "/steal" not in [p for p, _ in Hostile.seen]


def test_pagination_to_another_host_is_refused(hostile):
    Hostile.mode = "next"
    with pytest.raises(FlagsmithError, match="refusing to send the token"):
        FlagsmithClient(hostile, "secret-token").projects()


def test_response_size_cap(hostile, monkeypatch):
    Hostile.mode = "huge"
    monkeypatch.setattr(http, "MAX_RESPONSE_BYTES", 1024)
    with pytest.raises(FlagsmithError, match="larger than"):
        FlagsmithClient(hostile, "secret-token").projects()


def test_origin_is_exact():
    assert http.same_origin("https://flagsmith.example.com/a", "https://FLAGSMITH.example.com:443/b")
    assert not http.same_origin("https://flagsmith.example.com.evil.io/", "https://flagsmith.example.com")
    assert not http.same_origin("http://flagsmith.example.com/", "https://flagsmith.example.com")
    assert not http.same_origin("https://flagsmith.example.com:8443/", "https://flagsmith.example.com")
