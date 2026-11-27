"""Notifications: Slack, Telegram, email and webhooks, from real alerts and reported
changes, escaped, retried, in order, and never leaking a channel's secret."""

import json
import logging
import socketserver
import threading
import time
import typing
from email import message_from_bytes
from email.policy import default
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import flag_webhook, signed

from flagtrail.alerts import Alert, Alerter
from flagtrail.cli import main as cli
from flagtrail.config import Config
from flagtrail.notify import (
    Email,
    Message,
    Notifier,
    PagerDuty,
    Slack,
    Telegram,
    Webhook,
    channels_from,
)


class Capture:
    """A local HTTP server that records every POST; ``fail`` answers 500 that many times."""

    def __init__(self, fail=0):
        self.posts, self.fail = [], fail
        cap = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if cap.fail:
                    cap.fail -= 1
                    self.send_response(500)
                else:
                    cap.posts.append((self.path, body))
                    self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def capture():
    c = Capture()
    yield c
    c.server.shutdown()


class SMTP(socketserver.StreamRequestHandler):
    """Just enough SMTP for smtplib, without STARTTLS."""
    mails: typing.ClassVar[list[bytes]] = []

    def handle(self):
        self.wfile.write(b"220 test\r\n")
        while line := self.rfile.readline():
            cmd = line.strip().upper()
            if cmd.startswith((b"EHLO", b"HELO")):
                self.wfile.write(b"250-test\r\n250 8BITMIME\r\n")
            elif cmd == b"DATA":
                self.wfile.write(b"354 go\r\n")
                data = b"".join(iter(self.rfile.readline, b".\r\n"))
                SMTP.mails.append(data)
                self.wfile.write(b"250 ok\r\n")
            elif cmd == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


@pytest.fixture
def smtp():
    SMTP.mails = []
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SMTP)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server.server_address[1]
    server.shutdown()


HOSTILE = Message("alert", "critical", "<!channel> <b>pwned</b>\nBcc: evil@example.com",
                  code="SILENT_CHANGE", environment="Shop / Production", seq=41,
                  changes=["flags.<script>.enabled: true → false"], link="https://ft.example/#entry-41")


def test_slack_and_telegram_render_and_deliver(capture):
    Slack("slack", "info", url=capture.url + "/hook").deliver(HOSTILE, 5)
    Telegram("telegram", "info", token="SECRET123", chat_id="42", api=capture.url).deliver(HOSTILE, 5)
    (_, sbody), (tpath, tbody) = capture.posts
    text = json.dumps(sbody)
    assert "<!channel>" not in text and "flagtrail prove 41" in text and "Shop / Production" in text
    assert sbody["blocks"][-1]["elements"][0]["url"] == "https://ft.example/#entry-41"
    assert tpath == "/botSECRET123/sendMessage" and tbody["parse_mode"] == "HTML"
    assert "<b>pwned</b>" not in tbody["text"] and "&lt;b&gt;pwned&lt;/b&gt;" in tbody["text"]
    assert "<code>flags.&lt;script&gt;.enabled: true → false</code>" in tbody["text"]


def test_email(smtp):
    mail = Email("email", "critical", host="127.0.0.1", port=smtp, sender="ft@example.com",
                 to=["ops@example.com"], tls="none")
    mail.deliver(HOSTILE, 5)
    got = message_from_bytes(SMTP.mails[0], policy=default)
    assert got["Bcc"] is None and "\n" not in got["Subject"]
    assert got["Subject"].startswith("[flagtrail] CRITICAL: <!channel>")
    html = got.get_body(("html",)).get_content()
    assert "<b>pwned</b>" not in html and "&lt;script&gt;" in html
    assert "flagtrail prove 41" in got.get_body(("plain",)).get_content()
    with pytest.raises(Exception, match="email: SMTPNotSupportedError"):  # no STARTTLS: refuse
        Email("email", "critical", host="127.0.0.1", port=smtp, sender="a@b.c",
              to=["x@y.z"]).deliver(HOSTILE, 5)


def test_retries_and_secrets_never_logged(caplog):
    flaky = Capture(fail=2)
    try:
        n = Notifier([Webhook("webhook", "info", url=flaky.url)], backoff=(0, 0))
        assert n.check(HOSTILE) == {"webhook": None} and len(flaky.posts) == 1
        caplog.set_level(logging.ERROR)
        bad = Notifier([Telegram("telegram", "info", token="SECRET123", chat_id="1",
                                 api="http://127.0.0.1:9")], backoff=(0,))
        assert bad.check(HOSTILE)["telegram"].startswith("telegram:")
        assert "SECRET123" not in caplog.text and "127.0.0.1:9" not in caplog.text
    finally:
        flaky.server.shutdown()


def test_levels_and_order(capture):
    hook = Webhook("webhook", "warning", url=capture.url)
    n = Notifier([hook], backoff=())
    for sev in ("info", "critical", "warning"):
        n.send(Message("alert", sev, sev))
    n.drain()
    assert [b["title"] for _, b in capture.posts] == ["critical", "warning"]


def test_a_reported_change_then_a_silent_one(runtime, capture):
    """What the team sees: the change feed names alice; the silent edit is an alert."""
    runtime.recorder.alerter = Alerter(Notifier([Webhook("webhook", "info", url=capture.url)],
                                                backoff=()), "https://ft.example")
    runtime.recorder.snapshot_all()  # the baseline
    on = runtime.fake.toggle("prod-key", "checkout_v2")
    runtime.recorder.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", on)))
    runtime.recorder.snapshot_all()
    off = runtime.fake.toggle("prod-key", "new_search")
    runtime.recorder.snapshot_all()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.recorder.alerter.notifier.drain()
    msgs = [b for _, b in capture.posts]
    feed = next(m for m in msgs if m["kind"] == "change")
    alert = next(m for m in msgs if m["code"] == "SILENT_CHANGE")
    assert msgs.index(feed) < msgs.index(alert)
    assert feed["actor"] == "alice@example.com" and feed["severity"] == "info"
    assert feed["changes"] == [f"flags.checkout_v2.enabled: {json.dumps(not on)} → {json.dumps(on)}"]
    assert alert["severity"] == "critical" and alert["environment"].endswith("Production")
    assert alert["changes"] == [f"flags.new_search.enabled: {json.dumps(not off)} → {json.dumps(off)}"]
    assert alert["link"] == f"https://ft.example/#entry-{alert['seq']}"
    assert Alerter().message(Alert("X", "info", "t")).changes == []


def test_config_and_cli(capture, monkeypatch, capsys):
    monkeypatch.setenv("FLAGTRAIL_ALERT_WEBHOOK", capture.url)
    monkeypatch.setenv("FLAGTRAIL_SMTP_HOST", "smtp.example.com")
    monkeypatch.setenv("FLAGTRAIL_EMAIL_TO", "a@example.com, b@example.com")
    chans = {c.name: c for c in channels_from(Config.from_env())}
    assert chans["email"].min_severity == "critical" and chans["email"].to == ["a@example.com",
                                                                               "b@example.com"]
    assert chans["webhook"].min_severity == "info"
    monkeypatch.delenv("FLAGTRAIL_SMTP_HOST")
    assert cli(["notify", "test"]) == 0
    assert "✓ webhook: delivered" in capsys.readouterr().out and capture.posts[0][1]["code"] == "TEST"
    assert cli(["notify", "test", "--channel", "slack"]) == 2
    monkeypatch.setenv("FLAGTRAIL_SLACK_MIN", "loud")
    monkeypatch.setenv("FLAGTRAIL_SLACK_WEBHOOK", capture.url)
    with pytest.raises(ValueError, match="unknown severity"):
        channels_from(Config.from_env())


def test_pagerduty(capture, monkeypatch, caplog):
    pd = PagerDuty("pagerduty", "critical", routing_key="R0UTING", api=capture.url + "/v2/enqueue")
    n = Notifier([pd], backoff=())
    n.send(Message("change", "info", "admin changed Shop / Production"))  # the feed never pages
    n.send(HOSTILE)
    n.send(HOSTILE)  # resent: same dedup key, PagerDuty keeps one incident
    n.drain()
    assert len(capture.posts) == 2
    path, event = capture.posts[0]
    assert path == "/v2/enqueue" and event["routing_key"] == "R0UTING"
    assert event["event_action"] == "trigger" and event["dedup_key"] == "flagtrail-SILENT_CHANGE-41"
    assert capture.posts[1][1]["dedup_key"] == event["dedup_key"]
    p = event["payload"]
    assert p["severity"] == "critical" and p["component"] == "Shop / Production"
    assert "\n" not in p["summary"] and p["summary"].startswith("<!channel>")
    assert p["custom_details"]["check_it"] == "flagtrail prove 41"
    assert event["links"][0]["href"] == "https://ft.example/#entry-41"
    caplog.set_level(logging.ERROR)
    down = PagerDuty("pagerduty", "critical", routing_key="R0UTING", api="http://127.0.0.1:9/x")
    assert Notifier([down], backoff=()).check(HOSTILE)["pagerduty"].startswith("pagerduty:")
    assert "R0UTING" not in caplog.text
    monkeypatch.setenv("FLAGTRAIL_PAGERDUTY_ROUTING_KEY", "R0UTING")
    chans = {c.name: c for c in channels_from(Config.from_env())}
    assert chans["pagerduty"].min_severity == "critical"
    assert "R0UTING" not in repr(Config.from_env()) and "R0UTING" not in repr(chans["pagerduty"])
