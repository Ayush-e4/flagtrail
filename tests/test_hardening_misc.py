"""Phase 3: escaping untrusted text, anchors that misbehave, safe git read-back."""

import json
import threading
import time

import pytest

from flagtrail import sanitize
from flagtrail.alerts import Alert, Alerter
from flagtrail.cli import main as cli
from flagtrail.cli_output import print_entry
from flagtrail.ledger import DirectoryAnchor, GitAnchor, Ledger, Signer
from flagtrail.ledger.anchors import AnchorUnavailable, clone_anchor
from flagtrail.queries import flag_history

ESC = "\x1b]0;pwned\x07\x1b[2J"
BIDI = "admin‮⁦"


def test_terminal_escapes_and_bidi_are_neutralised():
    out = sanitize.term(f"flag{ESC}{BIDI}")
    assert "\x1b" not in out and "‮" not in out and "\\x1b" in out and "\\u202e" in out
    assert sanitize.oneline("a\nFAKE LOG LINE") == "a\\nFAKE LOG LINE"
    assert sanitize.term("\x9b31m") == "\\x9b31m"  # C1 CSI, which JSON doesn't escape


def test_slack_cannot_be_made_to_ping_or_disguise_links():
    from flagtrail.notify import Slack
    msg = Alerter(dashboard_url="https://ft.example").message(Alert(
        "X", "critical", "<!channel> urgent", "click <https://evil.example|your dashboard>", seq=3))
    payload = Slack("slack", "info", url="https://hooks.example").render(msg)
    text = json.dumps(payload)
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text
    assert "<https://evil.example" not in text
    assert payload["blocks"][-1]["elements"][0]["url"] == "https://ft.example/#entry-3"


def test_cli_output_never_prints_raw_control_characters(capsys):
    entry = {"seq": 1, "at": "2026-11-26T00:00:00Z", "kind": "flagsmith.flag", "leaf_hash": "00",
             "data": {"feature": f"checkout{ESC}", "actor": BIDI, "environment": "prod",
                      "before": {"enabled": False}, "after": {"enabled": True}}}
    print_entry(entry, brief=False)
    out = capsys.readouterr().out
    assert "\x1b" not in out and "‮" not in out


def test_flag_history_matches_whole_names_only(trail_ledger):
    names = [e["data"]["feature"] for e in flag_history(trail_ledger, "checkout")
             if e["kind"] == "flagsmith.flag"]
    assert names == ["checkout"]


@pytest.fixture
def trail_ledger(tmp_path):
    ledger = Ledger.open(tmp_path / "t.db", origin="t/misc", signer=Signer.generate("t"))
    for name in ("checkout", "checkout_v2", "checkoutx"):
        ledger.append("flagsmith.flag", {"feature": name, "event": "FLAG_UPDATED"})
    return ledger


# -- anchors ---------------------------------------------------------------------


class SlowAnchor(DirectoryAnchor):
    def publish(self, note):
        time.sleep(1.0)
        super().publish(note)


def test_slow_anchor_does_not_block_capture(tmp_path):
    ledger = Ledger.open(tmp_path / "t.db", origin="t/slow", signer=Signer.generate("t"),
                         anchors=[SlowAnchor(tmp_path / "a")])
    ledger.append("x", {})
    sealing = threading.Thread(target=ledger.checkpoint)
    sealing.start()
    time.sleep(0.1)
    t0 = time.monotonic()
    ledger.append("x", {"while": "sealing"})  # must not wait for the slow publish
    assert time.monotonic() - t0 < 0.5
    sealing.join()


def test_failing_anchor_alerts_once(runtime):
    class Broken(DirectoryAnchor):
        def publish(self, note):
            raise OSError("bucket mount is read-only")

    runtime.ledger.anchors.append(Broken(runtime.config.data_dir.parent / "broken", "broken"))
    for i in range(3):
        runtime.ledger.append("x", {"i": i})
        runtime.watcher.verify()
        runtime.watcher.seal()
    codes = [e.data["code"] for e in runtime.ledger.entries(kind="flagtrail.alert")]
    assert codes == ["ANCHOR_PUBLISH_FAILED"]


@pytest.mark.parametrize("url", ["--upload-pack=touch /tmp/pwned", "-oProxyCommand=id", ""])
def test_git_url_can_never_be_an_option(tmp_path, url):
    with pytest.raises(ValueError):
        clone_anchor(url, tmp_path / "c")


def test_git_ext_transport_is_refused(tmp_path):
    marker = tmp_path / "pwned"
    with pytest.raises(AnchorUnavailable):
        clone_anchor(f"ext::sh -c touch% {marker}", tmp_path / "c")
    assert not marker.exists()


def test_git_anchor_reads_back_byte_for_byte_under_autocrlf(tmp_path, monkeypatch):
    """Git for Windows defaults to core.autocrlf=true, which would check a checkpoint
    out with \\r\\n line endings and make a clean trail look forged."""
    monkeypatch.setenv("GIT_CONFIG_COUNT", "1")  # like a user's global setting
    monkeypatch.setenv("GIT_CONFIG_KEY_0", "core.autocrlf")
    monkeypatch.setenv("GIT_CONFIG_VALUE_0", "true")
    repo = tmp_path / "remote-anchor"
    ledger = Ledger.open(tmp_path / "t.db", origin="t/git", signer=Signer.generate("t"),
                         anchors=[GitAnchor(repo)])
    ledger.append("x", {})
    note = ledger.checkpoint()
    rec = clone_anchor(str(repo), tmp_path / "clone").newest()
    assert rec is not None and rec.error is None and rec.text == note


def test_verify_reads_git_anchor_back_from_remote(tmp_path, monkeypatch, capsys):
    repo = tmp_path / "remote-anchor"
    (tmp_path / "trail").mkdir()
    signer = Signer.generate("t")
    ledger = Ledger.open(tmp_path / "trail" / "trail.db", origin="t/git", signer=signer,
                         anchors=[GitAnchor(repo)])
    for i in range(3):
        ledger.append("x", {"i": i})
        ledger.checkpoint()
    monkeypatch.setenv("FLAGTRAIL_DATA_DIR", str(tmp_path / "trail"))
    monkeypatch.setenv("FLAGTRAIL_ANCHOR_DIRS", str(repo))
    monkeypatch.setenv("FLAGTRAIL_ORIGIN", "t/git")
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", signer.verifier().encode())
    assert cli(["verify", "--anchor-git", str(repo)]) == 0
    assert "git-remote:" in capsys.readouterr().out
    assert cli(["verify", "--anchor-git", str(tmp_path / "missing")]) == 1  # fail closed
    assert "ANCHOR_UNREADABLE" in capsys.readouterr().out
