"""Webhook verification/normalization and snapshot/diff, on real Flagsmith payloads."""

import copy
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from flagtrail.flagsmith import snapshot as snap
from flagtrail.flagsmith import webhooks
from flagtrail.flagsmith.reconcile import AuditRow, compare

FIX = Path(__file__).parent / "fixtures"
SECRET = "s3cret"


def fixture(name: str) -> bytes:
    return (FIX / name).read_bytes()


def sign(body: bytes, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


# -- signatures ----------------------------------------------------------------

def test_valid_signature_accepted():
    body = fixture("webhook_flag_updated.json")
    webhooks.verify_signature(body, sign(body), SECRET)


@pytest.mark.parametrize("sig,secret", [(None, SECRET), ("", SECRET), ("00" * 32, SECRET),
                                        ("x", "")])
def test_bad_signatures_rejected(sig, secret):
    with pytest.raises(webhooks.WebhookError):
        webhooks.verify_signature(b"{}", sig, secret)


def test_signature_from_other_secret_rejected():
    body = fixture("webhook_flag_updated.json")
    with pytest.raises(webhooks.WebhookError):
        webhooks.verify_signature(body, sign(body, "other"), SECRET)


def test_real_captured_signature_verifies():
    # Exactly as delivered by Flagsmith 2.294 to our local receiver.
    log_line = json.loads((FIX.parent.parent / "tests" / "fixtures" / "captured_hook.json").read_text(encoding="utf-8"))
    webhooks.verify_signature(log_line["body"].encode(), log_line["sig"], SECRET)


# -- normalization ----------------------------------------------------------------

def test_flag_updated_has_before_and_after():
    kind, data = webhooks.normalize(fixture("webhook_flag_updated.json"))
    assert kind == "flagsmith.flag"
    assert data["feature"] and data["environment"] and data["actor"] == "admin@example.com"
    assert data["after"]["enabled"] is not None


def test_identity_override_is_named():
    _, data = webhooks.normalize(fixture("webhook_flag_updated_identity.json"))
    assert data["after"]["identity"] == "user-42"


def test_audit_record():
    kind, data = webhooks.normalize(fixture("webhook_audit_log_created.json"))
    assert kind == "flagsmith.audit"
    assert data["audit_id"] and data["log"] and data["actor"] == "admin@example.com"


def test_version_published():
    kind, data = webhooks.normalize(fixture("webhook_new_version_published.json"))
    assert kind == "flagsmith.flag" and data["event"] == "NEW_VERSION_PUBLISHED"
    assert data["feature"] == "checkout_v2"


def test_garbage_rejected():
    with pytest.raises(webhooks.WebhookError):
        webhooks.normalize(b"not json")


# -- snapshots -----------------------------------------------------------------------

def doc(name: str = "development") -> dict:
    return json.loads(fixture(f"document_{name}.json"))


def test_normalize_captures_flags_segments_identities():
    state = snap.normalize(doc())
    assert state["environment"]["name"] == "Development"
    assert "new_search" in state["flags"]
    assert state["flags"]["new_search"]["identity_overrides"]["user-42"]["enabled"] is True
    assert "beta_users" in state["segments"]


def test_state_hash_is_stable_and_sensitive():
    a, b = snap.normalize(doc()), snap.normalize(doc())
    assert snap.state_hash(a) == snap.state_hash(b)
    d = doc()
    d["feature_states"][0]["enabled"] = not d["feature_states"][0]["enabled"]
    assert snap.state_hash(snap.normalize(d)) != snap.state_hash(a)


def test_diff_names_exact_change():
    old = snap.normalize(doc())
    d = doc()
    fs = d["feature_states"][0]
    fs["enabled"] = not fs["enabled"]
    changes = snap.diff(old, snap.normalize(d))
    assert changes == [{"op": "changed", "path": f"flags.{fs['feature']['name']}.enabled",
                        "before": not fs["enabled"], "after": fs["enabled"]}]
    assert "→" in snap.describe(changes[0])


def test_diff_segment_rule_and_removed_flag():
    old = snap.normalize(doc())
    d = copy.deepcopy(doc())
    d["project"]["segments"][0]["rules"][0]["rules"][0]["conditions"][0]["value"] = "enterprise"
    removed = d["feature_states"].pop()
    changes = snap.diff(old, snap.normalize(d))
    ops = {(c["op"], c["path"].split(".")[0]) for c in changes}
    assert ("changed", "segments") in ops
    assert any((c["op"] == "removed" and c["path"] == f"flags.{removed['feature']['name']}")
               or c["path"].startswith(f"flags.{removed['feature']['name']}") for c in changes)


def test_baseline_diff():
    assert snap.diff(None, snap.normalize(doc()))[0]["op"] == "baseline"


# -- reconciliation ---------------------------------------------------------------------

def row(i: int, log: str) -> AuditRow:
    return AuditRow(i, "2026-11-26T00:00:00Z", log, "user #1", 1, 1, "FEATURE", 1)


def test_reconcile_finds_deleted_edited_and_missed():
    recorded = {10: {"log": "a"}, 11: {"log": "b"}, 12: {"log": "c"}}
    live = [row(10, "a"), row(12, "c (edited)"), row(13, "d")]
    codes = {(d.code, d.audit_id) for d in compare(recorded, live, 10)}
    assert codes == {("FLAGSMITH_AUDIT_DELETED", 11), ("FLAGSMITH_AUDIT_EDITED", 12),
                     ("FLAGSMITH_AUDIT_MISSED", 13)}


def test_reconcile_clean():
    assert compare({1: {"log": "a"}}, [row(1, "a")], 1) == []
