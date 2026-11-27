"""Postmortems: what happened to one environment over a window, every claim proven."""

import json
import re
import time

import pytest
from conftest import flag_webhook, signed

from flagtrail.ledger import ProofError, disclose
from flagtrail.postmortem import postmortem, verify_postmortem
from flagtrail.recorder import SNAPSHOT


@pytest.fixture
def incident(runtime):
    """Production: a reported toggle by alice, then a silent one; Development changes
    meanwhile. A customer-specific identity override exists the whole time."""
    runtime.fake.docs["prod-key"]["identity_overrides"] = [{"identifier": "alice@example.com",
        "identity_features": [{"feature": {"name": "checkout_v2"}, "enabled": False}]}]
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    time.sleep(0.01)
    start = runtime.ledger.get(runtime.ledger.size - 1).at
    on = runtime.fake.toggle("prod-key", "checkout_v2")
    runtime.recorder.ingest_webhook(*signed(flag_webhook(2, "Production", "checkout_v2", on)))
    runtime.recorder.snapshot_all()
    runtime.fake.toggle("dev-key", "new_search")
    runtime.fake.toggle("prod-key", "new_search")  # nobody reports this one
    runtime.recorder.snapshot_all()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    return start, runtime.verifiers


def _fresh(bundle):
    return json.loads(json.dumps(bundle))


def test_postmortem_tells_what_happened(runtime, incident):
    start, keys = incident
    bundle = _fresh(postmortem(runtime.ledger, "Production", start))
    text = json.dumps(bundle)
    for secret in ("alice@example.com\"", "Development", "prod-key"):
        assert secret not in text, secret
    r = verify_postmortem(bundle, *keys)
    assert r["complete"], r["problems"]
    assert r["environment"]["name"] == "Production"
    by_flag = {c["flag"]: c for c in r["changes"]}
    assert set(by_flag) == {"checkout_v2", "new_search"}
    assert by_flag["checkout_v2"]["verdict"] == "reported"
    assert by_flag["checkout_v2"]["path"] == ["flags", "checkout_v2", "enabled"]
    assert by_flag["new_search"]["verdict"] == "silent"
    assert r["summary"]["actors"] == ["alice@example.com"]
    assert r["summary"]["silent"] == 1 and r["summary"]["reported"] == 1
    assert [a["code"] for a in r["alerts"]] == ["SILENT_CHANGE"]
    assert r["alerts_elsewhere"] == 1  # Development's silent change, contents withheld
    report = r["reports"][0]
    assert report["seq"] in by_flag["checkout_v2"]["reported_by"]
    assert report["actor"] == "alice@example.com" and report["scope"] == "environment"


def test_identity_overrides_are_a_count(runtime, incident):
    start, keys = incident
    runtime.fake.docs["prod-key"]["identity_overrides"].append({"identifier": "bob@example.com",
        "identity_features": [{"feature": {"name": "checkout_v2"}, "enabled": True}]})
    runtime.recorder.snapshot_all()
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    r = verify_postmortem(postmortem(runtime.ledger, "Production", start), *keys)
    assert r["complete"], r["problems"]
    hand = [c for c in r["changes"] if c["path"][-1] == "identity_overrides"]
    assert [(c["before"], c["after"], c["verdict"]) for c in hand] == [(1, 2, "silent")]


def _rewrite(runtime, bundle, seq, reveal):
    item = next(i for i in bundle["entries"] if i["index"] == seq)
    item["disclosures"] = []
    disclose.commit(runtime.ledger.get(seq).salted, reveal, item["disclosures"])


def _kinds(bundle, kind):
    return [i["index"] for i in bundle["entries"] if json.loads(i["entry"])["kind"] == kind]


@pytest.mark.parametrize("attack, match", [
    (lambda rt, b: b["entries"].pop(2), "consecutive"),
    (lambda rt, b: b["entries"].pop(0), "start at a snapshot"),
    (lambda rt, b: b.update(environment_id=1), "start at a snapshot"),
    (lambda rt, b: b.update(entries=[]), "1 to"),
    (lambda rt, b: b.update(tree_size=b["tree_size"] + 1), "index|match"),
    # hide the silent alert: it now looks trail-wide, which must be disclosed
    (lambda rt, b: _rewrite(rt, b, _kinds(b, "flagtrail.alert")[0], [("code",)]),
     "does not disclose its code"),
    (lambda rt, b: _rewrite(rt, b, _kinds(b, "flagtrail.alert")[-1], [("code",), ("about",)]),
     "withholds"),
    # withhold who made the change
    (lambda rt, b: _rewrite(rt, b, _kinds(b, "flagsmith.flag")[0], [("environment_id",)]),
     "report .* withholds"),
    (lambda rt, b: _rewrite(rt, b, _kinds(b, "flagsmith.flag")[0], [("actor",)]),
     "does not disclose which environment"),
    # withhold a flag from a Production snapshot
    (lambda rt, b: _rewrite(rt, b, _kinds(b, SNAPSHOT)[-1], [
        ("environment",), ("environment_id",), ("project",), ("fields",), ("explained_by",),
        ("previous",), ("state", "segments"), ("state", "settings")]), "withholds"),
])
def test_tampering_or_withholding_is_caught(runtime, incident, attack, match):
    start, keys = incident
    bundle = _fresh(postmortem(runtime.ledger, "Production", start))
    attack(runtime, bundle)
    try:
        r = verify_postmortem(bundle, *keys)
    except ProofError as exc:
        assert re.search(match, str(exc)), exc
        return
    assert not r["complete"] and any(re.search(match, p) for p in r["problems"]), r["problems"]


def test_window_and_binding(runtime, incident):
    start, keys = incident
    with pytest.raises(ProofError, match="no signed snapshot"):
        postmortem(runtime.ledger, "Production", "2000-01-01T00:00:00Z")
    with pytest.raises(ValueError, match="ends before"):
        postmortem(runtime.ledger, "Production", start, "2000-01-01T00:00:00Z")
    bundle = postmortem(runtime.ledger, "Production", start)
    with pytest.raises(ProofError, match="not Development"):
        verify_postmortem(bundle, *keys, expect={"environment": "Development"})
    with pytest.raises(ProofError, match="covers from"):
        verify_postmortem(bundle, *keys, expect={"from": "2001-01-01T00:00:00Z"})
    assert verify_postmortem(bundle, *keys, expect={"environment": "Explore Project/Production",
                                                    "from": start, "to": None})["complete"]
    # a window that ended a moment ago: the settle period hasn't passed, but the log ends
    end = runtime.ledger.get(runtime.ledger.size - 1).at
    r = verify_postmortem(postmortem(runtime.ledger, "Production", start, end), *keys)
    assert r["complete"] and r["covers"]["log_end"] and r["summary"]["changes"] == 2


def test_dev_postmortem_sees_its_own_silent_change(runtime, incident):
    start, keys = incident
    r = verify_postmortem(postmortem(runtime.ledger, "Development", start), *keys)
    assert r["complete"], r["problems"]
    assert [(c["flag"], c["verdict"]) for c in r["changes"]] == [("new_search", "silent")]
    assert r["reports"] == [] and r["alerts_elsewhere"] == 1


def test_a_webhook_after_its_snapshot_still_names_the_author(runtime, incident):
    """The poll can see a change before Flagsmith's webhook arrives; the recorder links
    the late report in a signed entry, so the postmortem still shows who made it."""
    start, keys = incident
    on = runtime.fake.toggle("prod-key", "banner_text")
    runtime.recorder.snapshot_all()  # first: no report yet
    runtime.recorder.ingest_webhook(*signed(flag_webhook(2, "Production", "banner_text", on)))
    runtime.recorder.snapshot_all()  # unchanged; the webhook explains the earlier snapshot
    runtime.recorder.flush_suspects(now=time.monotonic() + 60)
    runtime.watcher.seal()
    bundle = _fresh(postmortem(runtime.ledger, "Production", start))
    r = verify_postmortem(bundle, *keys)
    assert r["complete"], r["problems"]
    late = next(c for c in r["changes"] if c["flag"] == "banner_text")
    assert late["verdict"] == "reported" and late["reported_by"], late
    link = _kinds(bundle, "flagtrail.explained")[0]
    _rewrite(runtime, bundle, link, [("environment_id",)])
    r = verify_postmortem(bundle, *keys)
    assert not r["complete"] and any("withholds which reports" in p for p in r["problems"])


def test_an_alert_cannot_hide_which_change_it_is_about(runtime, incident):
    """Hiding the path in a SILENT_CHANGE alert would make the silent change look reported."""
    start, keys = incident
    bundle = _fresh(postmortem(runtime.ledger, "Production", start))
    seq = verify_postmortem(bundle, *keys)["alerts"][0]["seq"]
    data = runtime.ledger.get(seq).data
    _rewrite(runtime, bundle, seq, [*((k,) for k in data if k != "context"), ("context", "snapshot"),
                                    ("context", "changes", "0", "op")])
    r = verify_postmortem(bundle, *keys)
    assert not r["complete"] and any("which changes it is about" in p for p in r["problems"])


def test_a_window_past_the_end_of_time_is_refused(runtime, incident):
    start, _ = incident
    with pytest.raises(ValueError, match="too late"):
        postmortem(runtime.ledger, "Production", start, "9999-12-31T23:59:59Z")
