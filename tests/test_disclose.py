"""Selective disclosure: commitments, reveal paths, and a verifier that never bends."""

import base64
import json

import pytest

from flagtrail.ledger import (
    Ledger,
    Signer,
    SQLiteStore,
    audit,
    disclose,
    inclusion_bundle,
    verify_inclusion_bundle,
)
from flagtrail.ledger.canonical import canonicalize
from flagtrail.ledger.disclose import ANY, DisclosureError, commit, open_view, parse_path, plain, salt
from flagtrail.ledger.proofs import ProofError

DATA = {"environment": "Production", "state": {"flags": {
    "a": {"enabled": True, "value": 1, "identity_overrides": {"alice@example.com": {"enabled": False}}},
    "b": {"enabled": False, "value": None}}}, "list": [1, {"x": [True]}, 3], "empty": {}, "none": []}


def full(salted):
    out = []
    return commit(salted, None, out), out


def test_roundtrip_and_full_reveal():
    s = salt(DATA)
    assert plain(s) == DATA
    committed, shown = full(s)
    view, redacted = open_view(committed, shown)
    assert view == DATA and redacted == []
    assert "Production" not in json.dumps(committed)  # nothing readable in the hashed body


def test_partial_reveal_shows_only_what_was_asked():
    s = salt(DATA)
    shown = []
    committed = commit(s, [("state", "flags", "a", "enabled"), ("list", "1")], shown)
    view, redacted = open_view(committed, shown)
    assert view == {"state": {"flags": {"a": {"enabled": True}}}, "list": {"1": {"x": [True]}}}
    assert {(tuple(r["path"]), r["hidden"]) for r in redacted} == {
        ((), 3), (("state", "flags"), 1), (("state", "flags", "a"), 2), (("list",), 2)}
    assert "alice" not in json.dumps(shown)


def test_wildcards_and_nothing():
    s = salt(DATA)
    shown = []
    committed = commit(s, [("state", "flags", ANY, "enabled")], shown)
    view, _ = open_view(committed, shown)
    assert view["state"]["flags"] == {"a": {"enabled": True}, "b": {"enabled": False}}
    view, redacted = open_view(committed, [])
    assert view == {} and redacted == [{"path": [], "hidden": 5}]


def test_salts_hide_equal_values():
    one, two = commit(salt({"k": True})), commit(salt({"k": True}))
    assert one != two  # the same value commits differently every time


def test_scalar_data_needs_no_disclosures():
    assert commit(salt(7)) == 7 and open_view(7, []) == (7, [])


def test_parse_path():
    assert parse_path("state.flags.x.enabled") == ("state", "flags", "x", "enabled")
    assert parse_path('["a.b", "c"]') == ("a.b", "c")
    for bad in ["", "a..b", ".a", "[1]"]:
        with pytest.raises(ValueError):
            parse_path(bad)


def _bundle():
    s = salt(DATA)
    committed, shown = full(s)
    return committed, shown


def _disc(salt_b64, *rest):
    return canonicalize([salt_b64, *rest]).decode()


GOOD_SALT = base64.b64encode(b"\x01" * 16).decode()


@pytest.mark.parametrize("mutate", [
    lambda c, d: (c, [*d, d[0]]),                                   # given twice
    lambda c, d: (c, [*d, _disc(GOOD_SALT, "extra", 1)]),            # belongs elsewhere
    lambda c, d: (c, [d[0].replace("[", "[ ", 1), *d[1:]]),         # not canonical
    lambda c, d: (c, [*d, "not json"]),
    lambda c, d: (c, [*d, 5]),
    lambda c, d: (c, "nope"),
    lambda c, d: (c, [*d, _disc("short", "k", 1)]),                  # bad salt
    lambda c, d: (c, [*d, canonicalize([GOOD_SALT]).decode()]),      # wrong arity
    lambda c, d: ({**c, "extra": 1}, d),                             # not a commitment
    lambda c, d: ({"_sd": list(reversed(c["_sd"]))}, d),             # unsorted digests
    lambda c, d: ({"_sd": [*c["_sd"], "AAAA"]}, d),                  # junk digest
    lambda c, d: ([1, 2], []),                                       # raw array in a v2 body
])
def test_verifier_rejects(mutate):
    committed, shown = _bundle()
    c, d = mutate(committed, shown)
    with pytest.raises(DisclosureError):
        open_view(c, d)


def test_disclosure_in_the_wrong_place_is_rejected():
    element, member = _disc(GOOD_SALT, 1), _disc(GOOD_SALT, "k", 1)
    for committed, d in (({"_sd": [disclose.digest(element.encode())]}, element),
                         ({"_sdl": [disclose.digest(member.encode())]}, member)):
        with pytest.raises(DisclosureError, match="does not fit"):
            open_view(committed, [d])
    one = disclose.digest(member.encode())
    with pytest.raises(DisclosureError, match="does not fit"):  # one disclosure, used twice
        open_view({"_sd": sorted([disclose.digest(_disc(GOOD_SALT, "a", {"_sd": [one]}).encode()), one])},
                  [member, _disc(GOOD_SALT, "a", {"_sd": [one]})])


@pytest.fixture
def ledger(tmp_path):
    signer = Signer.generate("t")
    ledger = Ledger.open(tmp_path / "t.db", origin="t.local/x", signer=signer)
    ledger.append("flagsmith.snapshot", DATA)
    ledger.checkpoint()
    return ledger, signer


def test_inclusion_bundle_reveal_paths(ledger):
    ledger, signer = ledger
    b = json.loads(json.dumps(inclusion_bundle(ledger, 0, [("environment",)])))
    entry = verify_inclusion_bundle(b, signer.verifier())
    assert entry["data"] == {"environment": "Production"}
    assert entry["redacted"] == [{"path": [], "hidden": 4}]
    assert "alice" not in json.dumps(b) and "Black" not in json.dumps(b)
    whole = verify_inclusion_bundle(inclusion_bundle(ledger, 0), signer.verifier())
    assert whole["data"] == DATA and whole["redacted"] == []


def test_forged_disclosure_is_rejected(ledger):
    ledger, signer = ledger
    b = inclusion_bundle(ledger, 0, [("environment",)])
    member = json.loads(b["disclosures"][0])
    b["disclosures"] = [_disc(member[0], "environment", "Development")]
    with pytest.raises(ProofError, match="does not belong"):
        verify_inclusion_bundle(b, signer.verifier())


def test_v1_entries_still_verify_and_refuse_reveal(tmp_path):
    signer = Signer.generate("t")
    ledger = Ledger.open(tmp_path / "t.db", origin="t.local/x", signer=signer, format_version=1)
    ledger.append("k", {"a": 1})
    ledger.close()
    ledger = Ledger.open(tmp_path / "t.db", signer=signer)  # upgraded: new entries are v2
    ledger.append("k", {"a": 2})
    ledger.checkpoint()
    assert [e.data for e in ledger.entries()] == [{"a": 1}, {"a": 2}]
    assert verify_inclusion_bundle(inclusion_bundle(ledger, 0), signer.verifier())["v"] == 1
    assert verify_inclusion_bundle(inclusion_bundle(ledger, 1), signer.verifier())["v"] == 2
    with pytest.raises(ProofError, match="v1"):
        inclusion_bundle(ledger, 0, [("a",)])
    v1 = inclusion_bundle(ledger, 0)
    v1["disclosures"] = ["x"]
    with pytest.raises(ProofError):
        verify_inclusion_bundle(v1, signer.verifier())
    assert audit(ledger.store, [signer.verifier()], origin="t.local/x").ok


def test_old_database_gains_the_column(tmp_path):
    import sqlite3
    db = sqlite3.connect(tmp_path / "old.db")
    db.executescript("CREATE TABLE entries (seq INTEGER PRIMARY KEY, at TEXT NOT NULL, "
                     "kind TEXT NOT NULL, body BLOB NOT NULL, leaf_hash BLOB NOT NULL);")
    db.close()
    store = SQLiteStore(tmp_path / "old.db")
    assert "disclosures" in {r[1] for r in store.execute("PRAGMA table_info(entries)")}


@pytest.mark.parametrize("sql, why", [
    ("UPDATE entries SET disclosures = NULL", "deleted"),
    ("UPDATE entries SET disclosures = 'junk'", "no longer matches"),
    ("UPDATE entries SET disclosures = replace(disclosures, 'Production', 'Development')",
     "no longer matches"),
])
def test_audit_catches_disclosure_tampering(ledger, sql, why):
    ledger, signer = ledger
    ledger.store.execute(sql)
    report = audit(ledger.store, [signer.verifier()], origin="t.local/x")
    assert not report.ok
    assert any(f.code == "ENTRY_MODIFIED" and why in f.message for f in report.findings)


def test_vectors_are_current(tmp_path):
    """tests/vectors/disclosure.json is what the TypeScript verifier is held to: it must
    match what this code generates (run scripts/gen_vectors.py after a format change)."""
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_v2 import disclosure_vectors
    finally:
        sys.path.pop(0)
    fresh = json.loads(json.dumps(disclosure_vectors(deterministic_signer(), tmp_path)))
    assert fresh == json.loads((root / "tests" / "vectors" / "disclosure.json").read_text(encoding="utf-8"))
