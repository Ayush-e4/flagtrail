"""One test per attack. Each plays the attacker with raw SQL, then audits."""

import json
import shutil
import sqlite3

import pytest

from flagtrail.ledger import (
    DirectoryAnchor,
    Ledger,
    Signer,
    SQLiteStore,
    TamperDetected,
    audit,
    consistency_bundle,
    inclusion_bundle,
    verify_consistency_bundle,
    verify_inclusion_bundle,
)
from flagtrail.ledger.audit import CRITICAL
from flagtrail.ledger.log import make_body
from flagtrail.ledger.merkle import leaf_hash
from flagtrail.ledger.proofs import ProofError


@pytest.fixture
def env(tmp_path):
    signer = Signer.generate("flagtrail-test")
    anchor = DirectoryAnchor(tmp_path / "anchor")
    ledger = Ledger.open(tmp_path / "trail.db", origin="test.local/trail", signer=signer,
                         anchors=[anchor])
    for i in range(10):
        ledger.append("flag.updated", {"flag": f"f{i}", "enabled": i % 2 == 0})
        ledger.checkpoint()
    return ledger, signer, anchor, tmp_path


def run_audit(env):
    ledger, signer, anchor, _ = env
    return audit(ledger.store, [signer.verifier()], [anchor], origin=ledger.origin)


def codes(report):
    return {f.code for f in report.findings if f.severity == CRITICAL}


def test_clean_log_verifies(env):
    report = run_audit(env)
    assert report.ok, report.findings
    assert report.sealed_size == 10


def test_edit_row(env):
    env[0].store.execute(
        "UPDATE entries SET body = replace(body, '\"enabled\":true', '\"enabled\":false') WHERE seq = 4")
    report = run_audit(env)
    assert "ENTRY_MODIFIED" in codes(report)
    assert 4 in report.tampered_seqs()


def test_delete_row(env):
    env[0].store.execute("DELETE FROM entries WHERE seq = 3")
    report = run_audit(env)
    assert "ENTRY_DELETED" in codes(report)


def test_swap_rows(env):
    db = env[0].store
    a, b = db.get(2), db.get(5)
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = 2", (b.body, b.leaf_hash))
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = 5", (a.body, a.leaf_hash))
    assert "ENTRY_REORDERED" in codes(run_audit(env))


def test_full_rewrite_with_recomputed_hashes(env):
    """The attack a plain hash chain misses: change entry 6 and recompute every
    stored hash so the database is perfectly self-consistent."""
    db = env[0].store
    row = db.get(6)
    data = json.loads(row.body)
    data["data"]["enabled"] = not data["data"]["enabled"]
    body = make_body(6, data["at"], data["kind"], data["data"])
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = 6", (body, leaf_hash(body)))
    db.execute("DELETE FROM checkpoints")  # and cover tracks in the database
    report = run_audit(env)
    rewrites = [f for f in report.findings if f.code == "HISTORY_REWRITTEN"]
    assert rewrites and (rewrites[0].first, rewrites[0].last) == (6, 6)
    assert 6 in report.tampered_seqs()


def test_forged_checkpoint_in_database(env):
    ledger, _, _, _ = env
    attacker = Signer.generate("flagtrail-test")
    from flagtrail.ledger.note import Checkpoint
    note = Checkpoint(ledger.origin, 10, b"\x00" * 32).sign(attacker)
    ledger.store.execute("UPDATE checkpoints SET note = ? WHERE size = 10", (note,))
    assert "CHECKPOINT_FORGED" in codes(run_audit(env))


def test_restore_old_backup(env):
    ledger, signer, anchor, tmp = env
    backup = sqlite3.connect(tmp / "backup.db")
    ledger.store._db.backup(backup)  # a real backup at 10 entries
    backup.close()
    ledger.append("flag.deleted", {"flag": "f0"})
    ledger.checkpoint()
    ledger.close()
    for suffix in ("", "-wal", "-shm"):
        (tmp / f"trail.db{suffix}").unlink(missing_ok=True)
    shutil.copy(tmp / "backup.db", tmp / "trail.db")
    report = audit(SQLiteStore(tmp / "trail.db"), [signer.verifier()], [anchor], origin="test.local/trail")
    assert "LOG_ROLLED_BACK" in codes(report)


def test_backdated_entry_warns(env):
    env[0].append("flag.updated", {"flag": "x"}, at="2001-01-01T00:00:00.000000Z")
    report = run_audit(env)
    assert any(f.code == "ENTRY_BACKDATED" for f in report.findings)


def test_writer_refuses_to_sign_over_tampering(env):
    ledger, signer, anchor, tmp = env
    db = ledger.store
    row = db.get(1)
    body = row.body.replace(b'"f1"', b'"zz"')
    db.execute("UPDATE entries SET body = ?, leaf_hash = ? WHERE seq = 1", (body, leaf_hash(body)))
    ledger.close()
    reopened = Ledger.open(tmp / "trail.db", signer=signer, anchors=[anchor])
    reopened.append("flag.updated", {"flag": "new"})
    with pytest.raises(TamperDetected):
        reopened.checkpoint()


def test_inclusion_and_consistency_bundles(env):
    ledger, signer, _, _ = env
    bundle = json.loads(json.dumps(inclusion_bundle(ledger, 3)))
    entry = verify_inclusion_bundle(bundle, signer.verifier())
    assert entry["data"]["flag"] == "f3"
    bundle["entry"] = bundle["entry"].replace('"f3"', '"f9"')
    with pytest.raises(ProofError):
        verify_inclusion_bundle(bundle, signer.verifier())

    old = ledger.store.checkpoints()[3][1]
    cb = consistency_bundle(ledger, old)
    assert verify_consistency_bundle(cb, signer.verifier()) == (4, 10)
    with pytest.raises(ProofError):
        verify_consistency_bundle(cb, Signer.generate("other").verifier())


def test_no_new_checkpoint_when_nothing_changed(env):
    assert env[0].checkpoint() is None


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(origin="evil/log"),
    lambda b: b.update(index=True),
    lambda b: b.update(tree_size=float(b["tree_size"])),
    lambda b: b.update(proof=["AAAA"]),
    lambda b: b.update(proof="nope"),
    lambda b: b.update(entry=123),
    lambda b: b.update(entry="not json"),
    lambda b: b.update(entry='{"seq":1e400}'),
    lambda b: b.pop("checkpoint"),
])
def test_malformed_bundles_raise_only_proof_error(env, mutate):
    ledger, signer, _, _ = env
    bundle = inclusion_bundle(ledger, 1)
    mutate(bundle)
    with pytest.raises(ProofError):
        verify_inclusion_bundle(bundle, signer.verifier())


def test_checkpoint_parsing_is_strict():
    from flagtrail.ledger.note import Checkpoint
    root = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    for bad in [f"o\n١\n{root}\n", f"o\n01\n{root}\n", f"\n1\n{root}\n", f"o\n1\n{root}\n\n",
                f"o\n1\n{root}"]:
        with pytest.raises(ValueError):
            Checkpoint.parse_body(bad)
    assert Checkpoint.parse_body(f"o\n1\n{root}\n").size == 1


def test_consistency_from_empty_checks_root():
    from flagtrail.ledger.merkle import EMPTY_ROOT, verify_consistency
    assert verify_consistency(0, 5, EMPTY_ROOT, b"\x01" * 32, [])
    assert not verify_consistency(0, 5, b"\x02" * 32, b"\x01" * 32, [])
