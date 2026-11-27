"""Regression tests for the red-team findings: every one must fail closed."""

import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

from flagtrail.cli import main as cli
from flagtrail.config import Config
from flagtrail.keyfile import create_signer, load_signer
from flagtrail.ledger import (
    Checkpoint,
    DirectoryAnchor,
    Ledger,
    Signer,
    TamperDetected,
    audit,
)
from flagtrail.ledger.audit import CRITICAL
from flagtrail.runtime import Runtime
from flagtrail.trail_init import init_trail

ORIGIN = "test.local/failclosed"


@pytest.fixture
def trail(tmp_path):
    signer = Signer.generate("ft")
    anchor = DirectoryAnchor(tmp_path / "anchor")
    ledger = Ledger.open(tmp_path / "trail.db", origin=ORIGIN, signer=signer, anchors=[anchor])
    for i in range(6):
        ledger.append("flag.updated", {"i": i})
        ledger.checkpoint()
    return ledger, signer, anchor, tmp_path


def critical(report):
    return {f.code for f in report.findings if f.severity == CRITICAL}


def run(trail, **kw):
    ledger, signer, anchor, _ = trail
    return audit(ledger.store, [signer.verifier()], [anchor], origin=ORIGIN, **kw)


def test_origin_swap_is_caught_by_audit_and_writer(trail):
    ledger, signer, _, tmp = trail
    ledger.store.execute("UPDATE meta SET value = 'evil/log' WHERE key = 'origin'")
    assert "ORIGIN_CHANGED" in critical(run(trail))
    with pytest.raises(TamperDetected):
        Ledger.open(tmp / "trail.db", origin=ORIGIN, signer=signer)


def test_origin_removed_with_entries_is_tampering(trail):
    ledger, signer, _, tmp = trail
    ledger.store.execute("DELETE FROM meta WHERE key = 'origin'")
    with pytest.raises(TamperDetected):
        Ledger.open(tmp / "trail.db", origin=ORIGIN, signer=signer)


def test_junk_anchor_file_is_critical_and_good_files_still_checked(trail):
    ledger, _, anchor, _ = trail
    (anchor.path / "zzz.checkpoint").write_text("garbage", encoding="utf-8")
    ledger.store.execute("UPDATE entries SET body = body || ' ' WHERE seq = 2")
    found = critical(run(trail))
    assert "CHECKPOINT_FORGED" in found and "ENTRY_MODIFIED" in found
    ledger.append("flag.updated", {"i": 99})
    with pytest.raises(TamperDetected):
        ledger.checkpoint()


def test_anchor_name_content_mismatch_is_forged(trail):
    _, _, anchor, _ = trail
    files = sorted(anchor.path.glob("*.checkpoint"))
    files[0].write_bytes(files[-1].read_bytes())  # older name, newer content
    assert "CHECKPOINT_FORGED" in critical(run(trail))


@pytest.mark.parametrize("body", [b"[]", b"42", b"null", b"[" * 100_000, b"\xff\xfe"])
def test_poison_row_does_not_crash_audit(trail, body):
    trail[0].store.execute("UPDATE entries SET body = ? WHERE seq = 1", (body,))
    report = run(trail)
    assert not report.ok and "AUDIT_FAILED" not in critical(report)


def test_text_body_and_junk_checkpoint_row(trail):
    ledger = trail[0]
    ledger.store.execute("UPDATE entries SET body = 'hello', leaf_hash = 'x' WHERE seq = 1")
    ledger.store.execute("UPDATE checkpoints SET note = X'00ff' WHERE size = 2")
    report = run(trail)
    assert {"ENTRY_MODIFIED", "CHECKPOINT_FORGED"} <= critical(report)


def test_writer_refuses_to_sign_after_rollback(trail):
    ledger, signer, anchor, tmp = trail
    ledger.store.execute("DELETE FROM entries WHERE seq >= 4")
    ledger.store.execute("DELETE FROM checkpoints WHERE size > 4")
    ledger.close()
    reopened = Ledger.open(tmp / "trail.db", origin=ORIGIN, signer=signer, anchors=[anchor])
    reopened.append("flag.updated", {"i": "new"})
    with pytest.raises(TamperDetected):  # the anchor still remembers size 6
        reopened.checkpoint()


def test_untrusted_and_foreign_checkpoints(trail):
    ledger, signer, anchor, _ = trail
    rogue = Signer.generate("rogue")
    for p in anchor.path.glob("*.checkpoint"):
        p.unlink()
    anchor.publish(Checkpoint(ORIGIN, 3, ledger.root(3)).sign(rogue))
    assert "CHECKPOINT_FORGED" in critical(run(trail))
    for p in anchor.path.glob("*.checkpoint"):
        p.unlink()
    anchor.publish(Checkpoint("other/log", 3, ledger.root(3)).sign(signer))
    assert "ORIGIN_MISMATCH" in critical(run(trail))


def test_stalled_sealing_becomes_critical(trail):
    ledger = trail[0]
    ledger.append("flag.updated", {"late": True})
    assert run(trail).ok
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    assert "UNSEALED_TOO_LONG" in critical(run(trail, now=later))


def test_runtime_needs_init_and_never_creates_keys(tmp_path):
    cfg = Config(data_dir=tmp_path / "d", key_file=tmp_path / "d" / "k", origin=ORIGIN)
    with pytest.raises(FileNotFoundError):
        Runtime.build(cfg)
    assert not (tmp_path / "d" / "k").exists()


def test_swapped_key_refuses_to_start(tmp_path):
    cfg = Config(data_dir=tmp_path / "d", key_file=tmp_path / "d" / "k", origin=ORIGIN,
                 anchor_dirs=[str(tmp_path / "a")])
    trail = init_trail(cfg, ORIGIN)
    cfg.trusted_keys = [trail.verifier.encode()]
    os.unlink(cfg.key_file)
    create_signer(cfg.key_file, "attacker")
    with pytest.raises(PermissionError):
        Runtime.build(cfg)


@pytest.mark.skipif(os.name == "nt", reason="Windows has no mode bits; see the ACL test below")
def test_file_modes_and_loose_key_refused(tmp_path):
    cfg = Config(data_dir=tmp_path / "d", key_file=tmp_path / "d" / "k", origin=ORIGIN)
    init_trail(cfg, ORIGIN)
    for p in (cfg.key_file, cfg.db_path):
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    assert stat.S_IMODE(cfg.data_dir.stat().st_mode) == 0o700
    with pytest.raises(FileExistsError):
        init_trail(cfg, ORIGIN)
    os.chmod(cfg.key_file, 0o644)
    with pytest.raises(PermissionError):
        load_signer(None, cfg.key_file)


@pytest.mark.skipif(os.name != "nt", reason="Windows ACLs")
def test_windows_key_is_limited_to_its_owner(tmp_path):
    import subprocess

    cfg = Config(data_dir=tmp_path / "d", key_file=tmp_path / "d" / "k", origin=ORIGIN)
    init_trail(cfg, ORIGIN)
    acl = subprocess.run(["icacls", str(cfg.key_file)], capture_output=True, encoding="utf-8",
                         errors="replace", check=True).stdout
    assert acl.count(":(") == 1, acl  # one entry: the current account...
    assert "(I)" not in acl and "(F)" in acl, acl  # ...not inherited, full control
    assert load_signer(None, cfg.key_file).verifier()  # and it still loads


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks")
def test_key_symlink_refused(tmp_path):
    key = tmp_path / "k"
    create_signer(key, "t")
    link = tmp_path / "link"
    try:
        link.symlink_to(key)
    except OSError:
        pytest.skip("creating symlinks needs Developer Mode or admin rights on Windows")
    with pytest.raises(PermissionError, match="symlink"):
        load_signer(None, link)


def test_watcher_blocks_sealing_after_tampering(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.verify()
    runtime.watcher.seal()
    runtime.ledger.store.execute("UPDATE entries SET body = body || ' ' WHERE seq = 0")
    assert not runtime.watcher.verify().ok
    runtime.ledger.append("x", {})
    assert runtime.watcher.seal() is None and runtime.watcher.sealing_blocked
    sealed = {int(p.name.split("-")[0]) for p in runtime.anchors[0].path.glob("*.checkpoint")}
    assert runtime.ledger.size not in sealed


def _cli_env(monkeypatch, tmp_path):
    d = tmp_path / "trail"
    monkeypatch.setenv("FLAGTRAIL_DATA_DIR", str(d))
    monkeypatch.setenv("FLAGTRAIL_ANCHOR_DIRS", str(tmp_path / "anchor"))
    monkeypatch.delenv("FLAGTRAIL_KEY_FILE", raising=False)
    assert cli(["init", "--origin", ORIGIN]) == 0
    cfg = Config.from_env()
    ledger = Ledger.open(cfg.db_path, origin=ORIGIN, signer=load_signer(None, cfg.key_file),
                         anchors=[DirectoryAnchor(tmp_path / "anchor")])
    for i in range(4):
        ledger.append("flag.updated", {"i": i})
        ledger.checkpoint()
    monkeypatch.setenv("FLAGTRAIL_ORIGIN", ORIGIN)
    monkeypatch.setenv("FLAGTRAIL_TRUSTED_KEYS", ledger.verifier().encode())
    return ledger


def test_cli_missing_anchor_is_critical(monkeypatch, tmp_path, capsys):
    _cli_env(monkeypatch, tmp_path)
    assert cli(["verify"]) == 0
    for p in (tmp_path / "anchor").iterdir():
        p.unlink()
    (tmp_path / "anchor").rmdir()
    assert cli(["verify", "--json"]) == 1
    assert "ANCHOR_UNREADABLE" in capsys.readouterr().out


def test_cli_witness_catches_full_rollback(monkeypatch, tmp_path, capsys):
    ledger = _cli_env(monkeypatch, tmp_path)
    witness = tmp_path / "auditor" / "witness.checkpoint"
    witness.parent.mkdir()
    assert cli(["verify", "--witness", str(witness)]) == 0 and witness.exists()
    # The host owner rolls everything back consistently: DB rows, DB checkpoints, anchors.
    ledger.store.execute("DELETE FROM entries WHERE seq >= 2")
    ledger.store.execute("DELETE FROM checkpoints WHERE size > 2")
    for p in (tmp_path / "anchor").glob("*.checkpoint"):
        if int(p.name.split("-")[0]) > 2:
            p.unlink()
    assert cli(["verify"]) == 0  # invisible from the host alone...
    capsys.readouterr()
    assert cli(["verify", "--json", "--witness", str(witness)]) == 1  # ...but not to the auditor
    assert "LOG_ROLLED_BACK" in {f["code"] for f in json.loads(capsys.readouterr().out)["findings"]}
