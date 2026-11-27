"""Remote witness: a running flagtrail can only ever append to what a witness saw."""

import json

import pytest
from conftest import flag_webhook, signed
from fastapi.testclient import TestClient

from flagtrail.cli import main as cli
from flagtrail.ledger import Checkpoint, Signer, WitnessFile
from flagtrail.server.app import create_app
from flagtrail.witness import witness


@pytest.fixture
def served(runtime):
    runtime.recorder.snapshot_all()
    runtime.watcher.seal()
    return TestClient(create_app(runtime, start_watcher=False))


def fetcher(client, override=None):
    def fetch(path):
        if override and path in override:
            return override[path]
        r = client.get(path)
        r.raise_for_status()
        return r.content
    return fetch


def grow(runtime):
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", True))
    runtime.recorder.ingest_webhook(raw, sig)
    runtime.watcher.seal()


def check(runtime, client, state, **kw):
    keys = kw.pop("keys", [runtime.ledger.signer.verifier()])
    return witness(fetcher(client, kw.pop("override", None)), WitnessFile(state), keys,
                   kw.pop("origin", runtime.config.origin))


def test_first_unchanged_extended(runtime, served, tmp_path):
    state = tmp_path / "w.checkpoint"
    assert check(runtime, served, state).code == "FIRST_SEEN"
    assert check(runtime, served, state).code == "UNCHANGED"
    grow(runtime)
    r = check(runtime, served, state)
    assert r.ok and r.code == "EXTENDED" and r.size == runtime.ledger.size


def test_rollback_is_caught(runtime, served, tmp_path):
    state = tmp_path / "w.checkpoint"
    old_note = runtime.ledger.latest_checkpoint()
    grow(runtime)
    check(runtime, served, state)
    r = check(runtime, served, state, override={"/api/checkpoint": old_note.encode()})
    assert not r.ok and r.code == "LOG_ROLLED_BACK"


def test_fork_at_same_size_is_caught(runtime, served, tmp_path):
    state = tmp_path / "w.checkpoint"
    check(runtime, served, state)
    fork = Checkpoint(runtime.config.origin, runtime.ledger.size, b"\x00" * 32).sign(runtime.ledger.signer)
    r = check(runtime, served, state, override={"/api/checkpoint": fork.encode()})
    assert not r.ok and r.code == "HISTORY_REWRITTEN"


def test_rewritten_history_fails_consistency(runtime, served, tmp_path):
    state = tmp_path / "w.checkpoint"
    check(runtime, served, state)
    old_size = runtime.ledger.size
    grow(runtime)
    # the host re-signs a different, longer history
    fake = Checkpoint(runtime.config.origin, runtime.ledger.size, b"\x11" * 32).sign(runtime.ledger.signer)
    path = f"/api/consistency?from={old_size}&to={runtime.ledger.size}"
    r = check(runtime, served, state, override={"/api/checkpoint": fake.encode()})
    assert not r.ok and r.code == "HISTORY_REWRITTEN"
    lie = json.dumps({"proof": ["AAAA"]}).encode()
    r = check(runtime, served, state, override={path: lie})
    assert not r.ok and r.code == "HISTORY_REWRITTEN"
    assert check(runtime, served, state).code == "EXTENDED"  # the honest log still passes


def test_wrong_key_or_origin(runtime, served, tmp_path):
    state = tmp_path / "w.checkpoint"
    other = Signer.generate("other").verifier()
    assert check(runtime, served, state, keys=[other]).code == "CHECKPOINT_FORGED"
    assert check(runtime, served, state, origin="evil/log").code == "ORIGIN_MISMATCH"
    assert not state.exists()
    with pytest.raises(ValueError):
        check(runtime, served, state, keys=[])


def test_consistency_endpoint_bounds(runtime, served):
    size = runtime.ledger.size
    assert served.get(f"/api/consistency?from=1&to={size}").status_code == 200
    assert served.get("/api/consistency?from=2&to=1").status_code == 404
    assert served.get(f"/api/consistency?from=1&to={size + 1}").status_code == 404
    assert served.get("/api/consistency?from=0&to=1").status_code == 422


def test_cli_exit_codes(runtime, served, tmp_path, monkeypatch, capsys):
    import flagtrail.http as http

    monkeypatch.setattr(http, "request", lambda url, **kw: fetcher(served)(url.split("testserver", 1)[1]))
    key = runtime.ledger.signer.verifier().encode()
    args = ["witness", "--url", "http://testserver", "--state", str(tmp_path / "w"), "--key", key,
            "--origin", runtime.config.origin]
    assert cli(args) == 0 and "FIRST_SEEN" in capsys.readouterr().out
    (tmp_path / "w").write_text(Checkpoint(runtime.config.origin, 99, b"\x00" * 32).sign(runtime.ledger.signer), encoding="utf-8")
    assert cli(args) == 1 and "LOG_ROLLED_BACK" in capsys.readouterr().out


def test_concurrent_runs_never_forget_a_newer_checkpoint(runtime, served, tmp_path):
    import threading

    state = tmp_path / "w.checkpoint"
    old_note = runtime.ledger.latest_checkpoint().encode()
    grow(runtime)
    grow(runtime)
    stalled, release = threading.Event(), threading.Event()

    def slow_fetch(path):  # run A saw the old checkpoint, then stalled before saving it
        stalled.set()
        release.wait(5)
        return old_note

    a = threading.Thread(target=witness, args=(slow_fetch, WitnessFile(state),
                                               [runtime.ledger.signer.verifier()], runtime.config.origin))
    a.start()
    stalled.wait(5)
    b = threading.Thread(target=check, args=(runtime, served, state))
    b.start()
    b.join(0.3)
    assert b.is_alive()  # B waits for A's lock instead of racing it
    release.set()
    a.join(5)
    b.join(5)
    held = Checkpoint.parse_body(state.read_text(encoding="utf-8").split("\n\n")[0] + "\n")
    assert held.size == runtime.ledger.size  # the newer checkpoint won
    assert not list(tmp_path.glob("*.tmp"))


def test_consistency_endpoint_hides_unsigned_growth(runtime, served):
    sealed = runtime.ledger.size
    raw, sig = signed(flag_webhook(2, "Production", "checkout_v2", False))
    runtime.recorder.ingest_webhook(raw, sig)  # appended, not sealed yet
    assert runtime.ledger.size == sealed + 1
    assert served.get(f"/api/consistency?from=1&to={sealed + 1}").status_code == 404
    assert served.get(f"/api/consistency?from=1&to={sealed}").status_code == 200
