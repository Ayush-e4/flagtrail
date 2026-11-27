"""Experiment proofs: a clean run verifies as clean; every way of rigging one shows."""

import json
import time

import pytest
from conftest import now_iso

from flagtrail.attest_verify import SNAPSHOT
from flagtrail.experiment import experiment_proof, verify_experiment
from flagtrail.ledger import ProofError, Verifier, disclose

LATER = time.monotonic() + 3600


def _experiment(status="created", **kw):
    return {"id": 7, "name": "Green button", "hypothesis": "Green raises purchases",
            "status": status, "feature": {"id": 4, "name": "checkout_v2"},
            "metrics": [{"id": 1, "metric": 3, "metric_name": "purchase", "aggregation": "occurrence",
                         "direction": "up", "expected_direction": "increase"}],
            "created_at": "2026-11-26T10:00:00Z", "started_at": None, "ended_at": None, **kw}


class Run:
    """Drives one experiment through the fake Flagsmith, snapshotting each step."""

    def __init__(self, rt, status="created"):
        self.rt = rt
        rt.fake.exps["prod-key"] = [_experiment(status)]
        rt.fake.metric_defs["prod-key"] = [{"id": 3, "name": "purchase", "definition": {"event": "purchase"}}]
        self.step()

    @property
    def x(self):
        return self.rt.fake.exps["prod-key"][0]

    def step(self, **changes):
        self.x.update(changes)
        time.sleep(0.002)
        self.rt.recorder.snapshot_all()

    def flag(self):
        return next(f for f in self.rt.fake.docs["prod-key"]["feature_states"]
                    if f["feature"]["name"] == "checkout_v2")

    def hand_place(self, who):
        doc = self.rt.fake.docs["prod-key"]
        doc.setdefault("identity_overrides", []).append({"identifier": who, "identity_features": [
            {**self.flag(), "enabled": True, "multivariate_feature_state_values": []}]})

    def proof(self):
        self.rt.recorder.flush_suspects(LATER)
        self.rt.watcher.seal()
        return json.loads(json.dumps(experiment_proof(self.rt.ledger, "Production", "Green button")))

    def verdict(self, bundle=None):
        return verify_experiment(bundle or self.proof(), *self.rt.verifiers)


def _clean_run(rt):
    run = Run(rt)
    run.step(status="running", started_at=now_iso())
    run.step()
    run.step(status="completed", ended_at=now_iso())
    return run


def test_a_clean_run_is_clean(runtime):
    r = _clean_run(runtime).verdict()
    assert r["clean"] and r["pre_registered"] and r["complete"], (r["problems"], r["deviations"])
    assert [e["what"] for e in r["events"]] == ["registered (created)", "status: running",
                                                "status: completed"]
    assert r["plan"]["hypothesis"] == "Green raises purchases" and r["ended"]


def test_the_proof_reveals_no_other_flag_or_customer(runtime):
    run = Run(runtime)
    run.hand_place("alice@example.com")
    run.step(status="running")
    text = json.dumps(run.proof())
    for private in ("alice@example.com", "banner_text", "new_search", "Development"):
        assert private not in text, private


def test_editing_the_plan_after_the_start_is_a_deviation(runtime):
    run = Run(runtime)
    run.step(status="running")
    run.step(hypothesis="Green changes nothing")
    r = run.verdict()
    assert not r["clean"] and "plan changed: hypothesis" in r["deviations"][0], r["deviations"]


def test_revising_the_plan_before_the_start_is_fine(runtime):
    run = Run(runtime)
    run.step(hypothesis="Green raises purchases by 5%")
    run.step(status="running")
    assert run.verdict()["clean"]


@pytest.mark.parametrize("rig, shows", [
    (lambda run: run.flag().update(enabled=not run.flag()["enabled"]), "flag.enabled"),
    (lambda run: run.hand_place("bob@example.com"), "hand_placed: 0 → 1"),
])
def test_changing_what_is_served_while_running_is_a_deviation(runtime, rig, shows):
    run = Run(runtime)
    run.step(status="running")
    rig(run)
    run.step()
    r = run.verdict()
    assert not r["clean"] and shows in r["deviations"][0], r["deviations"]


def test_an_experiment_first_seen_running_was_not_pre_registered(runtime):
    run = Run(runtime, status="running")
    r = run.verdict()
    assert not r["pre_registered"] and not r["clean"] and not r["deviations"]


def _hide(run, bundle, paths):
    """Play a dishonest prover: re-disclose the environment's snapshots."""
    for item in bundle["attestation"]["entries"]:
        e = run.rt.ledger.get(item["index"])
        if e.kind == SNAPSHOT and e.data["environment_id"] == 2:
            item["disclosures"] = []
            disclose.commit(e.salted, paths(e), item["disclosures"])
    return json.loads(json.dumps(bundle))


BASE = [("environment",), ("environment_id",), ("project",), ("fields", "checkout_v2"),
        ("state", "flags", "checkout_v2")]


@pytest.mark.parametrize("paths, shows", [
    (lambda e: BASE, "no snapshot in this proof shows"),                          # all hidden
    (lambda e: [*BASE, ("state", "experiments", "7", "status")], "withholds part of"),
    (lambda e: [*BASE, ("state", "experiments", "7")] if e.data["state"]["experiments"]["7"]
     ["status"] == "created" else BASE, "missing"),                               # hidden later
])
def test_hiding_the_experiment_is_caught(runtime, paths, shows):
    run = _clean_run(runtime)
    bundle = _hide(run, run.proof(), paths)
    try:
        r = run.verdict(bundle)
    except ProofError as exc:
        assert shows in str(exc)
        return
    assert not r["clean"] and shows in " ".join(r["problems"] + r["deviations"]), r


def test_cutting_the_proof_short_is_caught(runtime):
    run = Run(runtime)
    run.step(status="running")
    run.step(hypothesis="Green changes nothing")
    bundle = run.proof()
    att = bundle["attestation"]
    att["entries"] = att["entries"][:3]
    att["window"]["to"] = att["window"]["from"]
    r = run.verdict(bundle)
    assert not r["complete"] and not r["clean"]


def test_the_proof_is_bound_to_the_question(runtime):
    run = _clean_run(runtime)
    bundle = run.proof()
    assert verify_experiment(bundle, *runtime.verifiers, expect={
        "experiment": "Green button", "environment": "Explore Project/Production"})["clean"]
    for wrong in ({"experiment": "8"}, {"environment": "Development"}):
        with pytest.raises(ProofError, match="this proof is about"):
            verify_experiment(bundle, *runtime.verifiers, expect=wrong)


def test_a_proof_of_another_flag_is_refused(runtime):
    from flagtrail.attest import attestation

    run = _clean_run(runtime)
    bundle = run.proof()
    start = bundle["attestation"]["window"]["from"]
    bundle["attestation"] = json.loads(json.dumps(attestation(
        runtime.ledger, "Production", "banner_text", start, segments=True, count=("identity_overrides",),
        extra=lambda e: [("state", "experiments", "7")])))
    with pytest.raises(ProofError, match="tests \"checkout_v2\""):
        run.verdict(bundle)


def test_an_unreported_plan_edit_also_alerts(runtime):
    run = Run(runtime)
    run.step(status="running")
    run.step(hypothesis="Green changes nothing")
    codes = [a.data["code"] for a in runtime.recorder.flush_suspects(LATER)]
    assert "SILENT_CHANGE" in codes


def test_what_flagsmith_changes_at_the_start_is_the_baseline(runtime):
    """Starting an experiment enables its rollout (and drops older experiments' ones)."""
    run = Run(runtime)
    run.flag().update(enabled=not run.flag()["enabled"])  # lands in the same snapshot as the start
    run.step(status="running")
    run.step()
    r = run.verdict()
    assert r["clean"] and r["served_at_start"]["flag"]["enabled"] == run.flag()["enabled"]


def test_the_cli_prints_a_clean_verdict(runtime, capsys):
    from flagtrail.cli_experiment import print_experiment

    assert print_experiment(_clean_run(runtime).verdict()) == 0
    assert "✓ CLEAN" in capsys.readouterr().out


def test_the_cli_prints_what_went_wrong(runtime, capsys):
    from flagtrail.cli_experiment import print_experiment

    run = Run(runtime)
    run.step(status="running")
    run.step(hypothesis="Green changes nothing")
    assert print_experiment(run.verdict()) == 1
    out = capsys.readouterr().out
    assert "✗ NOT CLEAN" in out and "plan changed" in out


def test_vectors_are_current(tmp_path):
    """tests/vectors/experiment.json holds the TypeScript verifier to these verdicts: it
    must match what this code generates (run scripts/gen_vectors.py after a change)."""
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    sys.path.insert(0, str(root / "scripts"))
    try:
        from gen_vectors import deterministic_signer
        from gen_vectors_exp import experiment_vectors
    finally:
        sys.path.pop(0)
    fresh = json.loads(json.dumps(experiment_vectors(deterministic_signer(), tmp_path)))
    assert fresh == json.loads((root / "tests" / "vectors" / "experiment.json").read_text(encoding="utf-8"))


def test_hand_placements_out_of_sight_are_a_problem():
    """If Flagsmith leaves identity overrides out of what flagtrail records, nobody can
    count users placed by hand, so the experiment can't be called clean."""
    from pathlib import Path

    v = json.loads((Path(__file__).parent / "vectors" / "experiment.json").read_text(encoding="utf-8"))
    blind = verify_experiment(next(c for c in v["cases"] if c["name"] == "blind")["bundle"],
                              Verifier.parse(v["verifier"]))
    assert not blind["clean"] and "placed by hand can't be counted" in blind["problems"][0]
