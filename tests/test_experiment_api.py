"""Experiment proofs over the API, and the MCP tool that checks them locally."""

from fastapi.testclient import TestClient
from test_experiment_proof import Run, _clean_run
from test_mcp import tools_for

from flagtrail.experiment import verify_experiment
from flagtrail.server.app import create_app


def _client(runtime):
    runtime.watcher.seal()
    return TestClient(create_app(runtime, start_watcher=False))


def test_the_api_serves_a_proof_anyone_can_check(runtime):
    _clean_run(runtime)
    client = _client(runtime)
    r = client.get("/api/experiments/proof", params={"environment": "Production",
                                                    "experiment": "Green button"})
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    assert verify_experiment(r.json(), *runtime.verifiers)["clean"]
    missing = client.get("/api/experiments/proof", params={"environment": "Production",
                                                          "experiment": "nope"})
    assert missing.status_code == 404


def test_the_mcp_tool_checks_the_verdict_itself(runtime):
    _clean_run(runtime)
    api = _client(runtime)
    from flagtrail.mcp_experiment import experiment_integrity

    r = experiment_integrity(tools_for(runtime, api), "Production", "Green button")
    assert r["verified"] and r["clean"] and r["meaning"].startswith("clean")
    assert r["plan"]["hypothesis"] == "Green raises purchases"


def test_the_mcp_tool_reports_a_rigged_run(runtime):
    from flagtrail.mcp_experiment import experiment_integrity

    run = Run(runtime)
    run.step(status="running")
    run.step(hypothesis="Green changes nothing")
    r = experiment_integrity(tools_for(runtime, _client(runtime)), "Production", "7")
    assert r["verified"] and not r["clean"] and r["meaning"].startswith("NOT clean")
    assert "plan changed" in r["deviations"][0]


def test_the_mcp_tool_refuses_a_proof_of_something_else(runtime):
    from flagtrail.mcp_experiment import experiment_integrity

    _clean_run(runtime)
    api = _client(runtime)

    def swap(path, body):  # the server answers about another experiment id
        if path.startswith("/api/experiments/proof"):
            return {**body, "experiment_id": "8"}
        return body
    r = experiment_integrity(tools_for(runtime, api, tamper=swap), "Production", "Green button")
    assert r["verified"] is False and "REJECTED" in r["reason"]
    untrusted = experiment_integrity(tools_for(runtime, api, keys=[]), "Production", "7")
    assert untrusted["verified"] is False
