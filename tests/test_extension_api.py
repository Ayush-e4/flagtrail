"""What the browser extension asks flagtrail: which environment a Flagsmith page shows."""

from fastapi.testclient import TestClient

from flagtrail.server.app import create_app


def test_environments(runtime):
    client = TestClient(create_app(runtime, start_watcher=False))
    assert client.get("/api/environments").json() == {"environments": []}  # none found yet
    runtime.recorder.snapshot_all()
    envs = {e["client_key"]: e for e in client.get("/api/environments").json()["environments"]}
    prod = envs["prod-key"]
    assert prod["name"] == "Production" and isinstance(prod["id"], int) and prod["project"]
    assert prod["since"].endswith("Z")
    first = prod["since"]
    runtime.fake.toggle("prod-key", "checkout_v2")
    runtime.recorder.snapshot_all()
    again = {e["client_key"]: e for e in client.get("/api/environments").json()["environments"]}
    assert again["prod-key"]["since"] == first  # the start of the history, not the latest
    runtime.config.api_token = "t0ken"
    assert client.get("/api/environments").status_code == 401
