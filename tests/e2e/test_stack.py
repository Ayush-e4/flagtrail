"""End to end against a real Flagsmith: honest changes are recorded quietly,
dishonest ones are caught, and the trail verifies (until we tamper with it).

    docker compose up -d --build --wait
    E2E_STACK=1 uv run pytest tests/e2e -v
    docker compose down -v      # the last test tampers with the trail: throwaway stacks only

Tests run in order and share one stack.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the compose stack: E2E_STACK=1")
ROOT = Path(__file__).resolve().parents[2]
FLAGSMITH = f"http://localhost:{os.environ.get('FLAGSMITH_PORT', '8000')}/api/v1"
FLAGTRAIL = f"http://localhost:{os.environ.get('FLAGTRAIL_PORT', '8080')}"
TIMEOUT = float(os.environ.get("E2E_TIMEOUT", "90"))
QUIET = float(os.environ.get("E2E_QUIET_SECONDS", "15"))  # how long "no alert" must hold


def compose(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=True, encoding="utf-8",
                          check=check)


def in_flagtrail(*args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return compose("exec", "-T", "flagtrail", *args, check=check)


def sql(query: str) -> str:
    return compose("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "flagsmith",
                   "-v", "ON_ERROR_STOP=1", "-tAc", query).stdout.strip()


def http(method: str, url: str, token: str, scheme: str, body: Any = None,
         headers: dict[str, str] | None = None, raw: bytes | None = None) -> Any:
    data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(url, method=method, data=data)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"{scheme} {token}")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = resp.read()
    return json.loads(payload) if payload else None


class Stack:
    def __init__(self) -> None:
        secret = lambda name: in_flagtrail("cat", f"/secrets/{name}").stdout.strip()  # noqa: E731
        self.fs_token, self.ft_token = secret("flagsmith-token"), secret("api-token")
        self.webhook_secret = secret("webhook-secret")
        envs = self.fs("GET", "environments/?project=1")["results"]
        self.envs = {e["name"]: e for e in envs}
        self.features = {f["name"]: f for f in self.fs("GET", "projects/1/features/")["results"]}

    def fs(self, method: str, path: str, body: Any = None) -> Any:
        return http(method, f"{FLAGSMITH}/{path}", self.fs_token, "Token", body)

    def ft(self, path: str) -> Any:
        return http("GET", f"{FLAGTRAIL}{path}", self.ft_token, "Bearer")

    def size(self) -> int:
        return int(self.ft("/api/entries?limit=1")["size"])

    def since(self, start: int) -> list[dict[str, Any]]:
        return [e for e in self.ft("/api/entries?limit=500")["entries"] if e["seq"] >= start]

    def alerts(self, start: int) -> list[str]:
        return [e["data"]["code"] for e in self.since(start) if e["kind"] == "flagtrail.alert"]

    def wait_for(self, what: str, check: Any) -> Any:
        deadline = time.monotonic() + TIMEOUT
        while time.monotonic() < deadline:
            found = check()
            if found:
                return found
            time.sleep(1)
        pytest.fail(f"timed out after {TIMEOUT:.0f}s waiting for {what}")

    def wait_for_alert(self, start: int, *codes: str) -> list[str]:
        return self.wait_for(f"alert {codes}", lambda: [c for c in self.alerts(start) if c in codes])

    def change_seen(self, start: int, env: str, flag: str) -> bool:
        """The served-state snapshot shows the change and Flagsmith's audit record arrived.
        (Which comes first is a race; an unexplained change only alerts after a grace period.)"""
        entries = self.since(start)
        snapshot = any(e["kind"] == "flagsmith.snapshot" and e["data"]["environment"] == env
                       and any(c.get("path", "").startswith(f"flags.{flag}.")
                               for c in e["data"]["changes"]) for e in entries)
        return snapshot and any(e["kind"] == "flagsmith.audit" for e in entries)

    def v1_state(self, env: str, flag: str) -> dict[str, Any]:
        key = self.envs[env]["api_key"]
        return dict(self.fs("GET", f"environments/{key}/featurestates/?feature_name={flag}")["results"][0])


def checkpoint_size() -> int:
    with urllib.request.urlopen(f"{FLAGTRAIL}/api/checkpoint", timeout=10) as resp:
        return int(resp.read().split(b"\n")[1])  # line 2 of a checkpoint is the tree size


@pytest.fixture(scope="module")
def stack() -> Stack:
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            if http("GET", f"{FLAGTRAIL}/healthz", "", "")["ok"] is True:
                return Stack()
        except OSError:
            pass
        time.sleep(1)
    pytest.fail("flagtrail never reported a healthy trail")


def test_deployment_has_no_serious_posture_issues(stack: Stack) -> None:
    status = stack.ft("/api/status")
    serious = [i["code"] for i in status.get("posture", []) if i["severity"] != "low"]
    assert serious == []


def test_honest_change_is_recorded_without_alerts(stack: Stack) -> None:
    start = stack.size()
    fs = stack.v1_state("Development", "new_checkout")
    key = stack.envs["Development"]["api_key"]
    stack.fs("PATCH", f"environments/{key}/featurestates/{fs['id']}/", {"enabled": not fs["enabled"]})
    stack.wait_for("the change in the trail", lambda: stack.change_seen(start, "Development", "new_checkout"))
    time.sleep(QUIET)
    assert stack.alerts(start) == []


def test_honest_versioned_publish_is_recorded_without_alerts(stack: Stack) -> None:
    start = stack.size()
    env, feature = stack.envs["Production"], stack.features["maintenance_mode"]
    stack.fs("POST", f"environments/{env['id']}/features/{feature['id']}/versions/", {
        "publish_immediately": True,
        "feature_states_to_update": [{"feature_segment": None, "enabled": True,
                                      "feature_state_value": {"type": "unicode", "string_value": ""}}]})
    stack.wait_for("the publish in the trail", lambda: stack.change_seen(start, "Production", "maintenance_mode"))
    time.sleep(QUIET)
    assert stack.alerts(start) == []


def test_direct_database_edit_is_caught(stack: Stack) -> None:
    start = stack.size()
    fs_id = stack.v1_state("Development", "banner_text")["id"]
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {int(fs_id)}")
    assert "SILENT_CHANGE" in stack.wait_for_alert(start, "SILENT_CHANGE")


def test_flip_and_revert_between_polls_is_caught(stack: Stack) -> None:
    start = stack.size()
    fs_id = int(stack.v1_state("Development", "new_checkout")["id"])
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {fs_id}; "
        f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {fs_id}")
    assert "HIDDEN_WRITE" in stack.wait_for_alert(start, "HIDDEN_WRITE")


def test_deleted_audit_record_is_caught(stack: Stack) -> None:
    start = stack.size()
    sql("DELETE FROM audit_auditlog WHERE id = (SELECT max(id) FROM audit_auditlog "
        "WHERE related_object_type = 'FEATURE_STATE')")
    assert stack.wait_for_alert(start, "FLAGSMITH_AUDIT_DELETED")


def test_database_edit_covered_by_forged_webhook_is_caught(stack: Stack) -> None:
    """Flagsmith keeps the webhook secret in its database, so whoever can edit flags
    there can also sign a webhook claiming the edit was a normal change."""
    start = stack.size()
    env, feature = stack.envs["Development"], stack.features["maintenance_mode"]
    fs = stack.v1_state("Development", "maintenance_mode")
    sql(f"UPDATE features_featurestate SET enabled = NOT enabled WHERE id = {int(fs['id'])}")
    event = json.loads((ROOT / "tests/fixtures/webhook_flag_updated.json").read_text(encoding="utf-8"))
    data = event["data"]
    data["changed_by"] = "admin@flagtrail.demo"
    data["timestamp"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    for state, enabled in (("previous_state", fs["enabled"]), ("new_state", not fs["enabled"])):
        data[state].update(enabled=enabled, feature_state_value=None)
        data[state]["environment"] = {"id": env["id"], "name": env["name"]}
        data[state]["feature"].update(id=feature["id"], name=feature["name"],
                                      project={"id": 1, "name": "Demo Shop"})
    body = json.dumps(event).encode()
    sig = hmac.new(stack.webhook_secret.encode(), body, hashlib.sha256).hexdigest()
    http("POST", f"{FLAGTRAIL}/webhooks/flagsmith", "", "", raw=body,
         headers={"X-Flagsmith-Signature": sig})
    assert stack.wait_for_alert(start, "UNCORROBORATED_CHANGE")
    assert "SILENT_CHANGE" not in stack.alerts(start)  # the forgery did explain the snapshot


def test_remote_witness_follows_the_live_log(stack: Stack, tmp_path: Path) -> None:
    key = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    cmd = ["uv", "run", "flagtrail", "witness", "--url", FLAGTRAIL, "--state", str(tmp_path / "w"),
           "--key", key, "--origin", "demo.flagtrail.local/flagsmith"]
    first = subprocess.run(cmd, cwd=ROOT, capture_output=True, encoding="utf-8")
    assert first.returncode == 0 and "FIRST_SEEN" in first.stdout, first.stdout + first.stderr
    size = stack.size()
    fs = stack.v1_state("Development", "banner_text")
    key_dev = stack.envs["Development"]["api_key"]
    stack.fs("PATCH", f"environments/{key_dev}/featurestates/{fs['id']}/", {"enabled": not fs["enabled"]})
    stack.wait_for("a newer checkpoint", lambda: checkpoint_size() > size)
    again = subprocess.run(cmd, cwd=ROOT, capture_output=True, encoding="utf-8")
    assert again.returncode == 0 and "EXTENDED" in again.stdout, again.stdout + again.stderr


def test_trail_verifies_and_proofs_check_offline(stack: Stack, tmp_path: Path) -> None:
    assert in_flagtrail("flagtrail", "verify", check=False).returncode == 0
    seq = next(e["seq"] for e in stack.since(0) if e["kind"] == "flagsmith.flag" and e["sealed"])
    proof = in_flagtrail("flagtrail", "prove", str(seq)).stdout
    (tmp_path / "proof.json").write_text(proof, encoding="utf-8")
    key = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()  # pinned, not what the API says
    cli = ROOT / "js/dist/cli.js"
    if not cli.exists() or shutil.which("node") is None:
        pytest.skip("JS verifier not built")
    out = subprocess.run(["node", str(cli), str(tmp_path / "proof.json"), "--key", key,
                          "--origin", "demo.flagtrail.local/flagsmith"], capture_output=True, encoding="utf-8")
    assert out.returncode == 0, out.stdout + out.stderr


def test_attestation_proves_one_flag_and_nothing_else(stack: Stack, tmp_path: Path) -> None:
    from datetime import datetime, timezone
    start_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    key_dev = stack.envs["Development"]["api_key"]
    for _ in range(2):  # off and on again (or on and off)
        start = stack.size()
        fs = stack.v1_state("Development", "new_checkout")
        stack.fs("PATCH", f"environments/{key_dev}/featurestates/{fs['id']}/",
                 {"enabled": not fs["enabled"]})
        stack.wait_for("the change in the trail",
                       lambda start=start: stack.change_seen(start, "Development", "new_checkout"))
    size = stack.size()
    stack.wait_for("the change to be signed", lambda: checkpoint_size() >= size)
    bundle = in_flagtrail("flagtrail", "attest", "Demo Shop/Development", "new_checkout",
                          "--from", start_time).stdout
    for private in ("admin@flagtrail.demo", "maintenance_mode", "banner_text", "Production"):
        assert private not in bundle, private  # other flags, environments and actors stay hidden
    (tmp_path / "attestation.json").write_text(bundle, encoding="utf-8")
    key = in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()
    out = subprocess.run(["uv", "run", "flagtrail", "check", str(tmp_path / "attestation.json"),
                          "--key", key, "--origin", "demo.flagtrail.local/flagsmith"],
                         cwd=ROOT, capture_output=True, encoding="utf-8")
    assert out.returncode == 0 and "✓ complete" in out.stdout, out.stdout + out.stderr
    assert out.stdout.count('"enabled"') >= 3  # the state before, and both changes
    cli = ROOT / "js/dist/cli.js"
    if cli.exists() and shutil.which("node") is not None:
        js = subprocess.run(["node", str(cli), str(tmp_path / "attestation.json"), "--key", key,
                             "--origin", "demo.flagtrail.local/flagsmith"], capture_output=True, encoding="utf-8")
        assert js.returncode == 0 and "✓ complete" in js.stdout, js.stdout + js.stderr


def test_tampering_with_the_trail_is_detected(stack: Stack) -> None:
    seq = next(e["seq"] for e in stack.since(0) if e["kind"] == "flagsmith.flag" and e["sealed"])
    in_flagtrail("python", "-c", "import sqlite3, sys; db = sqlite3.connect('/data/trail.db'); "
                 "db.execute(\"UPDATE entries SET body = body || ' ' WHERE seq = ?\", (int(sys.argv[1]),)); "
                 "db.commit()", str(seq))
    assert in_flagtrail("flagtrail", "verify", check=False).returncode == 1
    stack.wait_for("the server to flag the trail",
                   lambda: http("GET", f"{FLAGTRAIL}/healthz", "", "")["ok"] is False)
