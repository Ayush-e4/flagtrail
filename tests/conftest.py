import copy
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from flagtrail.config import Config
from flagtrail.flagsmith.client import Environment, FlagsmithError
from flagtrail.runtime import Runtime
from flagtrail.trail_init import init_trail

FIX = Path(__file__).parent / "fixtures"
SECRET = "test-secret"


class FakeFlagsmith:
    """Stands in for the Flagsmith Admin API, backed by real captured documents."""

    base_url = "http://flagsmith.test/api/v1"

    def __init__(self) -> None:
        self.docs = {
            "dev-key": json.loads((FIX / "document_development.json").read_text(encoding="utf-8")),
            "prod-key": json.loads((FIX / "document_production.json").read_text(encoding="utf-8")),
        }
        self.envs = [Environment(1, "Development", "dev-key", 1, "Explore Project"),
                     Environment(2, "Production", "prod-key", 1, "Explore Project")]
        self.exps: dict[str, list] = {}     # api key -> experiments; absent = experimentation off
        self.metric_defs: dict[str, list] = {}
        self.people: dict[str, list] = {}   # api key -> identities with traits

    def experiments(self, api_key):
        if api_key not in self.exps:
            raise FlagsmithError("HTTP 403", 403)
        return copy.deepcopy(self.exps[api_key])

    def metrics(self, api_key):
        if api_key not in self.exps:
            raise FlagsmithError("HTTP 403", 403)
        return copy.deepcopy(self.metric_defs.get(api_key, []))

    def identities(self, api_key, limit):
        return copy.deepcopy(self.people.get(api_key, []))

    def environments(self):
        return list(self.envs)

    def environment_document(self, api_key):
        return copy.deepcopy(self.docs[api_key])

    def toggle(self, api_key: str, feature: str) -> bool:
        for fs in self.docs[api_key]["feature_states"]:
            if fs["feature"]["name"] == feature:
                fs["enabled"] = not fs["enabled"]
                return fs["enabled"]
        raise KeyError(feature)


def signed(body: dict) -> tuple[bytes, str]:
    raw = json.dumps(body).encode()
    return raw, hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()


def now_iso(offset: float = 0.0) -> str:
    when = datetime.now(timezone.utc) + timedelta(seconds=offset)
    return when.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class FakeAuditSource:
    """Stands in for Flagsmith's audit table (read-only queries)."""

    def __init__(self, rows=()):
        self.rows = list(rows)

    def rows_from(self, first):
        return [r for r in self.rows if r.id >= first]

    def rows_below(self, floor):
        return [r for r in self.rows if r.id < floor]

    def rows_since(self, when):
        return [r for r in self.rows
                if datetime.fromisoformat(r.created.replace("Z", "+00:00")) >= when]


def flag_webhook(env_id: int, env_name: str, feature: str, enabled: bool) -> dict:
    state = lambda on: {"enabled": on, "environment": {"id": env_id, "name": env_name},  # noqa: E731
                        "feature": {"id": 1, "name": feature, "project": {"id": 1, "name": "Explore Project"}},
                        "feature_segment": None, "feature_state_value": None, "identity": None,
                        "identity_identifier": None, "multivariate_feature_state_values": []}
    return {"event_type": "FLAG_UPDATED", "data": {
        "changed_by": "alice@example.com", "timestamp": now_iso(),
        "new_state": state(enabled), "previous_state": state(not enabled)}}


@pytest.fixture(autouse=True)
def _isolated_env(monkeypatch):
    """Tests never see the developer's own FLAGTRAIL_* settings."""
    import os
    for name in [k for k in os.environ if k.startswith("FLAGTRAIL_")]:
        monkeypatch.delenv(name)


@pytest.fixture
def runtime(tmp_path):
    cfg = Config(data_dir=tmp_path / "data", key_file=tmp_path / "data" / "signing.key",
                 webhook_secret=SECRET, anchor_dirs=[str(tmp_path / "anchor")], demo=True,
                 origin="test.local/flagtrail")
    trail = init_trail(cfg, cfg.origin)
    cfg.trusted_keys = [trail.verifier.encode()]
    rt = Runtime.build(cfg)
    fake = FakeFlagsmith()
    rt.recorder.client = fake  # type: ignore[assignment]
    rt.recorder.grace = 0.0
    rt.fake = fake  # type: ignore[attr-defined]
    rt.watcher.startup()
    yield rt
    rt.ledger.close()
    rt._lock.close()
