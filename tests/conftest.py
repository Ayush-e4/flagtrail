import copy
import hashlib
import hmac
import json
from pathlib import Path

import pytest

from flagtrail.config import Config
from flagtrail.flagsmith.client import Environment
from flagtrail.runtime import Runtime
from flagtrail.trail_init import init_trail

FIX = Path(__file__).parent / "fixtures"
SECRET = "test-secret"


class FakeFlagsmith:
    """Stands in for the Flagsmith Admin API, backed by real captured documents."""

    base_url = "http://flagsmith.test/api/v1"

    def __init__(self) -> None:
        self.docs = {
            "dev-key": json.loads((FIX / "document_development.json").read_text()),
            "prod-key": json.loads((FIX / "document_production.json").read_text()),
        }
        self.envs = [Environment(1, "Development", "dev-key", 1, "Explore Project"),
                     Environment(2, "Production", "prod-key", 1, "Explore Project")]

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


def flag_webhook(env_id: int, env_name: str, feature: str, enabled: bool) -> dict:
    state = lambda on: {"enabled": on, "environment": {"id": env_id, "name": env_name},  # noqa: E731
                        "feature": {"id": 1, "name": feature, "project": {"id": 1, "name": "Explore Project"}},
                        "feature_segment": None, "feature_state_value": None, "identity": None,
                        "identity_identifier": None, "multivariate_feature_state_values": []}
    return {"event_type": "FLAG_UPDATED", "data": {
        "changed_by": "alice@example.com", "timestamp": "2026-11-26T02:14:00Z",
        "new_state": state(enabled), "previous_state": state(not enabled)}}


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
