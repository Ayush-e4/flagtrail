"""Security posture: how much a deployment's guarantees can actually be trusted.

flagtrail can only be as strong as where its key and anchors live. These
checks run at startup, are logged, and are shown in /api/status, so a weak
setup is never silently mistaken for a strong one.
"""

from __future__ import annotations

import os
import stat
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .config import Config

LOOPBACK = ("127.0.0.1", "::1", "localhost")


@dataclass(frozen=True)
class Issue:
    code: str
    severity: str  # high | medium | low
    message: str


def inside(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def check(cfg: Config) -> list[Issue]:
    out: list[Issue] = []

    def add(code: str, severity: str, message: str) -> None:
        out.append(Issue(code, severity, message))

    if not cfg.trusted_keys:
        add("TRUST_NOT_PINNED", "high", "FLAGTRAIL_TRUSTED_KEYS is not set, so flagtrail trusts "
            "whatever key it was started with. Pin the verifier key printed by `flagtrail init`.")
    if cfg.signing_key:
        add("KEY_IN_ENVIRONMENT", "medium", "the signing key is passed in an environment variable, "
            "visible to anyone who can read this process's environment; prefer "
            "FLAGTRAIL_KEY_FILE on a secret mount")
    elif cfg.key_file and inside(cfg.key_file, cfg.data_dir):
        add("KEY_NEXT_TO_DATA", "high", "the signing key sits next to the trail; whoever can "
            "rewrite the trail can also re-sign it. Move it to a secret mount or KMS.")
    external = [d for d in cfg.anchor_dirs if not inside(Path(d), cfg.data_dir)]
    if not (external or cfg.git_anchor_push or cfg.webhook_anchor):
        add("NO_EXTERNAL_ANCHOR", "high", "every anchor lives on the same disk as the trail, so "
            "a host owner can rewrite them together. Add an anchor they can't modify: an "
            "object-locked bucket mount, a pushed git remote, or a webhook witness.")
    if cfg.git_anchor and not cfg.git_anchor_push:
        add("GIT_ANCHOR_LOCAL", "medium", "the git anchor is never pushed, so it adds no "
            "protection beyond the local disk")
    if not cfg.api_token and cfg.host not in LOOPBACK:
        add("API_UNAUTHENTICATED", "medium", f"the API on {cfg.host} has no FLAGTRAIL_API_TOKEN "
            "(FLAGTRAIL_ALLOW_UNAUTHENTICATED=1); make sure the proxy in front authenticates")
    if not cfg.webhook_secret:
        add("NO_WEBHOOK_SECRET", "high", "FLAGTRAIL_WEBHOOK_SECRET is empty; every webhook "
            "will be rejected")
    if not cfg.flagsmith_database_url:
        add("NO_CORROBORATION", "medium", "FLAGTRAIL_FLAGSMITH_DATABASE_URL is not set, so webhooks "
            "are trusted on their signature alone. Flagsmith keeps the webhook secret in its "
            "database, so anyone with database access can forge one. Give flagtrail a read-only "
            "role on audit_auditlog to corroborate every reported change.")
    elif not cfg.row_watch:
        add("ROW_WATCH_OFF", "low", "strict mode is off: a flag changed directly in the database "
            "and changed back within one poll interval goes unnoticed. Set FLAGTRAIL_ROW_WATCH=1 "
            "(read-only, see the grants in the docs).")
    if cfg.demo:
        add("DEMO_MODE", "low", "the attack gallery is enabled (FLAGTRAIL_DEMO=1)")
    if os.name == "nt":  # Windows has no mode bits, so the check below would always fire
        add("PERMISSIONS_UNCHECKED", "medium", "on Windows flagtrail can't check who may read its "
            "files. `flagtrail init` limits the signing key to your account; keep the key and "
            f"{cfg.data_dir} in folders only you can open, and check a copied key with icacls.")
    elif cfg.data_dir.exists() and cfg.data_dir.stat().st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        add("DATA_DIR_SHARED", "medium", f"{cfg.data_dir} is accessible to other users; "
            "run chmod 700 on it")
    return out


def as_dicts(issues: list[Issue]) -> list[dict[str, Any]]:
    return [asdict(i) for i in issues]
