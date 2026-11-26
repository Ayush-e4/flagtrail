"""Wire configuration into a running recorder: ledger, anchors, alerts, watcher."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from .alerts import Alerter
from .config import Config, load_or_create_signer
from .flagsmith.client import FlagsmithClient
from .flagsmith.reconcile import PostgresAuditSource
from .ledger import Anchor, DirectoryAnchor, GitAnchor, Ledger, Verifier, WebhookAnchor
from .recorder import Recorder
from .watcher import Schedule, Watcher

log = logging.getLogger("flagtrail")


def build_anchors(cfg: Config) -> list[Anchor]:
    anchors: list[Anchor] = [DirectoryAnchor(d) for d in cfg.anchor_dirs]
    if cfg.git_anchor:
        anchors.append(GitAnchor(cfg.git_anchor, push=cfg.git_anchor_push))
    if cfg.webhook_anchor:
        anchors.append(WebhookAnchor(cfg.webhook_anchor))
    return anchors


@dataclass
class Runtime:
    config: Config
    ledger: Ledger
    recorder: Recorder
    watcher: Watcher
    verifiers: list[Verifier]
    anchors: list[Anchor]

    @classmethod
    def build(cls, cfg: Config) -> Runtime:
        cfg.data_dir.mkdir(parents=True, exist_ok=True)
        signer, created = load_or_create_signer(cfg)
        if created:
            log.warning("generated a new signing key at %s; back it up and store it "
                        "outside this host", cfg.key_file)
        verifiers = [signer.verifier(), *(Verifier.parse(k) for k in cfg.trusted_keys)]
        anchors = build_anchors(cfg)
        ledger = Ledger.open(cfg.db_path, origin=cfg.origin, signer=signer, anchors=anchors)
        client = None
        if cfg.flagsmith_url and cfg.flagsmith_token:
            client = FlagsmithClient(cfg.flagsmith_url, cfg.flagsmith_token)
        elif cfg.flagsmith_url:
            log.warning("FLAGTRAIL_FLAGSMITH_TOKEN is not set; snapshots are disabled")
        if not cfg.webhook_secret:
            log.warning("FLAGTRAIL_WEBHOOK_SECRET is not set; all webhooks will be rejected")
        alerter = Alerter(cfg.slack_webhook, cfg.alert_webhook, cfg.public_url)
        recorder = Recorder(ledger, client, webhook_secret=cfg.webhook_secret, alerter=alerter)
        source = PostgresAuditSource(cfg.flagsmith_database_url) if cfg.flagsmith_database_url else None
        schedule = Schedule(poll=cfg.poll_seconds, verify=cfg.verify_seconds)
        watcher = Watcher(recorder, verifiers, anchors, schedule, source)
        log.info("flagtrail log %s, verifier key %s", ledger.origin, signer.verifier().encode())
        return cls(cfg, ledger, recorder, watcher, verifiers, anchors)

    def start(self) -> None:
        self.watcher.start()

    def stop(self) -> None:
        self.watcher.stop()
        self.ledger.close()
