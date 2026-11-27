"""Wire configuration into a running recorder: ledger, anchors, alerts, watcher."""

from __future__ import annotations

import contextlib
import logging
import os
from dataclasses import dataclass, field
from typing import IO, Any

from . import posture
from .alerts import Alerter
from .config import Config
from .flagsmith.client import FlagsmithClient
from .flagsmith.reconcile import PostgresAuditSource
from .keyfile import load_signer
from .ledger import Anchor, DirectoryAnchor, GitAnchor, Ledger, Verifier, WebhookAnchor
from .notify import Notifier, channels_from
from .reconciler import Corroborator
from .recorder import Recorder
from .watcher import Schedule, Watcher

log = logging.getLogger("flagtrail")


def build_anchors(cfg: Config, *, create: bool = True) -> list[Anchor]:
    anchors: list[Anchor] = [DirectoryAnchor(d, create=create) for d in cfg.anchor_dirs]
    if cfg.git_anchor:
        anchors.append(GitAnchor(cfg.git_anchor, push=cfg.git_anchor_push) if create
                       else DirectoryAnchor(cfg.git_anchor, f"git:{cfg.git_anchor}", create=False))
    if cfg.webhook_anchor:
        anchors.append(WebhookAnchor(cfg.webhook_anchor))
    return anchors


def pinned_verifiers(cfg: Config, own: Verifier | None) -> list[Verifier]:
    """Trusted keys come from configuration only. The key on disk is never trusted
    just because it is there: if it isn't pinned, it may have been swapped."""
    if not cfg.trusted_keys:
        if own is None:
            raise ValueError("no trusted key: set FLAGTRAIL_TRUSTED_KEYS or pass --key")
        return [own]
    keys = [Verifier.parse(k) for k in cfg.trusted_keys]
    if own is not None and own.encode() not in {k.encode() for k in keys}:
        raise PermissionError("the signing key is not one of FLAGTRAIL_TRUSTED_KEYS; it may have "
                              "been replaced. Refusing to start.")
    return keys


MIN_TOKEN_LENGTH = 16


def check_access(cfg: Config) -> None:
    """Never serve flag history to the network without a token, unless told to."""
    if cfg.api_token is not None and len(cfg.api_token) < MIN_TOKEN_LENGTH:
        raise ValueError(f"FLAGTRAIL_API_TOKEN must be at least {MIN_TOKEN_LENGTH} characters "
                         "(try: python -c 'import secrets; print(secrets.token_urlsafe(32))')")
    if cfg.host not in posture.LOOPBACK and not cfg.api_token and not cfg.allow_unauthenticated:
        raise PermissionError(
            f"refusing to serve on {cfg.host} without FLAGTRAIL_API_TOKEN. Set a token, or set "
            "FLAGTRAIL_ALLOW_UNAUTHENTICATED=1 if an authenticating proxy sits in front.")


def lock_data_dir(cfg: Config) -> IO[Any]:
    """One writer per trail: a second process would fork the log."""
    fh = open(cfg.data_dir / ".lock", "a+")  # noqa: SIM115 - held for the process lifetime
    try:
        import fcntl

        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        fh.close()
        raise RuntimeError(f"another flagtrail process is already using {cfg.data_dir}") from None
    except ImportError:  # pragma: no cover - non-POSIX
        pass
    return fh


@dataclass
class Runtime:
    config: Config
    ledger: Ledger
    recorder: Recorder
    watcher: Watcher
    verifiers: list[Verifier]
    anchors: list[Anchor]
    posture: list[posture.Issue] = field(default_factory=list)
    _lock: Any = None

    @classmethod
    def build(cls, cfg: Config) -> Runtime:
        if not cfg.origin:
            raise ValueError("FLAGTRAIL_ORIGIN is required (`flagtrail init` printed it)")
        check_access(cfg)
        if cfg.row_watch and not cfg.flagsmith_database_url:
            raise ValueError("FLAGTRAIL_ROW_WATCH=1 needs FLAGTRAIL_FLAGSMITH_DATABASE_URL")
        os.umask(0o077)  # trail.db, WAL files and anchors readable by this user only
        if not cfg.db_path.exists():
            raise FileNotFoundError(f"no trail at {cfg.db_path}; run `flagtrail init` first")
        lock = lock_data_dir(cfg)
        signer = load_signer(cfg.signing_key, cfg.key_file)
        verifiers = pinned_verifiers(cfg, signer.verifier())
        anchors = build_anchors(cfg)
        ledger = Ledger.open(cfg.db_path, origin=cfg.origin, signer=signer, anchors=anchors,
                             verifiers=verifiers)
        client = None
        if cfg.flagsmith_url and cfg.flagsmith_token:
            client = FlagsmithClient(cfg.flagsmith_url, cfg.flagsmith_token)
        alerter = Alerter(Notifier(channels_from(cfg)), cfg.public_url)
        source = PostgresAuditSource(cfg.flagsmith_database_url) if cfg.flagsmith_database_url else None
        recorder = Recorder(ledger, client, webhook_secret=cfg.webhook_secret, alerter=alerter,
                            corroborator=Corroborator(source) if source else None)
        schedule = Schedule(poll=cfg.poll_seconds, verify=cfg.verify_seconds,
                            rows=cfg.row_watch_seconds)
        watcher = Watcher(recorder, verifiers, anchors, schedule, source)
        if cfg.row_watch and source is not None and cfg.flagsmith_database_url:
            from .flagsmith.rows import PostgresRowSource
            from .row_watch import RowWatch

            watcher.row_watch = RowWatch(PostgresRowSource(cfg.flagsmith_database_url), source,
                                         recorder)
        issues = posture.check(cfg)
        for issue in issues:
            log.warning("security posture [%s] %s: %s", issue.severity, issue.code, issue.message)
        log.info("flagtrail log %s, verifier key %s", ledger.origin, signer.verifier().encode())
        return cls(cfg, ledger, recorder, watcher, verifiers, anchors, issues, lock)

    def start(self) -> None:
        self.watcher.startup()
        self.watcher.start()

    def stop(self) -> None:
        self.watcher.stop()
        with contextlib.suppress(Exception):
            self.watcher.seal()  # a clean shutdown leaves nothing unsigned
        self.ledger.close()
        if self._lock is not None:
            self._lock.close()
