"""Configuration from environment variables (12-factor), with safe defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

# Secrets can also come from a file (Docker/Kubernetes secrets): FLAGTRAIL_<NAME>_FILE.
# Not the signing key: FLAGTRAIL_KEY_FILE loads it with ownership and permission checks.
SECRET_NAMES = frozenset({"FLAGSMITH_TOKEN", "FLAGSMITH_DATABASE_URL", "WEBHOOK_SECRET",
                          "API_TOKEN", "WEBHOOK_ANCHOR", "SLACK_WEBHOOK", "ALERT_WEBHOOK",
                          "TRUSTED_KEYS", "TELEGRAM_BOT_TOKEN", "SMTP_PASSWORD",
                          "PAGERDUTY_ROUTING_KEY"})


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(f"FLAGTRAIL_{name}")
    if value in (None, "") and name in SECRET_NAMES:
        path = os.environ.get(f"FLAGTRAIL_{name}_FILE")
        if path:
            try:
                value = Path(path).read_text(encoding="utf-8").strip()
            except OSError as exc:  # a missing secret must never mean "no secret"
                raise ValueError(f"FLAGTRAIL_{name}_FILE: cannot read {path}: {exc}") from None
            if not value:  # nor an empty one: an unpinned trust root would start silently
                raise ValueError(f"FLAGTRAIL_{name}_FILE: {path} is empty")
    return value if value not in (None, "") else default


def _float(name: str, default: float) -> float:
    value = _env(name)
    return float(value) if value else default


def _split(value: str | None) -> list[str]:
    return [x.strip() for x in (value or "").split(",") if x.strip()]


@dataclass
class Config:
    data_dir: Path = Path("./flagtrail-data")
    origin: str | None = None
    key_name: str = "flagtrail"
    signing_key: str | None = field(default=None, repr=False)  # prefer FLAGTRAIL_KEY_FILE
    key_file: Path | None = None
    flagsmith_url: str | None = None
    flagsmith_token: str | None = field(default=None, repr=False)
    flagsmith_database_url: str | None = field(default=None, repr=False)  # read-only role
    webhook_secret: str = field(default="", repr=False)
    public_url: str | None = None           # how Flagsmith reaches us, for `connect`
    api_token: str | None = field(default=None, repr=False)            # protects the dashboard and API
    anchor_dirs: list[str] = field(default_factory=list)
    git_anchor: str | None = None
    git_anchor_push: bool = False
    webhook_anchor: str | None = field(default=None, repr=False)
    slack_webhook: str | None = field(default=None, repr=False)
    alert_webhook: str | None = field(default=None, repr=False)
    telegram_bot_token: str | None = field(default=None, repr=False)
    telegram_chat_id: str | None = None
    telegram_api: str = "https://api.telegram.org"
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = field(default=None, repr=False)
    smtp_from: str | None = None
    smtp_tls: str = "starttls"
    email_to: list[str] = field(default_factory=list)
    pagerduty_routing_key: str | None = field(default=None, repr=False)
    pagerduty_api: str = "https://events.pagerduty.com/v2/enqueue"
    pagerduty_min: str | None = None
    slack_min: str | None = None  # lowest severity each channel gets: info, warning, critical
    telegram_min: str | None = None
    email_min: str | None = None
    webhook_min: str | None = None
    trusted_keys: list[str] = field(default_factory=list)
    poll_seconds: float = 5.0
    verify_seconds: float = 10.0
    row_watch: bool = False           # strict mode: catch unaudited writes (needs DB URL)
    row_watch_seconds: float = 2.0
    demo: bool = False
    allow_unauthenticated: bool = False  # only behind an authenticating proxy
    host: str = "127.0.0.1"  # the Docker image sets 0.0.0.0 explicitly
    port: int = 8080

    @classmethod
    def from_env(cls) -> Config:
        data_dir = Path(_env("DATA_DIR", "./flagtrail-data") or ".")
        return cls(
            data_dir=data_dir,
            origin=_env("ORIGIN"),
            key_name=_env("KEY_NAME", "flagtrail") or "flagtrail",
            signing_key=_env("SIGNING_KEY"),
            key_file=Path(_env("KEY_FILE") or data_dir / "signing.key"),
            flagsmith_url=_env("FLAGSMITH_URL"),
            flagsmith_token=_env("FLAGSMITH_TOKEN"),
            flagsmith_database_url=_env("FLAGSMITH_DATABASE_URL"),
            webhook_secret=_env("WEBHOOK_SECRET", "") or "",
            public_url=_env("PUBLIC_URL"),
            api_token=_env("API_TOKEN"),
            anchor_dirs=_split(_env("ANCHOR_DIRS")) or [str(data_dir / "anchor")],
            git_anchor=_env("GIT_ANCHOR"),
            git_anchor_push=_env("GIT_ANCHOR_PUSH") == "1",
            webhook_anchor=_env("WEBHOOK_ANCHOR"),
            slack_webhook=_env("SLACK_WEBHOOK"),
            alert_webhook=_env("ALERT_WEBHOOK"),
            telegram_bot_token=_env("TELEGRAM_BOT_TOKEN"), telegram_chat_id=_env("TELEGRAM_CHAT_ID"),
            telegram_api=_env("TELEGRAM_API", "https://api.telegram.org") or "https://api.telegram.org",
            smtp_host=_env("SMTP_HOST"), smtp_port=int(_env("SMTP_PORT", "587") or 587),
            smtp_user=_env("SMTP_USER"), smtp_password=_env("SMTP_PASSWORD"),
            smtp_from=_env("SMTP_FROM"), smtp_tls=_env("SMTP_TLS", "starttls") or "starttls",
            email_to=_split(_env("EMAIL_TO")),
            pagerduty_routing_key=_env("PAGERDUTY_ROUTING_KEY"), pagerduty_min=_env("PAGERDUTY_MIN"),
            pagerduty_api=_env("PAGERDUTY_API") or "https://events.pagerduty.com/v2/enqueue",
            slack_min=_env("SLACK_MIN"), telegram_min=_env("TELEGRAM_MIN"),
            email_min=_env("EMAIL_MIN"), webhook_min=_env("WEBHOOK_MIN"),
            trusted_keys=_split(_env("TRUSTED_KEYS")),
            poll_seconds=_float("POLL_SECONDS", 5.0),
            verify_seconds=_float("VERIFY_SECONDS", 10.0),
            row_watch=_env("ROW_WATCH") == "1",
            row_watch_seconds=_float("ROW_WATCH_SECONDS", 2.0),
            demo=_env("DEMO") == "1",
            allow_unauthenticated=_env("ALLOW_UNAUTHENTICATED") == "1",
            host=_env("HOST", "127.0.0.1") or "127.0.0.1",
            port=int(_env("PORT", "8080") or 8080),
        )

    @property
    def anchors_from_env(self) -> bool:
        return bool(_env("ANCHOR_DIRS"))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "trail.db"
