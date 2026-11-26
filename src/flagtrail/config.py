"""Configuration from environment variables (12-factor), with safe defaults."""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from .ledger import Signer


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(f"FLAGTRAIL_{name}")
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
    signing_key: str | None = None          # PRIVATE+KEY+... (prefer a secret manager)
    key_file: Path | None = None
    flagsmith_url: str | None = None
    flagsmith_token: str | None = None
    flagsmith_database_url: str | None = None  # read-only role, enables reconciliation
    webhook_secret: str = ""
    public_url: str | None = None           # how Flagsmith reaches us, for `connect`
    api_token: str | None = None            # protects the dashboard and API
    anchor_dirs: list[str] = field(default_factory=list)
    git_anchor: str | None = None
    git_anchor_push: bool = False
    webhook_anchor: str | None = None
    slack_webhook: str | None = None
    alert_webhook: str | None = None
    trusted_keys: list[str] = field(default_factory=list)
    poll_seconds: float = 5.0
    verify_seconds: float = 10.0
    demo: bool = False
    host: str = "0.0.0.0"  # noqa: S104 - container default; bind narrower outside Docker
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
            anchor_dirs=_split(_env("ANCHOR_DIRS", str(data_dir / "anchor"))),
            git_anchor=_env("GIT_ANCHOR"),
            git_anchor_push=_env("GIT_ANCHOR_PUSH") == "1",
            webhook_anchor=_env("WEBHOOK_ANCHOR"),
            slack_webhook=_env("SLACK_WEBHOOK"),
            alert_webhook=_env("ALERT_WEBHOOK"),
            trusted_keys=_split(_env("TRUSTED_KEYS")),
            poll_seconds=_float("POLL_SECONDS", 5.0),
            verify_seconds=_float("VERIFY_SECONDS", 10.0),
            demo=_env("DEMO") == "1",
            host=_env("HOST", "0.0.0.0") or "0.0.0.0",  # noqa: S104
            port=int(_env("PORT", "8080") or 8080),
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "trail.db"


def load_or_create_signer(cfg: Config) -> tuple[Signer, bool]:
    """Return (signer, created). The key never touches the ledger database."""
    if cfg.signing_key:
        return Signer.parse(cfg.signing_key), False
    assert cfg.key_file is not None
    if cfg.key_file.exists():
        mode = cfg.key_file.stat().st_mode
        if mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise PermissionError(f"{cfg.key_file} is readable by others; chmod 600 it")
        return Signer.parse(cfg.key_file.read_text()), False
    cfg.key_file.parent.mkdir(parents=True, exist_ok=True)
    signer = Signer.generate(cfg.key_name)
    fd = os.open(cfg.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(signer.encode() + "\n")
    return signer, True
