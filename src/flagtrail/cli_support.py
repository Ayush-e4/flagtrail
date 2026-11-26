"""Shared helpers for CLI commands: configuration, trust and output."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from .config import Config
from .ledger import DirectoryAnchor, Ledger, SQLiteStore, Verifier
from .runtime import build_anchors


def _config(args: argparse.Namespace) -> Config:
    cfg = Config.from_env()
    if getattr(args, "data_dir", None):
        cfg.data_dir = Path(args.data_dir)
        if not os.environ.get("FLAGTRAIL_KEY_FILE"):
            cfg.key_file = cfg.data_dir / "signing.key"
        if not cfg.anchors_from_env:  # never silently drop explicitly configured anchors
            cfg.anchor_dirs = [str(cfg.data_dir / "anchor")]
    return cfg


def _trust(cfg: Config, keys: list[str]) -> list[Verifier]:
    """Trusted keys come from the auditor, never from the host being audited."""
    keys = keys or cfg.trusted_keys
    if not keys:
        raise ValueError("no trusted key: pass --key or set FLAGTRAIL_TRUSTED_KEYS "
                         "(the verifier key `flagtrail init` printed)")
    return [Verifier.parse(k) for k in keys]


def _origin(cfg: Config, args: argparse.Namespace) -> str:
    origin = getattr(args, "origin", None) or cfg.origin
    if not origin:
        raise ValueError("no log origin: pass --origin or set FLAGTRAIL_ORIGIN")
    return str(origin)


def _ledger(cfg: Config) -> Ledger:
    if not cfg.db_path.exists():
        raise FileNotFoundError(f"no trail at {cfg.db_path}")
    verifiers = [Verifier.parse(k) for k in cfg.trusted_keys]
    return Ledger(SQLiteStore(cfg.db_path), origin=cfg.origin, verifiers=verifiers)


def _anchors(cfg: Config, extra: list[str]) -> list[Any]:
    """Every configured anchor, read-only. A missing one is reported, not skipped."""
    if extra:
        return [DirectoryAnchor(d, create=False) for d in extra]
    return [a for a in build_anchors(cfg, create=False) if a.readable]


def _dump(obj: Any, output: str | None) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    if output:
        Path(output).write_text(text + "\n")
        print(f"wrote {output}", file=sys.stderr)
    else:
        print(text)
