"""Create a new trail explicitly: data directory, signing key and database.

This is the only place a signing key is ever created. Everything else refuses
to start without one, so a deleted or swapped key can't be papered over.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from .config import Config
from .keyfile import create_signer
from .ledger import Ledger, Verifier


@dataclass(frozen=True)
class NewTrail:
    origin: str
    verifier: Verifier
    key_file: str | None


def init_trail(cfg: Config, origin: str) -> NewTrail:
    origin = origin.strip()
    if not origin or any(c.isspace() for c in origin):
        raise ValueError("--origin must be a non-empty name without spaces, "
                         "e.g. flagtrail.example.com/prod")
    if cfg.db_path.exists():
        raise FileExistsError(f"{cfg.db_path} already exists; refusing to overwrite a trail")
    old = os.umask(0o077)
    try:
        cfg.data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if cfg.signing_key:
            from .ledger import Signer

            signer, key_file = Signer.parse(cfg.signing_key), None
        else:
            if cfg.key_file is None:
                raise ValueError("set FLAGTRAIL_KEY_FILE or FLAGTRAIL_SIGNING_KEY")
            signer, key_file = create_signer(cfg.key_file, cfg.key_name), str(cfg.key_file)
        Ledger.open(cfg.db_path, origin=origin, signer=signer).close()
    finally:
        os.umask(old)
    return NewTrail(origin, signer.verifier(), key_file)
