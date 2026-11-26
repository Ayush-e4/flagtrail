"""Load and create the signing key safely.

Keys are only ever created by an explicit ``flagtrail init``, never silently
at startup: a key that appears on its own is exactly what an attacker who
deleted or replaced the real one would want.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

from .ledger import Signer

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def load_signer(signing_key: str | None, key_file: Path | None) -> Signer:
    if signing_key:
        return Signer.parse(signing_key)
    if key_file is None:
        raise ValueError("no signing key configured")
    try:
        fd = os.open(key_file, os.O_RDONLY | _NOFOLLOW)
    except FileNotFoundError:
        raise FileNotFoundError(
            f"no signing key at {key_file}; run `flagtrail init` to create the trail") from None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"{key_file} is a symlink; refusing to follow it") from None
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{key_file} is not a regular file")
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise PermissionError(f"{key_file} is readable by other users; run chmod 600 on it")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise PermissionError(f"{key_file} is owned by another user")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return Signer.parse(fh.read())
    finally:
        if fd >= 0:
            os.close(fd)


def create_signer(key_file: Path, name: str) -> Signer:
    key_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    signer = Signer.generate(name)
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(signer.encode() + "\n")
    return signer
