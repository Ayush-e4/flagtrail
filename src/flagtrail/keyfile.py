"""Load and create the signing key safely.

Keys are only ever created by an explicit ``flagtrail init``, never silently
at startup: a key that appears on its own is exactly what an attacker who
deleted or replaced the real one would want.

On Windows there are no mode bits to check. ``create_signer`` instead replaces
the key file's inherited permissions with one entry for the current account,
before the key is written. They can't be checked again on load, which the
startup checks report.
"""

from __future__ import annotations

import csv
import errno
import os
import stat
import subprocess
from pathlib import Path

from .ledger import Signer

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)  # Windows: no CR added beneath Python
WINDOWS = os.name == "nt"


def load_signer(signing_key: str | None, key_file: Path | None) -> Signer:
    if signing_key:
        return Signer.parse(signing_key)
    if key_file is None:
        raise ValueError("no signing key configured")
    if not _NOFOLLOW and key_file.is_symlink():  # Windows: open() would follow it
        raise PermissionError(f"{key_file} is a symlink; refusing to follow it")
    try:
        fd = os.open(key_file, os.O_RDONLY | _NOFOLLOW | _BINARY)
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
        if not WINDOWS and st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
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
    fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
    try:
        if WINDOWS:
            restrict_to_current_user(key_file)  # while the file is still empty
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fd = -1
            fh.write(signer.encode() + "\n")
    except BaseException:
        if fd >= 0:
            os.close(fd)
        key_file.unlink(missing_ok=True)
        raise
    return signer


_DEFAULT_OWNERS = ("S-1-5-18", "S-1-5-32-544", "S-1-3-4")  # SYSTEM, Administrators, OWNER RIGHTS


def _icacls(path: Path, *args: str) -> None:
    subprocess.run(["icacls", str(path), *args], check=True, capture_output=True,
                   encoding="utf-8", errors="replace", timeout=30)


def restrict_to_current_user(path: Path) -> None:
    """Windows' chmod 600: drop inherited permissions and grant only the current account.

    Accounts are named by SID, so this works whatever the system's language.
    """
    try:
        whoami = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], check=True,
                                capture_output=True, encoding="utf-8", errors="replace", timeout=30)
        sid = next(csv.reader([whoami.stdout.strip()]))[-1]
        if not sid.startswith("S-1-"):
            raise ValueError(f"unexpected output from whoami: {whoami.stdout.strip()[:100]!r}")
        _icacls(path, "/inheritance:r", "/grant:r", f"*{sid}:F")
        # A folder made with mode 0o700 (Python 3.12.4+) hands new files explicit, not
        # inherited, entries for SYSTEM, Administrators and the owner: remove them too.
        others = [f"*{s}" for s in _DEFAULT_OWNERS if s != sid]
        _icacls(path, "/remove:g", *others)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "stderr", None) or getattr(exc, "stdout", None) or exc
        raise PermissionError(f"could not limit {path} to your account: {str(detail).strip()[:300]}") from exc
