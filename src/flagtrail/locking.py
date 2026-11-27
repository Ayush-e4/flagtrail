"""An exclusive lock on an open file, on POSIX and on Windows.

The lock belongs to the open file, not the process, so two opens of the same file
exclude each other even within one process. It is released when the file closes.
"""

from __future__ import annotations

import sys
import time
from typing import IO, Any

if sys.platform == "win32":
    import msvcrt

    def try_lock(fh: IO[Any]) -> bool:
        """Take the lock if it is free. False if someone else holds it."""
        fh.seek(0)  # msvcrt locks bytes from the current position: always lock byte 0
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def lock(fh: IO[Any]) -> None:
        """Wait for the lock. (LK_LOCK gives up after 10 seconds, so poll instead.)"""
        while not try_lock(fh):
            time.sleep(0.05)

    def unlock(fh: IO[Any]) -> None:
        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def try_lock(fh: IO[Any]) -> bool:
        """Take the lock if it is free. False if someone else holds it."""
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def lock(fh: IO[Any]) -> None:
        """Wait for the lock."""
        fcntl.flock(fh, fcntl.LOCK_EX)

    def unlock(fh: IO[Any]) -> None:
        fcntl.flock(fh, fcntl.LOCK_UN)
