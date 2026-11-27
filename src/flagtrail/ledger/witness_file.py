"""The auditor's memory of a log: the newest checkpoint it has accepted."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .anchors import AnchorRecord


class WitnessFile:
    """A verifier's memory: the newest checkpoint it has already accepted.

    An auditor or CI job keeps this file on *its* side. Every later run must
    extend it, so a rollback is caught even if every anchor on the host was
    rewritten.
    """

    readable = True

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.name = f"witness:{self.path}"

    def read(self) -> list[AnchorRecord]:
        if not self.path.exists():
            return []
        try:
            return [AnchorRecord(self.path.name, self.path.read_text(encoding="utf-8"))]
        except (OSError, ValueError) as exc:
            return [AnchorRecord(self.path.name, None, f"unreadable witness file: {exc}")]

    def newest(self) -> AnchorRecord | None:
        records = self.read()
        return records[0] if records else None

    def publish(self, signed_checkpoint: str) -> None:
        """Atomic and durable: a crash leaves the old or the new checkpoint, never half."""
        fd, tmp = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:  # LF on Windows too
                fh.write(signed_checkpoint)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
