"""Anchors: copies of signed checkpoints kept somewhere the database admin can't rewrite.

A signature alone stops forgery, but not an attacker who deletes the
checkpoints along with the history, or restores an old backup. Anchors close
that gap: once a checkpoint is anchored, any later version of the log must be
consistent with it, so a rewrite, truncation or rollback is caught.
"""

from __future__ import annotations

import json
import subprocess
import urllib.request
from pathlib import Path
from typing import Protocol

from .note import Checkpoint, open_note


class Anchor(Protocol):
    name: str

    def publish(self, signed_checkpoint: str) -> None: ...

    def checkpoints(self) -> list[str]: ...


def _file_name(signed: str) -> str:
    text, _ = open_note(signed)
    cp = Checkpoint.parse_body(text)
    return f"{cp.size:012d}-{cp.root.hex()[:16]}.checkpoint"


class DirectoryAnchor:
    """Write-once files in a directory: point it at a mounted volume, an NFS
    share or a bucket synced with object lock. Existing files are never
    overwritten."""

    def __init__(self, path: str | Path, name: str | None = None) -> None:
        self.path = Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self.name = name or f"dir:{self.path}"

    def publish(self, signed_checkpoint: str) -> None:
        target = self.path / _file_name(signed_checkpoint)
        try:
            with open(target, "x", encoding="utf-8") as fh:
                fh.write(signed_checkpoint)
        except FileExistsError:
            pass
        latest = self.path / "latest.checkpoint"
        tmp = latest.with_suffix(".tmp")
        tmp.write_text(signed_checkpoint, encoding="utf-8")
        tmp.replace(latest)

    def checkpoints(self) -> list[str]:
        return [p.read_text(encoding="utf-8") for p in sorted(self.path.glob("0*.checkpoint"))]

    def latest(self) -> str | None:
        files = sorted(self.path.glob("0*.checkpoint"))
        return files[-1].read_text(encoding="utf-8") if files else None


class GitAnchor(DirectoryAnchor):
    """Commit every checkpoint to a git repository, optionally pushing it to a
    remote (for example a public GitHub repo). Git's own history then becomes a
    second, independent record of every checkpoint ever made."""

    def __init__(self, path: str | Path, *, push: bool = False, name: str | None = None) -> None:
        super().__init__(path, name or f"git:{path}")
        self.push = push
        if not (self.path / ".git").exists():
            self._git("init", "-q")

    def _git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.path), *args], check=True,
                       capture_output=True, text=True)

    def publish(self, signed_checkpoint: str) -> None:
        super().publish(signed_checkpoint)
        text, _ = open_note(signed_checkpoint)
        cp = Checkpoint.parse_body(text)
        self._git("add", "-A")
        self._git("-c", "user.name=flagtrail", "-c", "user.email=flagtrail@localhost",
                  "commit", "-q", "--allow-empty", "-m", f"checkpoint {cp.size}")
        if self.push:
            self._git("push", "-q")


class WebhookAnchor:
    """POST each checkpoint to a URL (a SIEM, a Slack relay, another team's
    witness). Publish-only: it can't be read back for verification."""

    def __init__(self, url: str, name: str | None = None, timeout: float = 5.0) -> None:
        self.url = url
        self.name = name or f"webhook:{url}"
        self.timeout = timeout

    def publish(self, signed_checkpoint: str) -> None:
        text, _ = open_note(signed_checkpoint)
        cp = Checkpoint.parse_body(text)
        payload = json.dumps({"origin": cp.origin, "size": cp.size, "root": cp.root.hex(),
                              "checkpoint": signed_checkpoint}).encode()
        req = urllib.request.Request(self.url, data=payload,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout):  # noqa: S310
            pass

    def checkpoints(self) -> list[str]:
        return []
