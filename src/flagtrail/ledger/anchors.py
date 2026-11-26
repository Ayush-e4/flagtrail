"""Anchors: copies of signed checkpoints kept somewhere the database admin can't rewrite.

A signature alone stops forgery, but not an attacker who deletes the
checkpoints along with the history, or restores an old backup. Anchors close
that gap: once a checkpoint is anchored, any later version of the log must be
consistent with it, so a rewrite, truncation or rollback is caught.

Reading is fail-closed: every file is read on its own, and anything unexpected
(a junk file, a symlink, a name that doesn't match its content, unreadable
bytes) comes back as an error record that the auditor treats as tampering. One
bad file can never hide the good ones.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from .note import Checkpoint, open_note

MAX_CHECKPOINT_BYTES = 64 * 1024
_NAME_RE = re.compile(r"(\d{12,})-([0-9a-f]{16})\.checkpoint")


class AnchorUnavailable(RuntimeError):
    """The anchor itself can't be read (missing directory, I/O error)."""


@dataclass(frozen=True)
class AnchorRecord:
    name: str
    text: str | None
    error: str | None = None


class Anchor(Protocol):
    name: str
    readable: bool

    def publish(self, signed_checkpoint: str) -> None: ...

    def read(self) -> list[AnchorRecord]: ...

    def newest(self) -> AnchorRecord | None: ...


def file_name(signed: str) -> str:
    cp = Checkpoint.parse_body(open_note(signed)[0])
    return f"{cp.size:012d}-{cp.root.hex()[:16]}.checkpoint"


class DirectoryAnchor:
    """Write-once files in a directory: a mounted volume, an NFS share, or a
    bucket synced with object lock. Existing files are never overwritten."""

    readable = True

    def __init__(self, path: str | Path, name: str | None = None, *, create: bool = True) -> None:
        self.path = Path(path)
        if create:
            self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.name = name or f"dir:{self.path}"

    def publish(self, signed_checkpoint: str) -> None:
        target = self.path / file_name(signed_checkpoint)
        try:
            with open(target, "x", encoding="utf-8") as fh:
                fh.write(signed_checkpoint)
        except FileExistsError:
            pass

    def _entries(self) -> list[Path]:
        if not self.path.is_dir():
            raise AnchorUnavailable(f"anchor directory {self.path} is missing")
        try:
            return sorted(p for p in self.path.iterdir() if p.name.endswith(".checkpoint"))
        except OSError as exc:
            raise AnchorUnavailable(f"cannot list {self.path}: {exc}") from exc

    def _load(self, p: Path) -> AnchorRecord:
        m = _NAME_RE.fullmatch(p.name)
        if not m:
            return AnchorRecord(p.name, None, "unexpected file in anchor")
        if p.is_symlink() or not p.is_file():
            return AnchorRecord(p.name, None, "not a regular file")
        try:
            raw = p.read_bytes()
            if len(raw) > MAX_CHECKPOINT_BYTES:
                return AnchorRecord(p.name, None, "file too large")
            text = raw.decode("utf-8")
            cp = Checkpoint.parse_body(open_note(text)[0])
        except (OSError, ValueError) as exc:  # UnicodeDecodeError is a ValueError
            return AnchorRecord(p.name, None, f"unreadable checkpoint: {exc}")
        if cp.size != int(m.group(1)) or cp.root.hex()[:16] != m.group(2):
            return AnchorRecord(p.name, None, "file name does not match its checkpoint")
        return AnchorRecord(p.name, text)

    def read(self) -> list[AnchorRecord]:
        return [self._load(p) for p in self._entries()]

    def newest(self) -> AnchorRecord | None:
        """The highest-size file, plus an error for any malformed name.

        Cheap enough to call before every seal: it lists names and reads one file.
        """
        entries = self._entries()
        for p in entries:
            if not _NAME_RE.fullmatch(p.name):
                return AnchorRecord(p.name, None, "unexpected file in anchor")
        if not entries:
            return None
        top = max(entries, key=lambda p: int(p.name.split("-", 1)[0]))
        return self._load(top)


class GitAnchor(DirectoryAnchor):
    """Commit every checkpoint to a git repository, optionally pushing it to a
    remote. Git hooks are disabled so a planted hook can't run as flagtrail."""

    def __init__(self, path: str | Path, *, push: bool = False, name: str | None = None) -> None:
        super().__init__(path, name or f"git:{path}")
        self.push = push
        if not (self.path / ".git").exists():
            self._git("init", "-q")

    def _git(self, *args: str) -> None:
        subprocess.run(["git", "-C", str(self.path), "-c", "core.hooksPath=/dev/null", *args],
                       check=True, capture_output=True, text=True, timeout=30)

    def publish(self, signed_checkpoint: str) -> None:
        super().publish(signed_checkpoint)
        cp = Checkpoint.parse_body(open_note(signed_checkpoint)[0])
        self._git("add", "--", file_name(signed_checkpoint))
        self._git("-c", "user.name=flagtrail", "-c", "user.email=flagtrail@localhost",
                  "commit", "-q", "-m", f"checkpoint {cp.size}")
        if self.push:
            self._git("push", "-q")


_GIT_SAFE = ["-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
             "-c", "protocol.https.allow=always", "-c", "protocol.ssh.allow=always",
             "-c", "protocol.file.allow=always"]


def clone_anchor(url: str, dest: str | Path) -> DirectoryAnchor:
    """Read a git anchor back from its remote, for auditors: what was pushed, not
    what sits on the host being audited. Only https, ssh and file transports,
    no hooks, no prompts, and the URL can never be parsed as an option."""
    if not url or url.startswith("-"):
        raise ValueError("not a git URL")
    import os

    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        subprocess.run(["git", *_GIT_SAFE, "clone", "-q", "--depth", "1", "--", url, str(dest)],
                       check=True, capture_output=True, text=True, timeout=120, env=env)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise AnchorUnavailable(f"cannot clone the git anchor: {detail.strip()[:200]}") from exc
    from ..http import redact

    return DirectoryAnchor(dest, f"git-remote:{redact(url) if '://' in url else url}", create=False)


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
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(signed_checkpoint)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


class WebhookAnchor:
    """POST each checkpoint to a URL (a SIEM, a Slack relay, another team's
    witness). Publish-only: it can't be read back for verification."""

    readable = False

    def __init__(self, url: str, name: str | None = None, timeout: float = 5.0) -> None:
        from ..http import check_url, redact

        self.url = check_url(url)
        self.name = name or f"webhook:{redact(url)}"
        self.timeout = timeout

    def publish(self, signed_checkpoint: str) -> None:
        from ..http import post_json

        cp = Checkpoint.parse_body(open_note(signed_checkpoint)[0])
        post_json(self.url, {"origin": cp.origin, "size": cp.size, "root": cp.root.hex(),
                             "checkpoint": signed_checkpoint}, self.timeout)

    def read(self) -> list[AnchorRecord]:
        return []

    def newest(self) -> AnchorRecord | None:
        return None
