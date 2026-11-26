"""Signed notes and checkpoints in the C2SP formats.

* Signed note: https://c2sp.org/signed-note (the format Go's checksum
  database, sum.golang.org, uses).
* Checkpoint: https://c2sp.org/tlog-checkpoint (the format used by Sigstore
  Rekor, Go's sumdb and the transparency-log witness network).

Speaking the standard formats means a flagtrail checkpoint can be checked by
existing tooling and co-signed by existing witnesses, not only by flagtrail.

Key strings look like Go's ``note`` package:
    verifier:  <name>+<hex key id>+<base64(0x01 || ed25519 public key)>
    signer:    PRIVATE+KEY+<name>+<hex key id>+<base64(0x01 || ed25519 seed)>
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

from .keys import (  # re-exported: note and key formats are one spec
    ALG_ED25519,
    MAX_SIGNATURES,
    SIG_PREFIX,
    Signer,
    Verifier,
    b64decode_strict,
    key_id,
)

_SIZE_RE = re.compile(r"0|[1-9][0-9]*")

__all__ = ["ALG_ED25519", "Checkpoint", "Signature", "Signer", "Verifier", "b64decode_strict",
           "key_id", "open_note", "sign_note", "verify_note"]


@dataclass(frozen=True)
class Signature:
    name: str
    key_id: bytes
    sig: bytes


def sign_note(text: str, *signers: Signer) -> str:
    if not text.endswith("\n") or "\n\n" in text:
        raise ValueError("note text must end in a newline and contain no blank lines")
    lines = []
    for s in signers:
        blob = base64.b64encode(s.key_id + s.sign(text.encode())).decode()
        lines.append(f"{SIG_PREFIX}{s.name} {blob}\n")
    return text + "\n" + "".join(lines)


def open_note(signed: str) -> tuple[str, list[Signature]]:
    """Split a signed note into its text and (unverified) signatures."""
    text, sep, sig_block = signed.rpartition("\n\n")
    if not sep or not sig_block.endswith("\n"):
        raise ValueError("malformed signed note")
    text += "\n"
    if "\n\n" in text or text.startswith("\n"):
        raise ValueError("malformed signed note: blank line in text")
    sigs = []
    lines = sig_block[:-1].split("\n")
    if len(lines) > MAX_SIGNATURES:
        raise ValueError(f"signed note has more than {MAX_SIGNATURES} signatures")
    for line in lines:
        if not line.startswith(SIG_PREFIX):
            raise ValueError("malformed signature line")
        name, _, blob = line[len(SIG_PREFIX):].partition(" ")
        try:
            raw = b64decode_strict(blob)
        except binascii.Error as exc:
            raise ValueError("malformed signature") from exc
        if len(raw) < 5:
            raise ValueError("malformed signature")
        sigs.append(Signature(name, raw[:4], raw[4:]))
    return text, sigs


def verify_note(signed: str, *verifiers: Verifier) -> tuple[str, list[Verifier]]:
    """Return the note text and the verifiers whose signatures are valid."""
    text, sigs = open_note(signed)
    good = []
    for v in verifiers:
        for s in sigs:
            if s.name == v.name and s.key_id == v.key_id and v.verify(text.encode(), s.sig):
                good.append(v)
                break
    return text, good


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes
    extensions: tuple[str, ...] = ()

    def body(self) -> str:
        lines = [self.origin, str(self.size), base64.b64encode(self.root).decode(), *self.extensions]
        return "\n".join(lines) + "\n"

    def sign(self, *signers: Signer) -> str:
        return sign_note(self.body(), *signers)

    @classmethod
    def parse_body(cls, text: str) -> Checkpoint:
        if not text.endswith("\n"):
            raise ValueError("malformed checkpoint")
        lines = text[:-1].split("\n")
        # ASCII decimal only: str.isdigit() would also accept e.g. Arabic-Indic digits.
        if len(lines) < 3 or not lines[0] or not _SIZE_RE.fullmatch(lines[1]) \
                or int(lines[1]) > 2**53 - 1 or "" in lines:
            raise ValueError("malformed checkpoint")
        try:
            root = b64decode_strict(lines[2])
        except binascii.Error as exc:
            raise ValueError("malformed checkpoint root") from exc
        if len(root) != 32:
            raise ValueError("malformed checkpoint root")
        return cls(lines[0], int(lines[1]), root, tuple(lines[3:]))

    @classmethod
    def verify(cls, signed: str, *verifiers: Verifier) -> Checkpoint:
        """Parse a signed checkpoint, requiring at least one trusted signature."""
        text, good = verify_note(signed, *verifiers)
        if not good:
            raise ValueError("checkpoint has no valid signature from a trusted key")
        return cls.parse_body(text)
