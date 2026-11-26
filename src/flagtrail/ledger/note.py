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
import hashlib
import re
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ALG_ED25519 = 0x01
_SIZE_RE = re.compile(r"0|[1-9][0-9]*")
SIG_PREFIX = "— "  # em dash + space


def _check_name(name: str) -> None:
    if not name or any(c.isspace() for c in name) or "+" in name:
        raise ValueError(f"invalid key name {name!r}")


def key_id(name: str, public_key: bytes) -> bytes:
    return hashlib.sha256(name.encode() + b"\n" + bytes([ALG_ED25519]) + public_key).digest()[:4]


@dataclass(frozen=True)
class Verifier:
    name: str
    key_id: bytes
    public_key: Ed25519PublicKey = field(repr=False)

    @classmethod
    def parse(cls, text: str) -> Verifier:
        try:
            name, hex_id, b64 = text.strip().split("+", 2)
            raw = base64.b64decode(b64, validate=True)
            kid = bytes.fromhex(hex_id)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("malformed verifier key") from exc
        _check_name(name)
        if len(raw) != 33 or raw[0] != ALG_ED25519 or len(kid) != 4:
            raise ValueError("unsupported verifier key")
        if key_id(name, raw[1:]) != kid:
            raise ValueError("verifier key id does not match key")
        return cls(name, kid, Ed25519PublicKey.from_public_bytes(raw[1:]))

    def encode(self) -> str:
        raw = self.public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return f"{self.name}+{self.key_id.hex()}+{base64.b64encode(bytes([ALG_ED25519]) + raw).decode()}"

    def verify(self, msg: bytes, sig: bytes) -> bool:
        try:
            self.public_key.verify(sig, msg)
            return True
        except InvalidSignature:
            return False


@dataclass(frozen=True)
class Signer:
    name: str
    key_id: bytes
    private_key: Ed25519PrivateKey = field(repr=False)

    @classmethod
    def generate(cls, name: str) -> Signer:
        _check_name(name)
        priv = Ed25519PrivateKey.generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(name, key_id(name, pub), priv)

    @classmethod
    def parse(cls, text: str) -> Signer:
        parts = text.strip().split("+", 4)
        if len(parts) != 5 or parts[:2] != ["PRIVATE", "KEY"]:
            raise ValueError("malformed signer key")
        name, hex_id, b64 = parts[2:]
        _check_name(name)
        try:
            raw = base64.b64decode(b64, validate=True)
        except binascii.Error as exc:
            raise ValueError("malformed signer key") from exc
        if len(raw) != 33 or raw[0] != ALG_ED25519:
            raise ValueError("unsupported signer key")
        priv = Ed25519PrivateKey.from_private_bytes(raw[1:])
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if key_id(name, pub).hex() != hex_id:
            raise ValueError("signer key id does not match key")
        return cls(name, key_id(name, pub), priv)

    def encode(self) -> str:
        from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat

        seed = self.private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        b64 = base64.b64encode(bytes([ALG_ED25519]) + seed).decode()
        return f"PRIVATE+KEY+{self.name}+{self.key_id.hex()}+{b64}"

    def verifier(self) -> Verifier:
        return Verifier(self.name, self.key_id, self.private_key.public_key())

    def sign(self, msg: bytes) -> bytes:
        return self.private_key.sign(msg)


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
    for line in sig_block[:-1].split("\n"):
        if not line.startswith(SIG_PREFIX):
            raise ValueError("malformed signature line")
        name, _, blob = line[len(SIG_PREFIX):].partition(" ")
        try:
            raw = base64.b64decode(blob, validate=True)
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
            root = base64.b64decode(lines[2], validate=True)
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
