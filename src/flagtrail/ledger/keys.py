"""Ed25519 key strings in Go's ``note`` format (C2SP signed-note).

    verifier:  <name>+<hex key id>+<base64(0x01 || ed25519 public key)>
    signer:    PRIVATE+KEY+<name>+<hex key id>+<base64(0x01 || ed25519 seed)>
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ALG_ED25519 = 0x01
SIG_PREFIX = "— "  # em dash + space


MAX_SIGNATURES = 100


def b64decode_strict(text: str) -> bytes:
    """Standard padded base64 with a single valid encoding (no stray trailing bits).

    Two different strings must never decode to the same bytes, or Python and
    JavaScript verifiers could disagree about the same input.
    """
    raw = base64.b64decode(text, validate=True)
    if base64.b64encode(raw).decode() != text:
        raise binascii.Error("non-canonical base64")
    return raw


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
            raw = b64decode_strict(b64)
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
            raw = b64decode_strict(b64)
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


