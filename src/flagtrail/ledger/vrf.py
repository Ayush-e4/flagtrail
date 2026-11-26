"""ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381): a verifiable random function.

Only the holder of the secret key can compute ``beta = VRF(sk, alpha)``, and
anyone with the public key can check a proof that it did so honestly. flagtrail
uses it to index identities: each snapshot lists ``beta`` for the identities
that have an override, so a receipt for one identity can prove it is (or is not)
on the list without naming anyone else. Unlike a hash, nobody can test guesses
("is customer 4821 on it?") without the key.

Pure Python, constant time is not a goal: alpha is an identifier the signer
already knows, and the verifier holds no secret at all.
"""

from __future__ import annotations

import hashlib

P = 2**255 - 19
Q = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)
SUITE = b"\x03"
C_LEN, PT_LEN = 16, 32

Point = tuple[int, int, int, int]  # extended coordinates (X, Y, Z, T)
IDENTITY: Point = (0, 1, 1, 0)


def _add(a: Point, b: Point) -> Point:
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    aa, bb = (y1 - x1) * (y2 - x2) % P, (y1 + x1) * (y2 + x2) % P
    cc, dd = 2 * D * t1 * t2 % P, 2 * z1 * z2 % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def _neg(a: Point) -> Point:
    return (-a[0] % P, a[1], a[2], -a[3] % P)


def _mul(k: int, a: Point) -> Point:
    out = IDENTITY
    while k:
        if k & 1:
            out = _add(out, a)
        a, k = _add(a, a), k >> 1
    return out


def _encode(a: Point) -> bytes:
    zi = pow(a[2], P - 2, P)
    x, y = a[0] * zi % P, a[1] * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(s: bytes) -> Point | None:
    """RFC 8032 section 5.1.3, or None when s is not a point."""
    if len(s) != 32:
        return None
    n = int.from_bytes(s, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= P:
        return None
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    if v * x * x % P == -u % P:
        x = x * SQRT_M1 % P
    elif v * x * x % P != u:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return (x, y, 1, x * y % P)


_BY = 4 * pow(5, P - 2, P) % P
B: Point = _decode(_BY.to_bytes(32, "little")) or IDENTITY


def _same(a: Point, b: Point) -> bool:
    return _encode(a) == _encode(b)


def _h(*parts: bytes) -> bytes:
    return hashlib.sha512(b"".join(parts)).digest()


def _scalar(sk: bytes) -> int:
    h = bytearray(_h(sk)[:32])
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    return int.from_bytes(h, "little")


def public_key(sk: bytes) -> bytes:
    """The public key for a 32-byte secret key (the same as Ed25519's)."""
    return _encode(_mul(_scalar(sk), B))


def _to_curve(pk: bytes, alpha: bytes) -> Point:
    for ctr in range(256):
        h = _decode(_h(SUITE, b"\x01", pk, alpha, bytes([ctr]), b"\x00")[:32])
        if h is not None:
            h = _mul(8, h)
            if not _same(h, IDENTITY):
                return h
    raise ValueError("encode_to_curve failed")  # probability 2**-256


def _challenge(*points: Point) -> int:
    data = _h(SUITE, b"\x02", *(_encode(p) for p in points), b"\x00")
    return int.from_bytes(data[:C_LEN], "little")


def _beta(gamma: Point) -> bytes:
    return _h(SUITE, b"\x03", _encode(_mul(8, gamma)), b"\x00")


def prove(sk: bytes, alpha: bytes) -> bytes:
    """The 80-byte proof pi that beta is VRF(sk, alpha)."""
    x = _scalar(sk)
    pk = _encode(_mul(x, B))
    h = _to_curve(pk, alpha)
    gamma = _mul(x, h)
    k = int.from_bytes(_h(_h(sk)[32:], _encode(h)), "little") % Q
    c = _challenge(_decode(pk) or IDENTITY, h, gamma, _mul(k, B), _mul(k, h))
    s = (k + c * x) % Q
    return _encode(gamma) + c.to_bytes(C_LEN, "little") + s.to_bytes(32, "little")


def output(sk: bytes, alpha: bytes) -> bytes:
    """beta = VRF(sk, alpha) without building the proof (what prove's proof hashes to)."""
    x = _scalar(sk)
    return _beta(_mul(x, _to_curve(_encode(_mul(x, B)), alpha)))


def proof_to_hash(pi: bytes) -> bytes:
    """beta from a proof (without checking it: use verify for that)."""
    gamma = _decode(pi[:PT_LEN]) if len(pi) == PT_LEN + C_LEN + 32 else None
    if gamma is None:
        raise ValueError("malformed VRF proof")
    return _beta(gamma)


def verify(pk: bytes, pi: bytes, alpha: bytes) -> bytes | None:
    """beta if pi proves VRF(pk, alpha), else None. Rejects small-order keys."""
    y = _decode(pk)
    if y is None or _same(_mul(8, y), IDENTITY) or len(pi) != PT_LEN + C_LEN + 32:
        return None
    gamma = _decode(pi[:PT_LEN])
    c = int.from_bytes(pi[PT_LEN:PT_LEN + C_LEN], "little")
    s = int.from_bytes(pi[PT_LEN + C_LEN:], "little")
    if gamma is None or s >= Q:
        return None
    h = _to_curve(pk, alpha)
    u = _add(_mul(s, B), _neg(_mul(c, y)))
    v = _add(_mul(s, h), _neg(_mul(c, gamma)))
    return _beta(gamma) if _challenge(y, h, gamma, u, v) == c else None
