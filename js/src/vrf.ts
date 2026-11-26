/**
 * ECVRF-EDWARDS25519-SHA512-TAI (RFC 9381), verification only.
 *
 * flagtrail indexes identities with a VRF so a receipt can prove one identity
 * is, or is not, among those with an override, without naming anyone else.
 * Mirrors src/flagtrail/ledger/vrf.py.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";

import { concatBytes } from "./encoding.js";

const Point = ed25519.Point;
type Pt = InstanceType<typeof Point>;
const Q = ed25519.Point.Fn.ORDER;
const SUITE = 0x03;
const C_LEN = 16;
const PT_LEN = 32;

const le = (b: Uint8Array): bigint => {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i] as number);
  return n;
};

function decode(b: Uint8Array): Pt | null {
  try {
    return Point.fromBytes(b, false); // strict RFC 8032 decoding
  } catch {
    return null;
  }
}

const h = (...parts: Uint8Array[]): Uint8Array => sha512(concatBytes(...parts));
const byte = (n: number): Uint8Array => Uint8Array.of(n);

function toCurve(pk: Uint8Array, alpha: Uint8Array): Pt {
  for (let ctr = 0; ctr < 256; ctr++) {
    const p = decode(h(byte(SUITE), byte(1), pk, alpha, byte(ctr), byte(0)).subarray(0, 32));
    if (p !== null) {
      const q = p.clearCofactor();
      if (!q.is0()) return q;
    }
  }
  throw new Error("encode_to_curve failed");
}

function challenge(...points: Pt[]): bigint {
  return le(h(byte(SUITE), byte(2), ...points.map((p) => p.toBytes()), byte(0)).subarray(0, C_LEN));
}

/** beta if pi proves VRF(pk, alpha), else null. Rejects small-order keys. */
export function vrfVerify(pk: Uint8Array, pi: Uint8Array, alpha: Uint8Array): Uint8Array | null {
  const y = decode(pk);
  if (y === null || y.isSmallOrder() || pi.length !== PT_LEN + C_LEN + 32) return null;
  const gamma = decode(pi.subarray(0, PT_LEN));
  const c = le(pi.subarray(PT_LEN, PT_LEN + C_LEN));
  const s = le(pi.subarray(PT_LEN + C_LEN));
  if (gamma === null || s >= Q) return null;
  const hp = toCurve(pk, alpha);
  const u = Point.BASE.multiplyUnsafe(s).subtract(y.multiplyUnsafe(c));
  const v = hp.multiplyUnsafe(s).subtract(gamma.multiplyUnsafe(c));
  if (challenge(y, hp, gamma, u, v) !== c) return null;
  return h(byte(SUITE), byte(3), gamma.clearCofactor().toBytes(), byte(0));
}
