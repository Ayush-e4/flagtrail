/**
 * Merkle tree hashing and proof verification, RFC 9162 section 2.1
 * (Certificate Transparency v2).
 *
 * Leaf and interior hashes are domain-separated (0x00 / 0x01 prefixes).
 * Tree sizes may go up to Number.MAX_SAFE_INTEGER, so the index arithmetic
 * uses plain division instead of 32-bit bitwise operators.
 */

import { sha256 } from "@noble/hashes/sha2.js";

import { concatBytes, equalBytes, utf8 } from "./encoding.js";

export const HASH_SIZE = 32;
const LEAF_PREFIX = Uint8Array.of(0x00);
const NODE_PREFIX = Uint8Array.of(0x01);

/** Root of the empty tree: SHA-256 of the empty string. */
export const EMPTY_ROOT: Uint8Array = sha256(new Uint8Array(0));

function checkBytes(value: unknown, what: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${what} must be a Uint8Array`);
}

function checkHash(value: unknown, what: string): asserts value is Uint8Array {
  checkBytes(value, what);
  if (value.length !== HASH_SIZE) throw new RangeError(`${what} must be ${HASH_SIZE} bytes`);
}

function checkSize(value: unknown, what: string): asserts value is number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${what} must be a non-negative safe integer`);
  }
}

function isHashList(proof: readonly unknown[]): proof is readonly Uint8Array[] {
  return proof.every((p) => p instanceof Uint8Array && p.length === HASH_SIZE);
}

const odd = (x: number): boolean => x % 2 === 1;
const half = (x: number): number => Math.floor(x / 2);

function isPowerOfTwo(n: number): boolean {
  if (n < 1) return false;
  while (n % 2 === 0) n /= 2;
  return n === 1;
}

/** SHA-256(0x00 || data). A string is UTF-8 encoded first. */
export function leafHash(data: Uint8Array | string): Uint8Array {
  const bytes = typeof data === "string" ? utf8(data) : data;
  checkBytes(bytes, "leaf data");
  return sha256(concatBytes(LEAF_PREFIX, bytes));
}

/** SHA-256(0x01 || left || right). */
export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  checkHash(left, "left hash");
  checkHash(right, "right hash");
  return sha256(concatBytes(NODE_PREFIX, left, right));
}

/** The Merkle Tree Hash (RFC 9162 section 2.1.1) over a list of leaf hashes. */
export function rootFromLeaves(leafHashes: readonly Uint8Array[]): Uint8Array {
  if (!Array.isArray(leafHashes)) throw new TypeError("leafHashes must be an array");
  leafHashes.forEach((h, i) => checkHash(h, `leaf hash ${i}`));
  if (leafHashes.length === 0) return EMPTY_ROOT.slice();
  const subtree = (start: number, end: number): Uint8Array => {
    const n = end - start;
    if (n === 1) return leafHashes[start] as Uint8Array;
    let k = 1;
    while (k * 2 < n) k *= 2;
    return nodeHash(subtree(start, start + k), subtree(start + k, end));
  };
  return subtree(0, leafHashes.length);
}

/**
 * RFC 9162 section 2.1.3.2: does `proof` show that the leaf hash `leaf` sits
 * at `index` in the tree of `size` leaves whose root is `root`?
 */
export function verifyInclusion(
  leaf: Uint8Array,
  index: number,
  size: number,
  proof: readonly Uint8Array[],
  root: Uint8Array,
): boolean {
  checkBytes(leaf, "leaf hash");
  checkBytes(root, "root");
  checkSize(index, "index");
  checkSize(size, "size");
  if (!Array.isArray(proof)) throw new TypeError("proof must be an array");
  if (leaf.length !== HASH_SIZE || root.length !== HASH_SIZE || !isHashList(proof)) return false;
  if (index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if (odd(fn) || fn === sn) {
      r = nodeHash(p, r);
      while (!odd(fn) && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && equalBytes(r, root);
}

/**
 * RFC 9162 section 2.1.4.2: does `proof` show that the tree of `oldSize`
 * leaves (root `oldRoot`) is a prefix of the tree of `newSize` leaves?
 */
export function verifyConsistency(
  oldSize: number,
  newSize: number,
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  proof: readonly Uint8Array[],
): boolean {
  checkSize(oldSize, "oldSize");
  checkSize(newSize, "newSize");
  checkBytes(oldRoot, "oldRoot");
  checkBytes(newRoot, "newRoot");
  if (!Array.isArray(proof)) throw new TypeError("proof must be an array");
  if (oldRoot.length !== HASH_SIZE || newRoot.length !== HASH_SIZE || !isHashList(proof)) return false;
  if (oldSize > newSize) return false;
  if (oldSize === 0 && !equalBytes(oldRoot, EMPTY_ROOT)) return false;
  if (oldSize === newSize) return proof.length === 0 && equalBytes(oldRoot, newRoot);
  if (oldSize === 0) return proof.length === 0;
  if (proof.length === 0) return false;
  const path = isPowerOfTwo(oldSize) ? [oldRoot, ...proof] : [...proof];
  let fn = oldSize - 1;
  let sn = newSize - 1;
  while (odd(fn)) {
    fn = half(fn);
    sn = half(sn);
  }
  let fr = path[0] as Uint8Array;
  let sr = fr;
  for (const c of path.slice(1)) {
    if (sn === 0) return false;
    if (odd(fn) || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (!odd(fn) && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && equalBytes(fr, oldRoot) && equalBytes(sr, newRoot);
}
