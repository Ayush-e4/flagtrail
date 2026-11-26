// Shared test helpers: vectors, a reference RFC 9162 proof generator, and signing.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { ed25519 } from "@noble/curves/ed25519.js";

import * as ft from "../dist/index.js";

const vectorsDir = fileURLToPath(new URL("../../tests/vectors/", import.meta.url));
export const ledger = JSON.parse(readFileSync(vectorsDir + "ledger.json", "utf8"));
export const canonicalVectors = JSON.parse(readFileSync(vectorsDir + "canonical.json", "utf8"));

export const clone = (x) => JSON.parse(JSON.stringify(x));
export const hex = ft.encodeHex;

/** Flip one bit in a base64-encoded value and re-encode it. */
export function flipBase64(b64, byte = 0) {
  const raw = ft.decodeBase64(b64);
  raw[byte] ^= 1;
  return ft.encodeBase64(raw);
}

// --- Reference proof generation (RFC 9162 sections 2.1.3.1 and 2.1.4.1) ------

function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function makeLeaves(n) {
  return Array.from({ length: n }, (_, i) => ft.leafHash(`leaf ${i}`));
}

export function path(m, leaves) {
  const n = leaves.length;
  if (n === 1) return [];
  const k = split(n);
  if (m < k) return [...path(m, leaves.slice(0, k)), ft.rootFromLeaves(leaves.slice(k))];
  return [...path(m - k, leaves.slice(k)), ft.rootFromLeaves(leaves.slice(0, k))];
}

function subproof(m, leaves, complete) {
  const n = leaves.length;
  if (m === n) return complete ? [] : [ft.rootFromLeaves(leaves)];
  const k = split(n);
  if (m <= k) return [...subproof(m, leaves.slice(0, k), complete), ft.rootFromLeaves(leaves.slice(k))];
  return [...subproof(m - k, leaves.slice(k), false), ft.rootFromLeaves(leaves.slice(0, k))];
}

export function consistencyProof(m, leaves) {
  return m === 0 || m === leaves.length ? [] : subproof(m, leaves, true);
}

// --- Signing (the package itself only verifies) -------------------------------

export function makeSigner(name, seed) {
  const publicKey = ed25519.getPublicKey(seed);
  const keyId = ft.keyId(name, publicKey);
  const verifier = ft.encodeVerifierKey({ name, keyId, publicKey });
  return { name, seed, keyId, verifier };
}

/** The deterministic key the Python vectors were generated with (seed 0..31). */
export const vectorSigner = makeSigner("flagtrail-vectors", Uint8Array.from({ length: 32 }, (_, i) => i));
export const otherSigner = makeSigner("someone-else", new Uint8Array(32).fill(7));

export function signNote(text, ...signers) {
  const msg = new TextEncoder().encode(text);
  const lines = signers.map((s) => {
    const blob = ft.encodeBase64(new Uint8Array([...s.keyId, ...ed25519.sign(msg, s.seed)]));
    return `— ${s.name} ${blob}\n`;
  });
  return text + "\n" + lines.join("");
}

export function signCheckpoint(origin, size, root, signer = vectorSigner, extensions = []) {
  return signNote(ft.encodeCheckpoint({ origin, size, root, extensions }), signer);
}
