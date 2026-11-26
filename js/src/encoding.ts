/**
 * Byte helpers that behave the same in Node.js and browsers (no Buffer, no atob).
 *
 * Base64 is the standard alphabet with padding (RFC 4648 section 4), decoded
 * strictly: no whitespace, no missing padding, no non-zero trailing bits. This
 * way every byte string has exactly one accepted text form.
 */

import { utf8ToBytes } from "@noble/hashes/utils.js";

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) DECODE[ALPHABET.charCodeAt(i)] = i;

function sextet(text: string, i: number): number {
  const c = text.charCodeAt(i);
  const v = c < 128 ? (DECODE[c] ?? -1) : -1;
  if (v < 0) throw new SyntaxError(`invalid base64 character at offset ${i}`);
  return v;
}

/** Encode bytes as padded standard base64. */
export function encodeBase64(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = bytes.length - i;
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += ALPHABET[(triple >> 18) & 63];
    out += ALPHABET[(triple >> 12) & 63];
    out += n > 1 ? ALPHABET[(triple >> 6) & 63] : "=";
    out += n > 2 ? ALPHABET[triple & 63] : "=";
  }
  return out;
}

/** Decode padded standard base64, rejecting anything non-canonical. */
export function decodeBase64(text: string): Uint8Array {
  if (typeof text !== "string") throw new TypeError("base64 input must be a string");
  if (text.length % 4 !== 0) throw new SyntaxError("base64 length must be a multiple of 4");
  let pad = 0;
  if (text.endsWith("==")) pad = 2;
  else if (text.endsWith("=")) pad = 1;
  const out = new Uint8Array((text.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const last = i + 4 === text.length;
    const a = sextet(text, i);
    const b = sextet(text, i + 1);
    const c = last && pad === 2 ? 0 : sextet(text, i + 2);
    const d = last && pad >= 1 ? 0 : sextet(text, i + 3);
    const triple = (a << 18) | (b << 12) | (c << 6) | d;
    out[o++] = (triple >> 16) & 255;
    if (!(last && pad === 2)) out[o++] = (triple >> 8) & 255;
    else if (b & 15) throw new SyntaxError("non-canonical base64 (trailing bits set)");
    if (!(last && pad >= 1)) out[o++] = triple & 255;
    else if (pad === 1 && c & 3) throw new SyntaxError("non-canonical base64 (trailing bits set)");
  }
  return out;
}

/** Lowercase hex encoding. */
export function encodeHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

/** Decode hex (either case). Throws SyntaxError on odd length or bad digits. */
export function decodeHex(text: string): Uint8Array {
  if (typeof text !== "string" || text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new SyntaxError("invalid hex string");
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** True if the string has no unpaired UTF-16 surrogates (so it is valid Unicode). */
export function isWellFormed(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** UTF-8 encode a string, refusing lone surrogates instead of replacing them. */
export function utf8(s: string): Uint8Array {
  if (!isWellFormed(s)) throw new SyntaxError("string contains an unpaired surrogate");
  return utf8ToBytes(s);
}

/** Byte-wise equality (inputs here are public, so timing does not matter). */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
