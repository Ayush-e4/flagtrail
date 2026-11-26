/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 *
 * Every flagtrail entry is hashed over its canonical form, so any
 * implementation that follows RFC 8785 recomputes identical hashes.
 * ECMAScript already serializes numbers and strings the way RFC 8785 asks,
 * so the work here is key ordering and strict input validation.
 */

import { isWellFormed, utf8 } from "./encoding.js";
import { CanonicalizationError } from "./errors.js";

/** I-JSON (RFC 7493) safe integer range. */
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/** A JSON value as produced by JSON.parse. */
export type JsonValue = null | boolean | number | string | JsonValue[] | { [key: string]: JsonValue };

/** Return the RFC 8785 canonical JSON text of `value`. */
export function canonicalize(value: unknown): string {
  return encode(value, []);
}

/** Return the RFC 8785 canonical UTF-8 bytes of `value`. */
export function canonicalizeBytes(value: unknown): Uint8Array {
  return utf8(canonicalize(value));
}

function encode(value: unknown, stack: object[]): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      return encodeNumber(value);
    case "bigint":
      return encodeBigInt(value);
    case "string":
      return encodeString(value);
    case "object":
      return encodeContainer(value, stack);
    default:
      throw new CanonicalizationError(`cannot canonicalize a value of type ${typeof value}`);
  }
}

function encodeNumber(x: number): string {
  if (!Number.isFinite(x)) throw new CanonicalizationError("NaN and Infinity are not valid JSON");
  // Number.prototype.toString is exactly the RFC 8785 number format; -0 gives "0".
  return String(x);
}

function encodeBigInt(x: bigint): string {
  const text = x.toString();
  const abs = x < 0n ? -x : x;
  // Like the Python reference: a large integer is allowed only if its decimal
  // text is already the canonical form of a double, so all parsers agree.
  if (abs <= MAX_SAFE_BIGINT || String(Number(x)) === text) return text;
  throw new CanonicalizationError(`integer ${text} cannot be represented exactly in JSON`);
}

function encodeString(s: string): string {
  if (!isWellFormed(s)) throw new CanonicalizationError("string is not valid Unicode (lone surrogate)");
  // For well-formed strings JSON.stringify escapes exactly what RFC 8785 asks:
  // '"', '\\' and control characters, using \b \t \n \f \r or lowercase \u00xx.
  return JSON.stringify(s);
}

function encodeContainer(value: object, stack: object[]): string {
  if (stack.includes(value)) throw new CanonicalizationError("cannot canonicalize a cyclic structure");
  stack.push(value);
  try {
    if (Array.isArray(value)) {
      const parts: string[] = [];
      for (let i = 0; i < value.length; i++) {
        if (!(i in value)) throw new CanonicalizationError("sparse arrays are not valid JSON");
        parts.push(encode(value[i], stack));
      }
      return "[" + parts.join(",") + "]";
    }
    const proto: unknown = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new CanonicalizationError("only plain objects, arrays and JSON primitives can be canonicalized");
    }
    const record = value as Record<string, unknown>;
    // RFC 8785 section 3.2.3: sort by UTF-16 code units, which is exactly
    // the default JavaScript string comparison.
    const keys = Object.keys(record).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts: string[] = [];
    for (const key of keys) {
      const v = record[key];
      if (v === undefined) throw new CanonicalizationError(`property ${JSON.stringify(key)} is undefined`);
      parts.push(encodeString(key) + ":" + encode(v, stack));
    }
    return "{" + parts.join(",") + "}";
  } finally {
    stack.pop();
  }
}
