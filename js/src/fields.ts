/** Strict field readers for untrusted proof bundle JSON. Each failure throws ProofError. */

import { decodeBase64 } from "./encoding.js";
import { type ErrorCode, ProofError } from "./errors.js";
import { HASH_SIZE } from "./merkle.js";

export type Fields = Record<string, unknown>;

export function fail(code: ErrorCode, message: string): never {
  throw new ProofError(code, message);
}

/** True if valid JSON text holds a number with a fraction or exponent, outside strings. */
export function hasNonIntegerNumber(text: string): boolean {
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (inString) {
      if (c === "\\") i++;
      else if (c === '"') inString = false;
    } else if (c === '"') {
      inString = true;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      let j = i;
      while (j < text.length && "-+.eE0123456789".includes(text[j] as string)) j++;
      if (/[.eE]/.test(text.slice(i, j))) return true;
      i = j - 1;
    }
  }
  return false;
}

export function asObject(bundle: unknown): Fields {
  let value = bundle;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      fail("MALFORMED_BUNDLE", "proof bundle is not valid JSON");
    }
    // JSON.parse turns 3.0 into 3; the Python verifier rejects it. Stay identical.
    if (hasNonIntegerNumber(bundle as string)) {
      fail("MALFORMED_BUNDLE", "proof bundle numbers must be plain integers");
    }
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail("MALFORMED_BUNDLE", "proof bundle must be a JSON object");
  }
  return value as Fields;
}

export function str(b: Fields, key: string): string {
  const v = b[key];
  if (typeof v !== "string") fail("MALFORMED_BUNDLE", `bundle field "${key}" must be a string`);
  return v;
}

export function count(b: Fields, key: string): number {
  const v = b[key];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
    fail("MALFORMED_BUNDLE", `bundle field "${key}" must be a non-negative integer`);
  }
  return v;
}

export function hashes(b: Fields): Uint8Array[] {
  const v = b["proof"];
  if (!Array.isArray(v)) fail("MALFORMED_BUNDLE", 'bundle field "proof" must be an array');
  return v.map((item: unknown, i) => {
    let h: Uint8Array | undefined;
    try {
      h = typeof item === "string" ? decodeBase64(item) : undefined;
    } catch {
      h = undefined;
    }
    if (h === undefined || h.length !== HASH_SIZE) {
      fail("MALFORMED_BUNDLE", `proof hash ${i} is not a base64-encoded ${HASH_SIZE}-byte hash`);
    }
    return h;
  });
}
