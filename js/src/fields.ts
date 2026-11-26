/** Strict field readers for untrusted proof bundle JSON. Each failure throws ProofError. */

import { decodeBase64 } from "./encoding.js";
import { type ErrorCode, ProofError } from "./errors.js";
import { HASH_SIZE } from "./merkle.js";

export type Fields = Record<string, unknown>;

export function fail(code: ErrorCode, message: string): never {
  throw new ProofError(code, message);
}

export function asObject(bundle: unknown): Fields {
  let value = bundle;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      fail("MALFORMED_BUNDLE", "proof bundle is not valid JSON");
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
