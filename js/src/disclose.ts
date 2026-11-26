/**
 * Selective disclosure (format v2 entries): check the disclosures a bundle
 * carries against the commitment in the entry body, and rebuild what they reveal.
 *
 * A committed object is {"_sd": [sorted base64 SHA-256 digests]}, a committed
 * array is {"_sdl": [digests in order]}. Each digest is over the canonical JSON
 * of one disclosure: [salt, key, committedChild] or [salt, committedChild],
 * where salt is base64 of 16 random bytes. Anything not disclosed stays a digest.
 * Mirrors src/flagtrail/ledger/disclose.py: both accept and reject the same inputs.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { canonicalize, type JsonValue } from "./canonical.js";
import { decodeBase64, encodeBase64, utf8 } from "./encoding.js";
import { fail } from "./fields.js";

export const SALT_BYTES = 16;

/** A place in the data where members were withheld. Array indices are numbers. */
export interface Redaction {
  readonly path: readonly (string | number)[];
  readonly hidden: number;
}

type Disclosure = readonly JsonValue[];

const reject = (message: string): never => fail("DISCLOSURE_REJECTED", message);

export function disclosureDigest(disclosure: string): string {
  return encodeBase64(sha256(utf8(disclosure)));
}

function decodes(value: unknown, size: number): boolean {
  if (typeof value !== "string") return false;
  try {
    return decodeBase64(value).length === size;
  } catch {
    return false;
  }
}

function parse(d: unknown): Disclosure {
  if (typeof d !== "string") reject("each disclosure must be a string");
  let parsed: unknown;
  let canonical: string;
  try {
    parsed = JSON.parse(d as string);
    canonical = canonicalize(parsed);
  } catch {
    return reject("disclosure is not valid JSON");
  }
  if (canonical !== d) reject("disclosure is not in canonical form");
  if (!Array.isArray(parsed) || (parsed.length !== 2 && parsed.length !== 3) || !decodes(parsed[0], SALT_BYTES)
      || (parsed.length === 3 && typeof parsed[1] !== "string")) {
    reject("disclosure must be [salt, key, value] or [salt, value]");
  }
  return parsed as Disclosure;
}

/**
 * Verify `disclosures` against `committed` and return the revealed view. An array
 * with hidden elements comes back as an object keyed by index. Throws ProofError
 * (code DISCLOSURE_REJECTED) on anything that doesn't fit exactly.
 */
export function openView(committed: JsonValue, disclosures: unknown): { view: JsonValue; redacted: Redaction[] } {
  if (!Array.isArray(disclosures)) reject("disclosures must be a list");
  const table = new Map<string, Disclosure>();
  for (const d of disclosures as unknown[]) {
    const parsed = parse(d);
    const dg = disclosureDigest(d as string);
    if (table.has(dg)) reject("the same disclosure is given twice");
    table.set(dg, parsed);
  }
  const used = new Set<string>();
  const redacted: Redaction[] = [];
  const view = walk(committed, [], table, used, redacted);
  if (used.size !== table.size) reject("a disclosure does not belong to this entry");
  return { view, redacted };
}

function walk(node: JsonValue, path: (string | number)[], table: Map<string, Disclosure>, used: Set<string>,
              redacted: Redaction[]): JsonValue {
  if (Array.isArray(node)) return reject("a v2 entry holds arrays only as {_sdl: [...]}");
  if (typeof node !== "object" || node === null) return node;
  const keys = Object.keys(node);
  const isObj = keys.length === 1 && keys[0] === "_sd";
  const digests = isObj ? node["_sd"] : node["_sdl"];
  if (keys.length !== 1 || !Array.isArray(digests)) {
    return reject("a v2 entry holds objects only as {_sd: [...]} or {_sdl: [...]}");
  }
  for (const dg of digests) {
    if (!decodes(dg, 32)) reject("a commitment digest must be base64 of 32 bytes");
  }
  const list = digests as string[];
  if (isObj && list.some((d, i) => i > 0 && (list[i - 1] as string) >= d)) {
    reject("object digests must be sorted and unique");
  }
  const out: [string, JsonValue][] = [];
  const labels = new Set<string>();
  let hidden = 0;
  list.forEach((dg, i) => {
    const d = table.get(dg);
    if (d === undefined) {
      hidden++;
      return;
    }
    if (used.has(dg) || d.length !== (isObj ? 3 : 2)) reject("a disclosure does not fit where it is committed");
    used.add(dg);
    const label = isObj ? (d[1] as string) : String(i);
    if (labels.has(label)) reject(`key ${JSON.stringify(label)} is disclosed twice`);
    labels.add(label);
    out.push([label, walk(d[d.length - 1] as JsonValue, [...path, isObj ? label : i], table, used, redacted)]);
  });
  if (hidden) redacted.push(Object.freeze({ path: Object.freeze([...path]), hidden }));
  if (!isObj && !hidden) return out.map(([, v]) => v);
  return Object.fromEntries(out); // own properties, even for a key named "__proto__"
}
