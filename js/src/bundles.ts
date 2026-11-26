/**
 * Portable proof bundles: JSON files an auditor verifies offline.
 *
 * An inclusion bundle proves "this exact record is entry N of the log signed by
 * key K" without revealing other entries. A consistency bundle proves "the log
 * at size M is an untouched prefix of the log at size N".
 *
 * A format v2 entry commits to its data instead of holding it, so an inclusion
 * bundle may disclose only part of it (see disclose.ts).
 */

import { canonicalize, type JsonValue } from "./canonical.js";
import { type VerifiedCheckpoint, verifyCheckpoint } from "./checkpoint.js";
import { openView, type Redaction } from "./disclose.js";
import { FlagtrailError, ProofError } from "./errors.js";
import { asObject, count, fail, hashes, str } from "./fields.js";
import { leafHash, verifyConsistency, verifyInclusion } from "./merkle.js";
import type { VerifierInput } from "./note.js";

export const INCLUSION_FORMAT = "flagtrail-inclusion-v1";
export const CONSISTENCY_FORMAT = "flagtrail-consistency-v1";

export interface InclusionBundle {
  format: typeof INCLUSION_FORMAT;
  origin: string;
  index: number;
  tree_size: number;
  entry: string;
  proof: string[];
  checkpoint: string;
  /** v2 entries: the disclosures this bundle reveals (absent means none). */
  disclosures?: string[];
}

export interface ConsistencyBundle {
  format: typeof CONSISTENCY_FORMAT;
  old: string;
  new: string;
  proof: string[];
}

export interface VerifyOptions {
  /** If set, the checkpoints must name exactly this log origin. */
  readonly origin?: string;
}

export interface InclusionResult {
  readonly kind: "inclusion";
  /** The proven entry, parsed. For v2, `data` holds only what was disclosed. */
  readonly entry: { readonly [key: string]: JsonValue };
  /** v2: every place members were withheld ([] when all of it is shown). v1: []. */
  readonly redacted: readonly Redaction[];
  /** The canonical entry text that was hashed. */
  readonly body: string;
  readonly index: number;
  readonly treeSize: number;
  readonly leafHash: Uint8Array;
  readonly checkpoint: VerifiedCheckpoint;
}

export interface ConsistencyResult {
  readonly kind: "consistency";
  readonly origin: string;
  readonly oldSize: number;
  readonly newSize: number;
  readonly old: VerifiedCheckpoint;
  readonly new: VerifiedCheckpoint;
}

function trusted(note: string, keys: VerifierInput | readonly VerifierInput[], what: string): VerifiedCheckpoint {
  try {
    return verifyCheckpoint(note, keys);
  } catch (err) {
    if (err instanceof FlagtrailError) throw new ProofError(err.code, `${what}: ${err.message}`, { cause: err });
    throw err;
  }
}

function checkOrigin(origin: string, options: VerifyOptions): void {
  if (options.origin !== undefined && origin !== options.origin) {
    fail("ORIGIN_MISMATCH", `checkpoint is for log ${JSON.stringify(origin)}, expected ${JSON.stringify(options.origin)}`);
  }
}

function parseEntry(body: string): { [key: string]: JsonValue } {
  let entry: unknown;
  try {
    entry = JSON.parse(body);
  } catch {
    fail("NON_CANONICAL_ENTRY", "entry is not valid JSON");
  }
  let canonical: string;
  try {
    canonical = canonicalize(entry);
  } catch {
    fail("NON_CANONICAL_ENTRY", "entry is not in canonical form");
  }
  if (canonical !== body) fail("NON_CANONICAL_ENTRY", "entry is not in canonical form");
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
    fail("MALFORMED_BUNDLE", "entry must be a JSON object");
  }
  return entry as { [key: string]: JsonValue };
}

/** Verify an inclusion bundle (object or JSON text). Returns the proven entry or throws ProofError. */
export function verifyInclusionBundle(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions = {},
): InclusionResult {
  const b = asObject(bundle);
  if (b["format"] !== INCLUSION_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail inclusion proof");
  const note = str(b, "checkpoint");
  const body = str(b, "entry");
  const origin = str(b, "origin");
  const index = count(b, "index");
  const treeSize = count(b, "tree_size");
  const proof = hashes(b);

  const cp = trusted(note, keys, "checkpoint");
  if (cp.origin !== origin) fail("ORIGIN_MISMATCH", "bundle origin does not match the signed checkpoint");
  checkOrigin(cp.origin, options);
  const entry = parseEntry(body);
  if (entry["seq"] !== index || cp.size !== treeSize) fail("INDEX_MISMATCH", "entry index does not match the proof");
  const leaf = leafHash(body);
  if (!verifyInclusion(leaf, index, cp.size, proof, cp.root)) {
    fail("INCLUSION_FAILED", "inclusion proof does not match the signed checkpoint");
  }
  const version = entry["v"];
  if (version !== 1 && version !== 2) fail("UNSUPPORTED_FORMAT", `unsupported entry format ${JSON.stringify(version)}`);
  // Absent means none; present must be a list (and empty for v1). Python does the same.
  const disclosures = "disclosures" in b ? b["disclosures"] : [];
  if (version === 1) {
    if (!Array.isArray(disclosures) || disclosures.length > 0) fail("DISCLOSURE_REJECTED", "a v1 entry has no disclosures");
    return Object.freeze({ kind: "inclusion", entry, redacted: [], body, index, treeSize, leafHash: leaf, checkpoint: cp });
  }
  const { view, redacted } = openView(entry["data"] ?? null, disclosures);
  return Object.freeze({
    kind: "inclusion", entry: { ...entry, data: view }, redacted, body, index, treeSize, leafHash: leaf, checkpoint: cp,
  });
}

/** Verify a consistency bundle (object or JSON text). Returns both sizes or throws ProofError. */
export function verifyConsistencyBundle(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions = {},
): ConsistencyResult {
  const b = asObject(bundle);
  if (b["format"] !== CONSISTENCY_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail consistency proof");
  const oldNote = str(b, "old");
  const newNote = str(b, "new");
  const proof = hashes(b);

  const oldCp = trusted(oldNote, keys, "old checkpoint");
  const newCp = trusted(newNote, keys, "new checkpoint");
  if (oldCp.origin !== newCp.origin) fail("ORIGIN_MISMATCH", "checkpoints are from different logs");
  checkOrigin(oldCp.origin, options);
  if (!verifyConsistency(oldCp.size, newCp.size, oldCp.root, newCp.root, proof)) {
    fail("CONSISTENCY_FAILED", `log at size ${newCp.size} does not extend the log at size ${oldCp.size}`);
  }
  return Object.freeze({
    kind: "consistency", origin: oldCp.origin, oldSize: oldCp.size, newSize: newCp.size, old: oldCp, new: newCp,
  });
}

/** Verify either kind of bundle, chosen by its "format" field. */
export function verifyBundle(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions = {},
): InclusionResult | ConsistencyResult {
  const b = asObject(bundle);
  if (b["format"] === INCLUSION_FORMAT) return verifyInclusionBundle(b, keys, options);
  if (b["format"] === CONSISTENCY_FORMAT) return verifyConsistencyBundle(b, keys, options);
  return fail("UNSUPPORTED_FORMAT", "not a flagtrail proof bundle (unknown format)");
}
