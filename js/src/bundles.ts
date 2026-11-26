/**
 * Portable proof bundles: JSON files an auditor verifies offline.
 *
 * An inclusion bundle proves "this exact record is entry N of the log signed by
 * key K" without revealing other entries. A consistency bundle proves "the log
 * at size M is an untouched prefix of the log at size N".
 */

import { canonicalize, type JsonValue } from "./canonical.js";
import { type VerifiedCheckpoint, verifyCheckpoint } from "./checkpoint.js";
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
  /** The proven entry, parsed. */
  readonly entry: { readonly [key: string]: JsonValue };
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
  return Object.freeze({ kind: "inclusion", entry, body, index, treeSize, leafHash: leaf, checkpoint: cp });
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
