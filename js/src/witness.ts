/**
 * Witnessing: hold a flagtrail log to the history this witness already accepted.
 *
 * Pure and offline, like the rest of the package. The caller fetches the latest
 * signed checkpoint (GET /api/checkpoint) and, when asked, a consistency proof
 * (GET /api/consistency?from=&to=), and stores `accept` when the result is ok.
 * A rollback, a fork, or a history re-signed with the real key all fail.
 */

import { CONSISTENCY_FORMAT, verifyConsistencyBundle } from "./bundles.js";
import { type VerifiedCheckpoint, verifyCheckpoint } from "./checkpoint.js";
import { FlagtrailError } from "./errors.js";
import type { VerifierInput } from "./note.js";

export type WitnessCode =
  | "FIRST_SEEN"
  | "UNCHANGED"
  | "EXTENDED"
  | "PROOF_REQUIRED"
  | "CHECKPOINT_FORGED"
  | "ORIGIN_MISMATCH"
  | "WITNESS_UNREADABLE"
  | "LOG_ROLLED_BACK"
  | "HISTORY_REWRITTEN";

export interface WitnessInput {
  /** The latest signed checkpoint the log serves. */
  readonly latest: string;
  /** The checkpoint this witness accepted last time, or null on the first run. */
  readonly held: string | null;
  /** Consistency proof hashes (base64) from held.size to latest.size, once asked for. */
  readonly proof?: readonly string[];
  readonly keys: VerifierInput | readonly VerifierInput[];
  readonly origin: string;
}

export interface WitnessResult {
  readonly ok: boolean;
  readonly code: WitnessCode;
  readonly message: string;
  readonly size?: number;
  /** Store this as the new held checkpoint (only when ok). */
  readonly accept?: string;
  /** With PROOF_REQUIRED: fetch the consistency proof between these sizes, then call again. */
  readonly proofRange?: { readonly from: number; readonly to: number };
}

const fail = (code: WitnessCode, message: string, size?: number): WitnessResult =>
  Object.freeze(size === undefined ? { ok: false, code, message } : { ok: false, code, message, size });

function trusted(note: string, keys: WitnessInput["keys"]): VerifiedCheckpoint | string {
  try {
    return verifyCheckpoint(note, keys);
  } catch (err) {
    if (err instanceof FlagtrailError) return err.message;
    throw err;
  }
}

export function witnessCheckpoint(input: WitnessInput): WitnessResult {
  const { latest, held, keys, origin } = input;
  if (!origin) throw new TypeError("witnessCheckpoint needs the pinned origin");
  const now = trusted(latest, keys);
  if (typeof now === "string") return fail("CHECKPOINT_FORGED", `the latest checkpoint is not validly signed: ${now}`);
  if (now.origin !== origin) return fail("ORIGIN_MISMATCH", `the log serves ${JSON.stringify(now.origin)}, not ${JSON.stringify(origin)}`);
  const ok = (code: WitnessCode, message: string): WitnessResult =>
    Object.freeze({ ok: true, code, message, size: now.size, accept: latest });
  if (held === null) return ok("FIRST_SEEN", `now witnessing ${origin} at size ${now.size}`);

  const was = trusted(held, keys);
  if (typeof was === "string") return fail("WITNESS_UNREADABLE", `the held checkpoint no longer verifies: ${was}`);
  if (was.origin !== origin) return fail("WITNESS_UNREADABLE", "the held checkpoint is for another log");
  if (now.size < was.size) {
    return fail("LOG_ROLLED_BACK", `the log shrank from ${was.size} to ${now.size} entries`, now.size);
  }
  if (now.size === was.size) {
    const same = now.root.every((b, i) => b === was.root[i]);
    return same
      ? ok("UNCHANGED", `size ${now.size}, unchanged since the last check`)
      : fail("HISTORY_REWRITTEN", `two different signed logs of size ${now.size} (a fork)`, now.size);
  }
  if (was.size === 0) return ok("EXTENDED", `size 0 -> ${now.size}`);
  if (input.proof === undefined) {
    return Object.freeze({
      ok: false, code: "PROOF_REQUIRED", message: "fetch the consistency proof and call again",
      proofRange: Object.freeze({ from: was.size, to: now.size }),
    });
  }
  try {
    verifyConsistencyBundle({ format: CONSISTENCY_FORMAT, old: held, new: latest, proof: input.proof }, keys, { origin });
  } catch (err) {
    if (!(err instanceof FlagtrailError)) throw err;
    return fail("HISTORY_REWRITTEN", `the log at size ${now.size} does not extend the one seen at size ${was.size}: ${err.message}`, now.size);
  }
  return ok("EXTENDED", `size ${was.size} -> ${now.size}, append-only`);
}
