/**
 * Checkpoints in the C2SP tlog-checkpoint format (https://c2sp.org/tlog-checkpoint):
 *
 *     <origin>\n
 *     <tree size, decimal, no leading zeros>\n
 *     <base64 std (padded) of the 32-byte root>\n
 *     [extension lines...]\n
 */

import { decodeBase64, encodeBase64 } from "./encoding.js";
import { NoteError } from "./errors.js";
import { HASH_SIZE } from "./merkle.js";
import { type VerifierInput, type VerifierKey, verifyNote } from "./note.js";

export interface Checkpoint {
  readonly origin: string;
  readonly size: number;
  readonly root: Uint8Array;
  readonly extensions: readonly string[];
}

export interface VerifiedCheckpoint extends Checkpoint {
  /** Trusted keys with a valid signature on this checkpoint (never empty). */
  readonly verifiedBy: readonly VerifierKey[];
}

const SIZE_RE = /^(0|[1-9][0-9]*)$/;

function malformed(message: string, cause?: unknown): NoteError {
  return new NoteError("MALFORMED_CHECKPOINT", `malformed checkpoint: ${message}`, cause === undefined ? {} : { cause });
}

/** Parse checkpoint text (the body of a signed note, ending in "\n"). */
export function parseCheckpoint(text: string): Checkpoint {
  if (typeof text !== "string") throw malformed("text must be a string");
  if (!text.endsWith("\n")) throw malformed("text must end in a newline");
  const lines = text.slice(0, -1).split("\n");
  const [origin, sizeLine, rootLine] = lines;
  if (origin === undefined || sizeLine === undefined || rootLine === undefined) {
    throw malformed("expected origin, size and root lines");
  }
  if (lines.some((l) => l.length === 0)) throw malformed("blank line");
  if (!SIZE_RE.test(sizeLine)) throw malformed("tree size must be a decimal number without leading zeros");
  const size = Number(sizeLine);
  if (!Number.isSafeInteger(size)) throw malformed("tree size is too large");
  let root: Uint8Array;
  try {
    root = decodeBase64(rootLine);
  } catch (cause) {
    throw malformed("root is not valid base64", cause);
  }
  if (root.length !== HASH_SIZE) throw malformed(`root must be ${HASH_SIZE} bytes`);
  return Object.freeze({ origin, size, root, extensions: Object.freeze(lines.slice(3)) });
}

/** Encode a checkpoint body (the text that gets signed). */
export function encodeCheckpoint(cp: Checkpoint): string {
  return [cp.origin, String(cp.size), encodeBase64(cp.root), ...cp.extensions].join("\n") + "\n";
}

/** Parse a signed checkpoint, requiring at least one valid signature from a trusted key. */
export function verifyCheckpoint(
  signed: string,
  keys: VerifierInput | readonly VerifierInput[],
): VerifiedCheckpoint {
  const { text, verifiedBy } = verifyNote(signed, keys);
  if (verifiedBy.length === 0) {
    throw new NoteError("UNTRUSTED_CHECKPOINT", "checkpoint has no valid signature from a trusted key");
  }
  return Object.freeze({ ...parseCheckpoint(text), verifiedBy });
}
