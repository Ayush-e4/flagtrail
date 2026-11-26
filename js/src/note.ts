/**
 * Ed25519 signed notes in the C2SP signed-note format (https://c2sp.org/signed-note),
 * the format used by Go's checksum database and the transparency-log witness network.
 *
 * Verifier key strings look like Go's `note` package:
 *     <name>+<hex key id>+<base64(0x01 || ed25519 public key)>
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { concatBytes, decodeBase64, decodeHex, encodeBase64, encodeHex, equalBytes, utf8 } from "./encoding.js";
import { NoteError } from "./errors.js";

export const ALG_ED25519 = 0x01;
const SIG_PREFIX = "— "; // em dash + space
const MAX_SIGNATURES = 100;

export interface VerifierKey {
  readonly name: string;
  readonly keyId: Uint8Array;
  readonly publicKey: Uint8Array;
}

export interface NoteSignature {
  readonly name: string;
  readonly keyId: Uint8Array;
  readonly signature: Uint8Array;
}

/** A verifier key, as a parsed object or as its string form. */
export type VerifierInput = VerifierKey | string;

export interface OpenedNote {
  readonly text: string;
  readonly signatures: readonly NoteSignature[];
}

export interface VerifiedNote {
  readonly text: string;
  /** The trusted keys with a valid signature on the note (possibly empty). */
  readonly verifiedBy: readonly VerifierKey[];
}

const WHITESPACE = /[\s\u001c-\u001f\u0085]/u;

function isValidName(name: string): boolean {
  return name.length > 0 && !name.includes("+") && !WHITESPACE.test(name);
}

/** key_id = SHA-256(name || "\n" || 0x01 || public_key)[0:4] */
export function keyId(name: string, publicKey: Uint8Array): Uint8Array {
  return sha256(concatBytes(utf8(name + "\n"), Uint8Array.of(ALG_ED25519), publicKey)).slice(0, 4);
}

/** Parse `<name>+<hex key id>+<base64(0x01 || public key)>`. */
export function parseVerifierKey(text: string): VerifierKey {
  if (typeof text !== "string") throw new NoteError("MALFORMED_KEY", "verifier key must be a string");
  const s = text.trim();
  const first = s.indexOf("+");
  const second = first < 0 ? -1 : s.indexOf("+", first + 1);
  if (second < 0) throw new NoteError("MALFORMED_KEY", "malformed verifier key: expected name+keyid+key");
  const name = s.slice(0, first);
  const hexId = s.slice(first + 1, second);
  let id: Uint8Array;
  let raw: Uint8Array;
  try {
    id = decodeHex(hexId);
    raw = decodeBase64(s.slice(second + 1));
  } catch (cause) {
    throw new NoteError("MALFORMED_KEY", "malformed verifier key", { cause });
  }
  if (!isValidName(name)) throw new NoteError("MALFORMED_KEY", `invalid key name ${JSON.stringify(name)}`);
  if (id.length !== 4 || raw.length !== 33 || raw[0] !== ALG_ED25519) {
    throw new NoteError("MALFORMED_KEY", "unsupported verifier key (expected an Ed25519 key)");
  }
  return checkedKey(name, id, raw.slice(1));
}

function checkedKey(name: string, id: Uint8Array, publicKey: Uint8Array): VerifierKey {
  if (!equalBytes(keyId(name, publicKey), id)) {
    throw new NoteError("MALFORMED_KEY", "verifier key id does not match the key");
  }
  return Object.freeze({ name, keyId: id.slice(), publicKey: publicKey.slice() });
}

/** Encode a verifier key back to its string form. */
export function encodeVerifierKey(key: VerifierKey): string {
  const raw = concatBytes(Uint8Array.of(ALG_ED25519), key.publicKey);
  return `${key.name}+${encodeHex(key.keyId)}+${encodeBase64(raw)}`;
}

/** Normalize one key or a list of keys (strings or objects) into checked VerifierKeys. */
export function toVerifierKeys(keys: VerifierInput | readonly VerifierInput[]): VerifierKey[] {
  const list: readonly VerifierInput[] = Array.isArray(keys) ? keys : [keys as VerifierInput];
  return list.map((k) => {
    if (typeof k === "string") return parseVerifierKey(k);
    if (
      typeof k !== "object" || k === null || typeof k.name !== "string" || !isValidName(k.name) ||
      !(k.keyId instanceof Uint8Array) || k.keyId.length !== 4 ||
      !(k.publicKey instanceof Uint8Array) || k.publicKey.length !== 32
    ) {
      throw new NoteError("MALFORMED_KEY", "invalid verifier key object");
    }
    return checkedKey(k.name, k.keyId, k.publicKey);
  });
}

/** Split a signed note into its text and its (unverified) signatures. */
export function openNote(signed: string): OpenedNote {
  if (typeof signed !== "string") throw new NoteError("MALFORMED_NOTE", "signed note must be a string");
  const split = signed.lastIndexOf("\n\n");
  if (split < 0) throw new NoteError("MALFORMED_NOTE", "malformed signed note: no signature block");
  const text = signed.slice(0, split + 1);
  const block = signed.slice(split + 2);
  if (!block.endsWith("\n")) throw new NoteError("MALFORMED_NOTE", "malformed signed note: missing final newline");
  if (text.includes("\n\n") || text.startsWith("\n")) {
    throw new NoteError("MALFORMED_NOTE", "malformed signed note: blank line in note text");
  }
  const lines = block.slice(0, -1).split("\n");
  if (lines.length > MAX_SIGNATURES) throw new NoteError("MALFORMED_NOTE", "too many signatures on note");
  const signatures = lines.map((line): NoteSignature => {
    if (!line.startsWith(SIG_PREFIX)) throw new NoteError("MALFORMED_NOTE", "malformed signature line");
    const rest = line.slice(SIG_PREFIX.length);
    const space = rest.indexOf(" ");
    if (space < 0) throw new NoteError("MALFORMED_NOTE", "malformed signature line");
    let raw: Uint8Array;
    try {
      raw = decodeBase64(rest.slice(space + 1));
    } catch (cause) {
      throw new NoteError("MALFORMED_NOTE", "malformed signature encoding", { cause });
    }
    if (raw.length < 5) throw new NoteError("MALFORMED_NOTE", "malformed signature: too short");
    return { name: rest.slice(0, space), keyId: raw.slice(0, 4), signature: raw.slice(4) };
  });
  return { text, signatures };
}

function ed25519Verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean {
  if (signature.length !== 64) return false;
  try {
    // zip215: false selects strict RFC 8032 checks (canonical encodings, S < L).
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * Verify a signed note against trusted keys. Returns the note text and the keys
 * that have a valid signature on it; the note is trusted if that list is non-empty.
 */
export function verifyNote(signed: string, keys: VerifierInput | readonly VerifierInput[]): VerifiedNote {
  const trusted = toVerifierKeys(keys);
  const { text, signatures } = openNote(signed);
  let message: Uint8Array;
  try {
    message = utf8(text);
  } catch (cause) {
    throw new NoteError("MALFORMED_NOTE", "note text is not valid Unicode", { cause });
  }
  const verifiedBy = trusted.filter((key) =>
    signatures.some(
      (s) => s.name === key.name && equalBytes(s.keyId, key.keyId) && ed25519Verify(s.signature, message, key.publicKey),
    ),
  );
  return { text, verifiedBy };
}
