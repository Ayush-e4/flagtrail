/**
 * Receipts: what one identity was served for one flag, from signed entries alone.
 *
 * Each snapshot lists the identities with an override as VRF outputs; the
 * receipt's VRF proof settles whether this identity is on that list, so its
 * override can't be withheld and nobody else can be learnt. Everything else that
 * decides the outcome is disclosed and evaluated as Flagsmith does (engine.ts).
 * The traits are stated by whoever made the receipt. Mirrors
 * src/flagtrail/receipt_verify.py, word for word.
 */

import { openAttestation, SNAPSHOT_KIND, type AttestationResult } from "./attest.js";
import type { VerifyOptions } from "./bundles.js";
import { canonicalize, canonicalizeBytes, type JsonValue } from "./canonical.js";
import { decodeHex, encodeHex } from "./encoding.js";
import { evaluate, type FlagResult } from "./engine.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";
import { textOk, Unsupported } from "./portable.js";
import { buildContext, checkTraits, isObj, or, q } from "./receipt-eval.js";
import { vrfVerify } from "./vrf.js";

export const RECEIPT_FORMAT = "flagtrail-receipt-v1";
const COUNTED = ["identity_overrides"];
const HEX = /^(?:[0-9a-f]{2})+$/;

export type Json = { readonly [key: string]: JsonValue };
class Withheld extends Unsupported {}

export interface ReceiptIdentity { readonly identifier: string; readonly traits: Readonly<Record<string, JsonValue>>; readonly key?: string }
export interface ServedPoint { readonly seq: number; readonly at: string; readonly served: FlagResult | null }
export interface ReceiptExpectation { readonly identity?: string; readonly flag?: string; readonly environment?: string }

export interface ReceiptResult {
  readonly origin: string;
  readonly signedSize: number;
  readonly identity: ReceiptIdentity;
  readonly flag: string;
  readonly environment: AttestationResult["environment"];
  readonly window: AttestationResult["window"];
  readonly covers: AttestationResult["covers"];
  /** What the identity was served, at each snapshot where it changed. */
  readonly served: readonly ServedPoint[];
  /** Traits the outcome depended on; those not stated were evaluated as not set. */
  readonly traitsUsed: readonly string[];
  readonly traitsUnstated: readonly string[];
  readonly complete: boolean;
  readonly problems: readonly string[];
  readonly entriesChecked: number;
  readonly alertsInPeriod: number;
}

const get = (o: unknown, k: string): JsonValue | undefined =>
  isObj(o) && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
const reject = (message: string): never => fail("RECEIPT_REJECTED", message);

/** Verify a receipt (object or JSON text). Returns the verdict or throws ProofError. */
export function verifyReceipt(bundle: unknown, keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & { readonly expect?: ReceiptExpectation } = {}): ReceiptResult {
  const r = verify(asObject(bundle) as Json, keys, options);
  const want = options.expect;
  if (want?.identity !== undefined && want.identity !== r.identity.identifier) {
    reject(`this receipt is for identity ${q(r.identity.identifier)}, not ${q(want.identity)}`);
  }
  if (want?.flag !== undefined && want.flag !== r.flag) reject(`this receipt is about flag ${q(r.flag)}, not ${q(want.flag)}`);
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== undefined && !names.includes(want.environment.trim())) {
    reject(`this receipt is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  return r;
}

export function identityOf(b: Json): ReceiptIdentity {
  const ident = b["identity"];
  const id = get(ident, "identifier");
  if (!isObj(ident) || typeof id !== "string" || !id) reject("a receipt must name its identity");
  const i = ident as Json;
  if (Object.keys(i).some((k) => !["identifier", "traits", "key"].includes(k))) reject("unknown field in the receipt's identity");
  const has = (k: string): boolean => Object.prototype.hasOwnProperty.call(i, k);
  if (has("key") && !(typeof i["key"] === "string" && i["key"])) reject("a stated identity key must be a non-empty string");
  if (!textOk(id as string) || !textOk(has("key") ? (i["key"] as string) : "")) reject("the identity has characters a receipt can't evaluate");
  const traits = checkTraits(has("traits") ? i["traits"] : {});
  return { identifier: id as string, traits, ...(has("key") ? { key: i["key"] as string } : {}) };
}

const betas = new Map<string, Uint8Array | null>();

/** A pure function, so a blast radius checks each identity's proof once, not per snapshot. */
function betaOf(pk: string, pi: string, alpha: Uint8Array): Uint8Array | null {
  const k = `${pk}|${pi}|${encodeHex(alpha)}`;
  let beta = betas.get(k);
  if (beta === undefined) {
    if (betas.size >= 1 << 16) betas.clear();
    beta = vrfVerify(decodeHex(pk), decodeHex(pi), alpha);
    betas.set(k, beta);
  }
  return beta;
}

function listed(state: Json, flag: string, ident: string, envId: number, proofs: unknown, seq: number, problems: string[]): Json | null {
  const ev = state["eval"] as Json;
  const pk = get(ev, "index_key");
  const mine = or(get(get(state["flags"], flag), "identity_overrides"), {});
  const pi = isObj(proofs) && typeof pk === "string" ? get(proofs, pk) : undefined;
  const alpha = canonicalizeBytes(["flagtrail-identity-v1", envId, ident]);
  const beta = typeof pi === "string" && HEX.test(pi) && typeof pk === "string" && HEX.test(pk)
    ? betaOf(pk, pi, alpha) : null;
  if (beta === null) throw new Unsupported("no valid index proof for this identity, so an override can't be ruled out");
  const index = or(get(get(get(ev, "flags"), flag), "identities"), []);
  if (!isObj(mine) || !Array.isArray(index) || !index.every((t) => typeof t === "string")) {
    throw new Unsupported("a malformed identity index");
  }
  const tags = index as string[];
  const has = Object.prototype.hasOwnProperty.call(mine, ident);
  if (tags.includes(encodeHex(beta.subarray(0, 16)))) {
    if (!has) {
      problems.push(`snapshot ${seq} withholds this identity's override`);
      throw new Withheld();
    }
    if (!isObj(mine[ident])) throw new Unsupported("a malformed identity override");
    return mine[ident] as Json;
  }
  if (has) throw new Unsupported("an override shown for this identity isn't in the snapshot's index");
  return null;
}

export function served(e: Json, flag: string, ident: ReceiptIdentity, env: AttestationResult["environment"],
  proofs: unknown, problems: string[], read: Set<string>): FlagResult | null {
  const state = get(e["data"], "state");
  const seq = e["seq"] as number;
  try {
    if (!isObj(state) || !isObj(state["eval"]) || !isObj(get(get(state, "flags"), flag))) {
      throw new Unsupported("it does not disclose the flag's evaluation keys");
    }
    const settings = get(state, "settings");
    if (get(settings, "use_identity_overrides_in_local_eval") !== true) {
      problems.push(`snapshot ${seq} doesn't show Flagsmith including identity overrides in what flagtrail records, so an override can't be ruled out`);
    }
    const override = listed(state, flag, ident.identifier, env.id as number, proofs, seq, problems);
    if (override !== null) {
      if (or(override["variants"], null) !== null) throw new Unsupported("an identity override with variants");
      return { enabled: override["enabled"] === true, value: override["value"] ?? null, reason: "IDENTITY_OVERRIDE" };
    }
    let key: string;
    if (get(settings, "use_identity_composite_key_for_hashing") === true) {
      key = `${pyStrOf(get(state["eval"], "env_key"))}_${ident.identifier}`;
    } else if (ident.key !== undefined) {
      key = ident.key; // Flagsmith hashes by its internal identity id here
    } else {
      throw new Unsupported("Flagsmith hashes this environment's identities by internal id: state it as the identity key");
    }
    const { ctx, read: used } = buildContext(state, flag, env.name, { identifier: ident.identifier, key, traits: ident.traits });
    for (const t of used) read.add(t);
    return evaluate(ctx, flag);
  } catch (err) {
    if (err instanceof Withheld) return null;
    if (err instanceof Unsupported) {
      problems.push(`snapshot ${seq} can't be evaluated: ${err.message}`);
      return null;
    }
    throw err;
  }
}

/** Python's f"{v}" for the environment key (a string, or None when withheld). */
const pyStrOf = (v: unknown): string => (typeof v === "string" ? v : v === undefined || v === null ? "None" : canonicalize(v));

function verify(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions): ReceiptResult {
  if (b["format"] !== RECEIPT_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail receipt");
  const ident = identityOf(b);
  const { result: att, entries } = openAttestation(b["attestation"], keys, options, COUNTED);
  const env = att.environment;
  const problems = [...att.problems];
  const points: ServedPoint[] = [];
  const read = new Set<string>();
  let last = "";
  for (const { entry: e } of entries) {
    const d = e["data"];
    const did = get(d, "environment_id");
    if (e["kind"] !== SNAPSHOT_KIND || !isObj(d) || typeof did !== typeof env.id || did !== env.id) continue;
    const now = served(e as Json, att.flag, ident, env, b["index_proofs"], problems, read);
    if (canonicalize(now) !== last) {
      points.push({ seq: e["seq"] as number, at: e["at"] as string, served: now });
      last = canonicalize(now);
    }
  }
  return Object.freeze({
    origin: att.origin, signedSize: att.signedSize, identity: ident, flag: att.flag, environment: env,
    window: att.window, covers: att.covers, served: points, traitsUsed: [...read].sort(),
    traitsUnstated: [...read].filter((t) => !Object.prototype.hasOwnProperty.call(ident.traits, t)).sort(),
    complete: problems.length === 0, problems, entriesChecked: att.entriesChecked, alertsInPeriod: att.alertsInPeriod,
  });
}
