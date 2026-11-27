/**
 * Blast radius: what a stated population was served for one flag over a window,
 * and for how long, from signed entries alone.
 *
 * A receipt for many identities at once: one attestation of the flag, opened as a
 * receipt opens it, and a VRF proof per identity, so no identity's own override
 * can be withheld. Each identity is evaluated at each snapshot as Flagsmith does
 * (receipt.ts). The answer is counts. Mirrors src/flagtrail/blast_verify.py;
 * tests/vectors/blast.json holds both to the same answers.
 */

import { bind } from "./attest-bind.js";
import { openAttestation, SNAPSHOT_KIND, type AttestationResult } from "./attest.js";
import type { VerifyOptions } from "./bundles.js";
import { canonicalize, type JsonValue } from "./canonical.js";
import { FlagtrailError, ProofError } from "./errors.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";
import { isObj, q } from "./receipt-eval.js";
import { identityOf, served, type Json, type ReceiptIdentity } from "./receipt.js";

export const BLAST_FORMAT = "flagtrail-blast-v1";
export const MAX_BLAST_IDENTITIES = 2000;
const MAX_PROBLEMS = 50;
const COUNTED = ["identity_overrides"];

export interface BlastExpectation { readonly flag?: string; readonly environment?: string; readonly from?: string; readonly to?: string | null }
export interface BlastCount { readonly enabled: JsonValue; readonly value: JsonValue; readonly identities: number }
export interface BlastOutcome extends BlastCount { readonly longest_us: number; readonly identity_us: number; readonly first_at: string }
export interface BlastPeriod { readonly from: string; readonly to: string; readonly us: number; readonly served: readonly BlastCount[]; readonly unevaluated: number }

export interface BlastResult {
  readonly origin: string;
  readonly signedSize: number;
  readonly flag: string;
  readonly environment: AttestationResult["environment"];
  readonly window: AttestationResult["window"];
  readonly covers: AttestationResult["covers"];
  /** Who stated the population (it isn't in the trail), and how many identities. */
  readonly population: { readonly source: string; readonly identities: number };
  /** Per outcome: how many got it, the longest anyone did, and identity-time in all (µs). */
  readonly outcomes: readonly BlastOutcome[];
  readonly periods: readonly BlastPeriod[];
  /** Identities served more than one outcome in the window. */
  readonly changed: number;
  /** Identities that couldn't be evaluated at some snapshot. */
  readonly unevaluated: number;
  readonly traitsUsed: readonly string[];
  readonly traitsUnstated: readonly string[];
  readonly complete: boolean;
  readonly problems: readonly string[];
  readonly entriesChecked: number;
  readonly alertsInPeriod: number;
}

const own = (o: Json, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const reject = (message: string): never => fail("BLAST_REJECTED", message);
const TIME = /^(\d{4})-(\d{1,2})-(\d{1,2})T(\d{1,2}):(\d{1,2}):(\d{1,2})\.(\d{1,6})Z$/;

/** A trail time as microseconds since the epoch, exactly (as Python's strptime reads it). */
export function microseconds(at: string): bigint {
  const m = TIME.exec(at);
  if (m === null) throw new TypeError(`not a trail time: ${q(at)}`);
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h, mi, s, 0);
  if (y < 1 || t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d
    || t.getUTCHours() !== h || t.getUTCMinutes() !== mi || t.getUTCSeconds() !== s) {
    throw new TypeError(`not a valid time: ${q(at)}`);
  }
  return BigInt(t.getTime() / 1000) * 1_000_000n + BigInt((m[7] as string).padEnd(6, "0"));
}

/** Verify a blast radius (object or JSON text). Returns the counts or throws ProofError. */
export function verifyBlast(bundle: unknown, keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & { readonly expect?: BlastExpectation } = {}): BlastResult {
  let r: BlastResult;
  try {
    r = verify(asObject(bundle) as Json, keys, options);
  } catch (err) {
    if (err instanceof FlagtrailError) throw err;
    throw new ProofError("BLAST_REJECTED", `malformed blast radius: ${String(err)}`, { cause: err });
  }
  try {
    if (options.expect) bind(r as unknown as AttestationResult, options.expect);
  } catch (err) {  // the same words, under this format's code
    if (err instanceof ProofError && err.code === "ATTESTATION_REJECTED") reject(err.message);
    throw err;
  }
  return r;
}

function people(b: Json): { source: string; people: ReceiptIdentity[] } {
  const pop = b["population"];
  const list = isObj(pop) && own(pop, "identities") ? pop["identities"] : undefined;
  const source = isObj(pop) && own(pop, "source") ? pop["source"] : undefined;
  if (typeof source !== "string" || !Array.isArray(list) || list.length < 1 || list.length > MAX_BLAST_IDENTITIES) {
    reject(`a blast radius states a source and 1 to ${MAX_BLAST_IDENTITIES} identities`);
  }
  const out = (list as JsonValue[]).map((p) => identityOf({ identity: p }));
  if (new Set(out.map((p) => p.identifier)).size !== out.length) reject("an identity is listed twice");
  return { source: source as string, people: out };
}

function verify(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions): BlastResult {
  if (b["format"] !== BLAST_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail blast radius");
  if (!own(b, "population")) throw new TypeError("no population");
  const { source, people: who } = people(b);
  const proofs = own(b, "index_proofs") ? b["index_proofs"] : undefined;
  if (!isObj(proofs)) reject("a blast radius needs index proofs");
  const { result: att, entries } = openAttestation(b["attestation"], keys, options, COUNTED);
  const { flag, environment: env, window } = att;
  const snaps = entries.map((p) => p.entry).filter((e) => {
    const d = e["data"];
    const did = isObj(d) && own(d, "environment_id") ? d["environment_id"] : undefined;
    return e["kind"] === SNAPSHOT_KIND && isObj(d) && typeof did === typeof env.id && did === env.id;
  });
  const end = window.to !== null ? window.to : att.covers.to;
  const spans: [number, string, string][] = [];
  snaps.forEach((e, i) => {
    const at = e["at"] as string;
    const nxt = i + 1 < snaps.length ? ((snaps[i + 1] as Json)["at"] as string) : null;
    if (at > end || (nxt !== null && nxt <= window.from)) return;
    const lo = at > window.from ? at : window.from;
    const hi = nxt !== null ? (nxt < end ? nxt : end) : end;
    spans.push([i, lo, hi > lo ? hi : lo]);
  });
  const problems = [...att.problems];
  const found: string[] = [];
  const read = new Set<string>();
  const rows: (string | null)[][] = [];
  for (const p of who) {
    const mine: string[] = [];
    const pi = own(proofs as Json, p.identifier) ? (proofs as Json)[p.identifier] : undefined;
    const got = spans.map(([i]) => served(snaps[i] as Json, flag, p, env, pi, mine, read));
    rows.push(got.map((g) => (g === null ? null : canonicalize({ enabled: g.enabled, value: g.value }))));
    const name = `identity ${q(p.identifier)}`;
    found.push(...mine.map((m) => m.split("this identity").join(name)));
  }
  const unique = [...new Set(found)];
  problems.push(...unique.slice(0, MAX_PROBLEMS));
  if (unique.length > MAX_PROBLEMS) problems.push(`and ${unique.length - MAX_PROBLEMS} more problems like these`);
  const traitsUsed = [...read].sort();
  return Object.freeze({
    origin: att.origin, signedSize: att.signedSize, flag, environment: env, window,
    population: { source, identities: who.length }, ...tally(rows, spans), traitsUsed,
    traitsUnstated: traitsUsed.filter((t) => who.some((p) => !Object.prototype.hasOwnProperty.call(p.traits, t))),
    complete: problems.length === 0, problems, entriesChecked: att.entriesChecked,
    alertsInPeriod: att.alertsInPeriod, covers: att.covers,
  });
}

interface Stat { identities: number; longest: bigint; total: bigint; first_at: string }

function tally(rows: (string | null)[][], spans: [number, string, string][]):
  Pick<BlastResult, "outcomes" | "periods" | "changed" | "unevaluated"> {
  const lengths = spans.map(([, lo, hi]) => microseconds(hi) - microseconds(lo));
  const periods = spans.map(([, lo, hi], n) => {
    const counts = new Map<string, number>();
    for (const row of rows) {
      const k = row[n];
      if (k !== null && k !== undefined) counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    return {
      from: lo, to: hi, us: Number(lengths[n]),
      served: [...counts.keys()].sort().map((k) => outcome(k, { identities: counts.get(k) as number })),
      unevaluated: rows.filter((row) => row[n] === null).length,
    };
  });
  const stats = new Map<string, Stat>();
  for (const row of rows) {
    const mine = new Map<string, bigint>();
    row.forEach((k, n) => {
      if (k === null) return;
      mine.set(k, (mine.get(k) ?? 0n) + (lengths[n] as bigint));
      const start = (spans[n] as [number, string, string])[1];
      const s = stats.get(k) ?? { identities: 0, longest: 0n, total: 0n, first_at: start };
      if (start < s.first_at) s.first_at = start;
      stats.set(k, s);
    });
    for (const [k, us] of mine) {
      const s = stats.get(k) as Stat;
      s.identities += 1;
      if (us > s.longest) s.longest = us;
      s.total += us;
    }
  }
  return {
    outcomes: [...stats.keys()].sort().map((k) => {
      const s = stats.get(k) as Stat;
      return outcome(k, { identities: s.identities, longest_us: Number(s.longest), identity_us: Number(s.total), first_at: s.first_at });
    }) as unknown as BlastOutcome[],
    periods,
    changed: rows.filter((row) => new Set(row.filter((k) => k !== null)).size > 1).length,
    unevaluated: rows.filter((row) => row.some((k) => k === null)).length,
  };
}

function outcome<T extends object>(key: string, extra: T): { enabled: JsonValue; value: JsonValue } & T {
  const s = JSON.parse(key) as Json;
  return { enabled: s["enabled"] as JsonValue, value: s["value"] as JsonValue, ...extra };
}
