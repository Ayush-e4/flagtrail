/**
 * Attestations: one flag's complete served history over a window, proven
 * without revealing other flags, other environments or customer overrides.
 *
 * The bundle holds consecutive log entries, each with an inclusion proof against
 * one signed checkpoint, from the environment's last snapshot before the window
 * through the first entry after it. Snapshots of the environment disclose the
 * names of the flag's fields and every field in full, except override groups,
 * which may be withheld; other snapshots disclose only which environment they
 * are. Mirrors src/flagtrail/attest_verify.py.
 */

import { verifyInclusionBundle, INCLUSION_FORMAT, type VerifyOptions } from "./bundles.js";
import { canonicalize, type JsonValue } from "./canonical.js";
import type { Redaction } from "./disclose.js";
import { bind } from "./attest-bind.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";

export const ATTESTATION_FORMAT = "flagtrail-attestation-v1";
export const MAX_ATTESTED_ENTRIES = 5000;
export const SNAPSHOT_KIND = "flagsmith.snapshot";
const OVERRIDES = ["segment_overrides", "identity_overrides"];
const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/;

type Json = { readonly [key: string]: JsonValue };

export interface TimelinePoint {
  readonly seq: number;
  readonly at: string;
  /** False when the snapshot does not show the flag (deleted, or withheld). */
  readonly disclosed: boolean;
  /** The flag's disclosed fields. */
  readonly state?: Json;
  /** Override groups the attestation chose not to show. */
  readonly withheld?: readonly string[];
  /** Override groups shown only as a count (experiment proofs). */
  readonly counts?: Readonly<Record<string, number>>;
}

/** The question you asked. A bundle answering any other is refused. */
export interface AttestationExpectation {
  readonly flag?: string;
  /** Environment id, name, or "Project/Name". */
  readonly environment?: string;
  /** ISO 8601. */
  readonly from?: string;
  /** ISO 8601, or null for "until the end of the signed log". */
  readonly to?: string | null;
}

export interface AttestationResult {
  readonly origin: string;
  readonly flag: string;
  readonly signedSize: number;
  readonly environment: { readonly id: JsonValue; readonly name: JsonValue; readonly project: JsonValue };
  readonly covers: { readonly from: string; readonly to: string; readonly logEnd: boolean };
  readonly window: { readonly from: string; readonly to: string | null };
  /** True when nothing about this flag in the window could have been left out. */
  readonly complete: boolean;
  readonly problems: readonly string[];
  readonly timeline: readonly TimelinePoint[];
  readonly entriesChecked: number;
  /** Alerts recorded in the covered period. Their contents stay hidden. */
  readonly alertsInPeriod: number;
}

const reject = (message: string): never => fail("ATTESTATION_REJECTED", message);
const own = (o: Json, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const q = (s: unknown): string => JSON.stringify(s);
export { trailTime } from "./attest-bind.js";

/** Verify an attestation (object or JSON text). Returns the flag's timeline or throws ProofError. */
export function verifyAttestation(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & { readonly expect?: AttestationExpectation } = {},
): AttestationResult {
  const result = verify(asObject(bundle) as Json, keys, options, [], []);
  if (options.expect) bind(result, options.expect);
  return result;
}

/** The result plus every proven entry as disclosed. `counted` names override groups
 * shown only as a count (experiment proofs). Mirrors open_attestation in Python. */
export function openAttestation(bundle: unknown, keys: VerifierInput | readonly VerifierInput[],
                                options: VerifyOptions, counted: readonly string[]
): { result: AttestationResult; entries: ProvenEntry[] } {
  const entries: ProvenEntry[] = [];
  return { result: verify(asObject(bundle) as Json, keys, options, counted, entries), entries };
}

export interface ProvenEntry { readonly entry: Json; readonly redacted: readonly Redaction[] }

function readWindow(b: Json): { from: string; to: string | null } {
  const w = b["window"];
  const from = isObj(w) ? w["from"] : undefined;
  const to = isObj(w) && own(w, "to") ? w["to"] : undefined;
  const okFrom = typeof from === "string" && TIME.test(from);
  const okTo = to === null || (typeof to === "string" && TIME.test(to) && okFrom && to >= (from as string));
  if (!okFrom || !okTo) reject("an attestation needs a window: from (and to, or null), in the trail's time format");
  return { from: from as string, to: to as string | null };
}

function verify(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions,
                counted: readonly string[], opened: ProvenEntry[]): AttestationResult {
  if (b["format"] !== ATTESTATION_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail attestation");
  const { entries: items, flag, environment_id: envId } = b;
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_ATTESTED_ENTRIES) {
    reject(`an attestation holds 1 to ${MAX_ATTESTED_ENTRIES} entries`);
  }
  const okId = typeof envId === "string" || (typeof envId === "number" && Number.isSafeInteger(envId));
  if (typeof flag !== "string" || !okId) reject("malformed attestation header");
  const window = readWindow(b);
  const list = items as unknown[];
  const start = isObj(list[0]) ? list[0]["index"] : undefined;
  const timeline: TimelinePoint[] = [];
  const problems: string[] = [];
  const proven: Json[] = [];
  list.forEach((item, n) => {
    if (!isObj(item) || typeof start !== "number" || item["index"] !== start + n) {
      reject("entries must be consecutive, with nothing left out");
    }
    const it = item as Json;
    const r = verifyInclusionBundle({
      format: INCLUSION_FORMAT, origin: b["origin"], index: it["index"], tree_size: b["tree_size"],
      entry: it["entry"], proof: it["proof"], checkpoint: b["checkpoint"],
      disclosures: "disclosures" in it ? it["disclosures"] : [],
    }, keys, options);
    const e = r.entry;
    if (e["v"] !== 2) reject("attestations cover format v2 entries only");
    const prev = proven[proven.length - 1];
    if (prev && (e["at"] as string) < (prev["at"] as string)) {
      problems.push(`entry ${e["seq"] as number} is dated before the entry preceding it`);
    }
    proven.push(e);
    opened.push({ entry: e, redacted: r.redacted });
    const p = point(e, r.redacted, n, flag as string, envId as JsonValue, problems, counted);
    if (p && (timeline.length === 0 || stateOf(timeline[timeline.length - 1] as TimelinePoint) !== stateOf(p))) {
      timeline.push(p);
    }
  });
  const first = proven[0] as Json;
  const last = proven[proven.length - 1] as Json;
  const logEnd = last["seq"] === (b["tree_size"] as number) - 1;
  if ((first["at"] as string) > window.from) problems.push("the proof starts after the window does");
  if (window.to === null && !logEnd) problems.push("the proof stops before the end of the signed log");
  if (window.to !== null && (last["at"] as string) <= window.to && !logEnd) problems.push("the proof stops before the window ends");
  const data = first["data"] as Json;
  return Object.freeze({
    origin: b["origin"] as string, flag: flag as string, signedSize: b["tree_size"] as number,
    environment: { id: envId as JsonValue, name: data["environment"] ?? null, project: data["project"] ?? null },
    covers: { from: first["at"] as string, to: last["at"] as string, logEnd },
    window, complete: problems.length === 0, problems, timeline, entriesChecked: proven.length,
    alertsInPeriod: proven.filter((e) => e["kind"] === "flagtrail.alert").length,
  });
}

function stateOf(p: TimelinePoint): string {
  return canonicalize(Object.fromEntries(Object.entries(p).filter(([k]) => k !== "seq" && k !== "at")));
}

function point(e: Json, redacted: readonly Redaction[], n: number, flag: string, envId: JsonValue,
               problems: string[], counted: readonly string[]): TimelinePoint | null {
  const seq = e["seq"] as number;
  const at = e["at"] as string;
  const data = e["data"];
  if (e["kind"] !== SNAPSHOT_KIND || !isObj(data)) {
    if (n === 0) reject("an attestation must start at a snapshot");
    return null;
  }
  if (!own(data, "environment_id")) {
    if (n === 0) reject("the first snapshot does not disclose its environment");
    problems.push(`snapshot ${seq} does not disclose its environment`);
    return null;
  }
  const id = data["environment_id"];
  if (typeof id !== typeof envId || id !== envId) {
    if (n === 0) reject("the first snapshot is of another environment");
    return null;
  }
  if (n === 0 && !(own(data, "environment") && own(data, "project"))) {
    reject("the first snapshot does not disclose its environment's name and project");
  }
  const state = data["state"];
  const flags = isObj(state) && own(state, "flags") ? state["flags"] : undefined;
  const f = isObj(flags) && own(flags, flag) ? flags[flag] : undefined;
  const fields = data["fields"];
  const names = isObj(fields) && own(fields, flag) ? fields[flag] : undefined;
  if (!isObj(f) || !Array.isArray(names) || !names.every((k) => typeof k === "string")) {
    problems.push(`snapshot ${seq} does not disclose ${q(flag)} and its fields: it was deleted, or whoever made `
      + "this attestation withheld it");
    return { seq, at, disclosed: false };
  }
  const withheld: string[] = [];
  for (const k of names as string[]) {
    if (own(f, k)) continue;
    if (OVERRIDES.includes(k)) withheld.push(k);
    else problems.push(`snapshot ${seq} withholds ${q(flag)}'s ${q(k)}`);
  }
  if (Object.keys(f).some((k) => !(names as string[]).includes(k))) {
    problems.push(`snapshot ${seq} shows ${q(flag)} fields its field list doesn't name`);
  }
  const counts: Record<string, number> = {};
  for (const k of counted) if (isObj(f[k])) counts[k] = Object.keys(f[k] as Json).length;
  for (const r of redacted) {
    const p = r.path;
    const k = p[3];
    const mine = p.length > 3 && p[0] === "state" && p[1] === "flags" && p[2] === flag && typeof k === "string";
    if (mine && p.length === 4 && own(counts, k as string)) counts[k as string] = (counts[k as string] ?? 0) + r.hidden;
    else if (mine && own(f, k as string)) problems.push(`snapshot ${seq} withholds part of ${q(flag)}'s ${q(k)}`);
  }
  const shown: Json = Object.fromEntries(Object.entries(f).filter(([k]) => !own(counts, k)));
  const pt = { seq, at, disclosed: true, state: shown, withheld: withheld.sort() };
  return counted.length ? { ...pt, counts } : pt;
}
