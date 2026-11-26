/**
 * Attestations: one flag's complete served history over a window, proven
 * without revealing other flags, other environments or customer overrides.
 *
 * The bundle holds consecutive log entries, each with an inclusion proof against
 * one signed checkpoint, from the environment's last snapshot before the window
 * through the first entry after it. Snapshots of the environment disclose the
 * flag; other snapshots disclose only which environment they are. Mirrors
 * verify_attestation in src/flagtrail/attest.py.
 */

import { verifyInclusionBundle, INCLUSION_FORMAT, type VerifyOptions } from "./bundles.js";
import { canonicalize, type JsonValue } from "./canonical.js";
import type { Redaction } from "./disclose.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";

export const ATTESTATION_FORMAT = "flagtrail-attestation-v1";
export const MAX_ATTESTED_ENTRIES = 5000;
export const SNAPSHOT_KIND = "flagsmith.snapshot";
const FIELDS = ["enabled", "value", "type", "variants", "segment_overrides", "identity_overrides"] as const;

type Json = { readonly [key: string]: JsonValue };

export interface TimelinePoint {
  readonly seq: number;
  readonly at: string;
  /** False when the snapshot does not show the flag (deleted, or withheld). */
  readonly disclosed: boolean;
  readonly [field: string]: JsonValue;
}

export interface AttestationResult {
  readonly origin: string;
  readonly flag: string;
  readonly signedSize: number;
  readonly environment: { readonly id: JsonValue; readonly name: JsonValue; readonly project: JsonValue };
  readonly covers: { readonly from: string; readonly to: string; readonly logEnd: boolean };
  /** True when nothing about this flag in the covered period could have been left out. */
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

/** Verify an attestation (object or JSON text). Returns the flag's timeline or throws ProofError. */
export function verifyAttestation(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions = {},
): AttestationResult {
  const b = asObject(bundle);
  if (b["format"] !== ATTESTATION_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail attestation");
  const { entries: items, flag, environment_id: envId } = b;
  const window = "window" in b ? b["window"] : {};
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_ATTESTED_ENTRIES) {
    reject(`an attestation holds 1 to ${MAX_ATTESTED_ENTRIES} entries`);
  }
  const okId = typeof envId === "string" || (typeof envId === "number" && Number.isSafeInteger(envId));
  const okWindow = isObj(window) && ["from", "to"].every((k) => window[k] === undefined || window[k] === null
    || typeof window[k] === "string");
  if (typeof flag !== "string" || !okId || !okWindow) reject("malformed attestation header");
  const list = items as unknown[];
  const win = window as Json;
  const start = isObj(list[0]) ? list[0]["index"] : undefined;
  const timeline: TimelinePoint[] = [];
  const problems: string[] = [];
  const proven: { entry: Json; redacted: readonly Redaction[] }[] = [];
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
    if (prev && (e["at"] as string) < (prev.entry["at"] as string)) {
      problems.push(`entry ${e["seq"] as number} is dated before the entry preceding it`);
    }
    proven.push({ entry: e, redacted: r.redacted });
    const p = point(e, r.redacted, n, flag as string, envId as JsonValue, problems);
    if (p && (timeline.length === 0 || stateOf(timeline[timeline.length - 1] as TimelinePoint) !== stateOf(p))) {
      timeline.push(p);
    }
  });
  const first = (proven[0] as { entry: Json }).entry;
  const last = (proven[proven.length - 1] as { entry: Json }).entry;
  const logEnd = last["seq"] === (b["tree_size"] as number) - 1;
  if (typeof win["from"] === "string" && (first["at"] as string) > win["from"]) problems.push("the proof starts after the window does");
  if (typeof win["to"] === "string" && (last["at"] as string) <= win["to"] && !logEnd) {
    problems.push("the proof stops before the window ends");
  }
  const data = first["data"] as Json;
  return Object.freeze({
    origin: b["origin"] as string, flag: flag as string, signedSize: b["tree_size"] as number,
    environment: { id: envId as JsonValue, name: data["environment"] ?? null, project: data["project"] ?? null },
    covers: { from: first["at"] as string, to: last["at"] as string, logEnd },
    complete: problems.length === 0, problems, timeline, entriesChecked: proven.length,
    alertsInPeriod: proven.filter((p) => p.entry["kind"] === "flagtrail.alert").length,
  });
}

function stateOf(p: TimelinePoint): string {
  return canonicalize(Object.fromEntries(Object.entries(p).filter(([k]) => k !== "seq" && k !== "at")));
}

function point(e: Json, redacted: readonly Redaction[], n: number, flag: string, envId: JsonValue,
               problems: string[]): TimelinePoint | null {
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
  const state = data["state"];
  const flags = isObj(state) && own(state, "flags") ? state["flags"] : undefined;
  const f = isObj(flags) && own(flags, flag) ? flags[flag] : undefined;
  if (!isObj(f)) {
    problems.push(`snapshot ${seq} does not disclose ${JSON.stringify(flag)}: it was deleted, or whoever made this `
      + "attestation withheld it");
    return { seq, at, disclosed: false };
  }
  if (!own(f, "enabled") || !own(f, "value")) problems.push(`snapshot ${seq} withholds ${JSON.stringify(flag)}'s enabled state or value`);
  const where = ["state", "flags", flag];
  const hidden = redacted
    .filter((r) => r.path.length === 3 && r.path.every((x, i) => x === where[i]))
    .reduce((sum, r) => sum + r.hidden, 0);
  const shown = Object.fromEntries(FIELDS.filter((k) => own(f, k)).map((k) => [k, f[k] as JsonValue]));
  return { seq, at, disclosed: true, ...shown, withheld_fields: hidden };
}
