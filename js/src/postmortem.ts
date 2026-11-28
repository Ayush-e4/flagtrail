/**
 * Postmortems: what happened to one environment over a window, every claim proven.
 *
 * The bundle holds consecutive log entries, each with an inclusion proof against
 * one signed checkpoint, from the environment's last snapshot at or before the
 * window until 120 seconds after it. Every statement in the result is derived
 * here from what those entries disclose; anything concerning the environment
 * that was withheld makes the result incomplete. Mirrors
 * src/flagtrail/postmortem_verify.py; tests/vectors/postmortem.json holds both
 * to the same answers.
 */

import { trailTime } from "./attest-bind.js";
import { INCLUSION_FORMAT, type VerifyOptions, verifyInclusionBundle } from "./bundles.js";
import type { JsonValue } from "./canonical.js";
import { FlagtrailError, ProofError } from "./errors.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";
import { type ExplainedChange, explain } from "./postmortem-explain.js";
import { build, type Built, EXPLAINED, get, isObj, type Json, type Opened, own, REPORTS, SNAPSHOT } from "./postmortem-report.js";
import { alertConcerns, check, reportScope, same, settle, SETTLE_SECONDS, TIME } from "./postmortem-rules.js";

export { SETTLE_SECONDS } from "./postmortem-rules.js";

export type { PostmortemAlert, PostmortemChange, PostmortemReport, PostmortemSummary } from "./postmortem-report.js";

export const POSTMORTEM_FORMAT = "flagtrail-postmortem-v1";
export const MAX_POSTMORTEM_ENTRIES = 5000;

export interface PostmortemExpectation {
  /** Environment id, name, or "Project/Name". */
  readonly environment?: string;
  /** ISO 8601. */
  readonly from?: string;
  /** ISO 8601, or null for "until the end of the signed log". */
  readonly to?: string | null;
}

export interface PostmortemResult extends Omit<Built, "changes" | "summary"> {
  readonly changes: readonly ExplainedChange[];
  /** `explained`: how many changes someone explained afterwards. */
  readonly summary: Built["summary"] & { readonly explained: number };
  readonly origin: string;
  readonly signedSize: number;
  readonly environment: { readonly id: JsonValue; readonly name: JsonValue; readonly project: JsonValue };
  readonly window: { readonly from: string; readonly to: string | null };
  readonly covers: { readonly from: string; readonly to: string; readonly logEnd: boolean };
  /** True when nothing about the environment in the window could have been left out. */
  readonly complete: boolean;
  readonly problems: readonly string[];
  readonly entriesChecked: number;
}

const reject = (message: string): never => fail("POSTMORTEM_REJECTED", message);

/** Verify a postmortem (object or JSON text). Returns the proven postmortem or throws ProofError. */
export function verifyPostmortem(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & {
    readonly expect?: PostmortemExpectation;
    /** Receives [seq, time, kind] of every proven entry (compliance reports). */
    readonly timeline?: [number, string, string][];
  } = {},
): PostmortemResult {
  let r: PostmortemResult;
  try {
    r = verify(asObject(bundle) as Json, keys, options);
  } catch (err) {
    if (err instanceof FlagtrailError) throw err;
    throw new ProofError("POSTMORTEM_REJECTED", `malformed postmortem: ${String(err)}`, { cause: err });
  }
  const want = options.expect;
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== undefined && !names.includes(want.environment.trim())) {
    reject(`this postmortem is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  for (const key of ["from", "to"] as const) {
    if (want?.[key] === undefined) continue;
    const asked = want[key] ? trailTime(want[key] as string) : null;
    if (asked !== r.window[key]) reject(`this postmortem covers ${key} ${String(r.window[key])}, not ${String(asked)}`);
  }
  return r;
}

function readWindow(b: Json): { from: string; to: string | null } {
  const w = b["window"];
  const from = get(w, "from");
  const to = isObj(w) && own(w, "to") ? w["to"] : undefined;
  const okFrom = typeof from === "string" && TIME.test(from);
  const okTo = to === null || (typeof to === "string" && TIME.test(to) && okFrom && to >= (from as string));
  if (!isObj(w) || !okFrom || !okTo) {
    reject("an attestation needs a window: from (and to, or null), in the trail's time format");
  }
  return { from: from as string, to: to as string | null };
}

function open(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions): Opened[] {
  const items = b["entries"];
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_POSTMORTEM_ENTRIES) {
    reject(`a postmortem holds 1 to ${MAX_POSTMORTEM_ENTRIES} entries`);
  }
  const list = items as JsonValue[];
  const start = get(list[0], "index");
  return list.map((item, n) => {
    if (!isObj(item) || !isObj(list[0]) || typeof start !== "number" || !same(item["index"], start + n)) {
      reject("entries must be consecutive, with nothing left out");
    }
    const it = item as Json;
    const r = verifyInclusionBundle({
      format: INCLUSION_FORMAT, origin: b["origin"], index: it["index"], tree_size: b["tree_size"],
      entry: it["entry"], proof: it["proof"], checkpoint: b["checkpoint"],
      disclosures: own(it, "disclosures") ? it["disclosures"] : [],
    }, keys, options);
    if (r.entry["v"] !== 2) reject("postmortems cover format v2 entries only");
    return { entry: r.entry, redacted: r.redacted };
  });
}

function verify(b: Json, keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & { readonly timeline?: [number, string, string][] }): PostmortemResult {
  if (b["format"] !== POSTMORTEM_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail postmortem");
  const envId = b["environment_id"];
  if (!(typeof envId === "string" || (typeof envId === "number" && Number.isSafeInteger(envId)))) {
    reject("malformed postmortem header");
  }
  const window = readWindow(b);
  const entries = open(b, keys, options);
  options.timeline?.push(...entries.map(({ entry: e }): [number, string, string] =>
    [e["seq"] as number, e["at"] as string, e["kind"] as string]));
  const head = (entries[0] as Opened).entry;
  const d0 = head["data"];
  if (head["kind"] !== SNAPSHOT || !isObj(d0) || !same(get(d0, "environment_id"), envId)) {
    reject("a postmortem must start at a snapshot of its environment");
  }
  if (!(own(d0 as Json, "environment") && own(d0 as Json, "project"))) {
    reject("the first snapshot does not disclose its environment's name and project");
  }
  const project = (d0 as Json)["project"] as JsonValue;
  const tail = (entries[entries.length - 1] as Opened).entry;
  const first = head["seq"] as number;
  const last = tail["seq"] as number;
  const problems: string[] = [];
  const mine = new Set<number>();
  for (const { entry: e } of entries) {
    const d = isObj(e["data"]) ? e["data"] : {};
    const seq = e["seq"] as number;
    if (e["kind"] === SNAPSHOT) {
      if (!own(d, "environment_id")) problems.push(`snapshot ${seq} does not disclose its environment`);
      else if (same(d["environment_id"], envId)) mine.add(seq);
    } else if (REPORTS.includes(e["kind"] as string) || e["kind"] === EXPLAINED) {
      if (!own(d, "environment_id")) problems.push(`entry ${seq} does not disclose which environment it is about`);
      else if (e["kind"] === EXPLAINED ? same(d["environment_id"], envId)
        : reportScope(d, envId as JsonValue, project) !== null) mine.add(seq);
    }
  }
  const concerns = (d: JsonValue): boolean => alertConcerns(d, envId as JsonValue, mine, first, last);
  entries.forEach((o, n) => {
    if (n && (o.entry["at"] as string) < ((entries[n - 1] as Opened).entry["at"] as string)) {
      problems.push(`entry ${o.entry["seq"] as number} is dated before the entry preceding it`);
    }
    check(o, mine, concerns, problems);
  });
  const logEnd = last === (b["tree_size"] as number) - 1;
  const need = window.to !== null ? settle(window.to) : null;
  if ((head["at"] as string) > window.from) problems.push("the proof starts after the window does");
  if (need === null && !logEnd) problems.push("the proof stops before the end of the signed log");
  if (need !== null && (tail["at"] as string) <= need && !logEnd) {
    problems.push(`the proof stops before the window ends and ${SETTLE_SECONDS} seconds pass `
      + "(alerts about the window arrive in that time)");
  }
  const built = build(entries, (d) => reportScope(d, envId as JsonValue, project), window, need, mine, concerns, problems);
  const out = explain(b, keys, options, entries, built, envId as JsonValue, problems); // said after the fact
  return Object.freeze({
    origin: b["origin"] as string, signedSize: b["tree_size"] as number,
    environment: { id: envId as JsonValue, name: (d0 as Json)["environment"] as JsonValue, project },
    window, covers: { from: head["at"] as string, to: tail["at"] as string, logEnd },
    ...out, complete: problems.length === 0, problems, entriesChecked: entries.length,
  });
}
