/**
 * Experiment proofs: was a Flagsmith experiment run the way it was planned?
 *
 * From signed entries alone: the plan (hypothesis, metrics and the direction each
 * should move) was seen before the start; it did not change once started; what
 * users were served (the flag, its split and overrides, the rollout segment) did
 * not change while it ran; and how many users were placed by hand (only the
 * number, never who). Built on an attestation of the experiment's flag, so no
 * entry in the period can be left out. Mirrors src/flagtrail/experiment_verify.py.
 */

import { openAttestation, SNAPSHOT_KIND, type AttestationResult, type TimelinePoint } from "./attest.js";
import type { VerifyOptions } from "./bundles.js";
import { canonicalize, type JsonValue } from "./canonical.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";

export const EXPERIMENT_FORMAT = "flagtrail-experiment-v1";
const COUNTED = ["identity_overrides"];
const PLAN = ["flag", "hypothesis", "metrics"];
const LOCAL_EVAL = "use_identity_overrides_in_local_eval";

type Json = { readonly [key: string]: JsonValue };

export interface ExperimentEvent { readonly seq: number; readonly at: string; readonly what: string; readonly deviation: boolean }

export interface ExperimentExpectation {
  /** Experiment id or name. */
  readonly experiment?: string;
  /** Environment id, name, or "Project/Name". */
  readonly environment?: string;
}

export interface Served { readonly flag: JsonValue; readonly rollout: string | null; readonly hand_placed: number }

export interface ExperimentResult {
  readonly origin: string;
  readonly signedSize: number;
  readonly experiment: { readonly id: string; readonly name: JsonValue; readonly flag: string };
  readonly environment: AttestationResult["environment"];
  readonly window: AttestationResult["window"];
  readonly covers: AttestationResult["covers"];
  readonly registered: { readonly seq: number; readonly at: string; readonly status: JsonValue };
  /** The trail saw the plan before the experiment started. */
  readonly preRegistered: boolean;
  readonly started: string | null;
  readonly ended: string | null;
  readonly plan: Json | null;
  readonly servedAtStart: Served | null;
  readonly served: Served | null;
  readonly events: readonly ExperimentEvent[];
  readonly deviations: readonly string[];
  readonly complete: boolean;
  readonly problems: readonly string[];
  /** Pre-registered, started, complete, and nothing changed that shouldn't have. */
  readonly clean: boolean;
  readonly entriesChecked: number;
  readonly alertsInPeriod: number;
}

const reject = (message: string): never => fail("EXPERIMENT_REJECTED", message);
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const own = (o: Json, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const get = (o: unknown, k: string): JsonValue | undefined => (isObj(o) && own(o, k) ? o[k] : undefined);
const eq = (a: unknown, b: unknown): boolean => canonicalize(a ?? null) === canonicalize(b ?? null);
const s = (v: unknown): string => (typeof v === "string" ? v : canonicalize(v ?? null));
const q = (v: unknown): string => JSON.stringify(v ?? null);

/** Verify an experiment proof (object or JSON text). Returns the verdict or throws ProofError. */
export function verifyExperiment(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & { readonly expect?: ExperimentExpectation } = {},
): ExperimentResult {
  const r = verify(asObject(bundle) as Json, keys, options);
  const want = options.expect;
  if (want?.experiment !== undefined && ![r.experiment.id, r.experiment.name].includes(want.experiment.trim())) {
    reject(`this proof is about experiment ${r.experiment.id} (${q(r.experiment.name)}), not ${want.experiment}`);
  }
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== undefined && !names.includes(want.environment.trim())) {
    reject(`this proof is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  return r;
}

function short(v: unknown): string {
  const text = Array.from(canonicalize(v ?? null));
  return text.length <= 60 ? text.join("") : `${text.slice(0, 57).join("")}...`;
}

function walk(a: unknown, b: unknown, path: string, out: string[]): void {
  if (isObj(a) && isObj(b)) {
    for (const key of [...new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      const sub = path ? `${path}.${key}` : key;
      if (!own(a, key)) out.push(`${sub} added (${short(b[key])})`);
      else if (!own(b, key)) out.push(`${sub} removed (was ${short(a[key])})`);
      else walk(a[key], b[key], sub, out);
    }
  } else if (!eq(a, b)) {
    out.push(`${path || "everything"}: ${short(a)} → ${short(b)}`);
  }
}

function changes(before: unknown, after: unknown): string {
  const out: string[] = [];
  walk(before, after, "", out);
  return out.join("; ");
}

function verify(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions): ExperimentResult {
  if (b["format"] !== EXPERIMENT_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail experiment proof");
  const xid = b["experiment_id"];
  if (typeof xid !== "string" || !/^[0-9]+$/.test(xid)) reject("malformed experiment id");
  const id = xid as string;
  const { result: att, entries } = openAttestation(b["attestation"], keys, options, COUNTED);
  const flag = att.flag;
  const envId = att.environment.id;
  const problems = [...att.problems];
  const deviations: string[] = [];
  const events: ExperimentEvent[] = [];
  const points = new Map<number, TimelinePoint>(att.timeline.map((p) => [p.seq, p]));
  const seg = `experiment-${id}-rollout`;
  let first: ExperimentResult["registered"] | null = null;
  let plan: Json | null = null;
  let served: Served | null = null;
  let atStart: Served | null = null;
  let status: JsonValue | undefined;
  let started: string | null = null;
  let ended: string | null = null;
  let name: JsonValue = null;
  let point: TimelinePoint | undefined;
  let blind: number | null = null; // a snapshot that can't show users placed by hand
  for (const { entry: e, redacted } of entries) {
    point = points.get(e["seq"] as number) ?? point;
    const d = e["data"];
    const did = get(d, "environment_id");
    if (e["kind"] !== SNAPSHOT_KIND || !isObj(d) || typeof did !== typeof envId || did !== envId) continue;
    const seq = e["seq"] as number;
    const at = e["at"] as string;
    const state = get(d, "state");
    if (blind === null && get(get(state, "settings"), LOCAL_EVAL) !== true) blind = seq;
    const x = get(get(state, "experiments"), id);
    const rollout = get(get(state, "segments"), seg);
    for (const r of redacted) {
      const p = r.path;
      if (p.length >= 3 && p[0] === "state" && ((p[1] === "experiments" && p[2] === id) || (p[1] === "segments" && p[2] === seg))) {
        problems.push(`snapshot ${seq} withholds part of ${p[1]}.${p[2]}`);
      }
    }
    if (!isObj(x)) {
      if (first !== null && ended === null) {
        deviations.push(`snapshot ${seq}: the experiment is missing (deleted, or whoever made this proof withheld it)`);
      }
      continue;
    }
    name = get(x, "name") ?? null;
    if (first === null) {
      first = { seq, at, status: get(x, "status") ?? null };
      events.push({ seq, at, what: `registered (${s(get(x, "status"))})`, deviation: false });
    }
    const now: Json = Object.fromEntries(PLAN.map((k) => [k, get(x, k) ?? null]));
    if (plan !== null && !eq(now, plan)) {
      const what = `plan changed: ${changes(plan, now)}`;
      if (started !== null) deviations.push(`snapshot ${seq}: ${what}, after the experiment started`);
      events.push({ seq, at, what, deviation: started !== null });
    }
    plan = now;
    if (!eq(get(x, "status"), status)) {
      if (status !== undefined && status !== null) events.push({ seq, at, what: `status: ${s(get(x, "status"))}`, deviation: false });
      status = get(x, "status") ?? null;
      if (status === "running" && started === null) started = at;
      if (status === "completed" && ended === null) ended = at;
    }
    const live: Served = {
      flag: point && point.disclosed ? (point.state as JsonValue) : null,
      rollout: rollout !== undefined && rollout !== null ? canonicalize(rollout) : null,
      hand_placed: point?.counts?.["identity_overrides"] ?? 0,
    };
    if (atStart === null && started !== null) {
      atStart = live; // the start sets the baseline: Flagsmith enables the rollout then
    } else if (started !== null && (ended === null || ended === at) && !eq(live, served)) {
      const what = `served changed while ${s(status)}: ${changes(served, live)}`;
      deviations.push(`snapshot ${seq}: ${what}`);
      events.push({ seq, at, what, deviation: true });
    }
    served = live;
  }
  if (first === null) reject(`no snapshot in this proof shows experiment ${id}`);
  const tested = plan ? plan["flag"] : null;
  if (tested !== null && tested !== undefined && tested !== flag) {
    reject(`experiment ${id} tests ${q(tested)}, but this proof attests ${q(flag)}`);
  }
  if (blind !== null) {
    problems.push(`snapshot ${blind} doesn't show Flagsmith including identity overrides in what flagtrail records, so users placed by hand can't be counted`);
  }
  if (ended === null && att.window.to !== null) problems.push("the proof stops before the experiment ended");
  const reg = first as ExperimentResult["registered"];
  const pre = reg.status === "created";
  return Object.freeze({
    origin: att.origin, signedSize: att.signedSize, experiment: { id, name, flag },
    environment: att.environment, window: att.window, covers: att.covers, registered: reg,
    preRegistered: pre, started, ended, plan, servedAtStart: atStart, served, events, deviations,
    complete: problems.length === 0, problems,
    clean: problems.length === 0 && pre && started !== null && deviations.length === 0,
    entriesChecked: att.entriesChecked, alertsInPeriod: att.alertsInPeriod,
  });
}
