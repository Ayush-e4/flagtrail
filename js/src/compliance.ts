/**
 * Change-management reports (SOC 2 CC8.1, ISO/IEC 27001:2022 A.8.32): every change
 * to one environment over an audit period, checked offline.
 *
 * A report is consecutive postmortems ("parts"), each checked as one. Beyond that
 * the parts must be for one environment of one log and join up: the first window
 * starts when the period does, each starts where the one before ended, the last
 * ends when the period does, and the entries they prove leave no gap in the log.
 * From the parts alone this derives every change, report and alert in the period
 * (each once), the stretches the trail recorded nothing (monitoring gaps), and
 * the controls. Mirrors src/flagtrail/compliance_verify.py;
 * tests/vectors/compliance.json holds both to the same answers.
 */

import { trailTime } from "./attest-bind.js";
import { microseconds } from "./blast.js";
import type { VerifyOptions } from "./bundles.js";
import { canonicalize, canonicalizeBytes, type JsonValue } from "./canonical.js";
import {
  assess, type Assessed, type ComplianceGap,
} from "./compliance-controls.js";
import { FlagtrailError, ProofError } from "./errors.js";
import { asObject, fail } from "./fields.js";
import type { VerifierInput } from "./note.js";
import { type PostmortemAlert, type PostmortemChange, type PostmortemReport, type PostmortemResult, verifyPostmortem } from "./postmortem.js";
import { TIME } from "./postmortem-rules.js";

export type {
  Attribution, ComplianceChange, ComplianceControl, ComplianceException, ComplianceGap, ComplianceSummary,
} from "./compliance-controls.js";

export const COMPLIANCE_FORMAT = "flagtrail-compliance-v1";
export const MAX_COMPLIANCE_PARTS = 400;
/** The recorder writes a heartbeat every 10 minutes. */
export const MAX_GAP_US = 30 * 60 * 1_000_000;
const MAX_PROBLEMS = 100;

export interface ComplianceExpectation {
  readonly environment?: string;
  readonly from?: string;
  readonly to?: string | null;
}

export interface ComplianceResult extends Assessed {
  readonly origin: string;
  readonly signedSize: number;
  readonly environment: PostmortemResult["environment"];
  readonly period: { readonly from: string; readonly to: string | null };
  readonly parts: number;
  readonly reports: PostmortemReport[];
  readonly alerts: PostmortemAlert[];
  readonly alertsElsewhere: number;
  readonly gaps: ComplianceGap[];
  readonly maxGapUs: number;
  readonly entriesChecked: number;
  readonly complete: boolean;
  readonly problems: string[];
}

type Json = Record<string, JsonValue>;
const reject = (message: string): never => fail("COMPLIANCE_REJECTED", message);

/** Verify a change-management report (object or JSON text). Returns it checked, or throws ProofError. */
export function verifyCompliance(
  bundle: unknown,
  keys: VerifierInput | readonly VerifierInput[],
  options: VerifyOptions & { readonly expect?: ComplianceExpectation; readonly maxGapUs?: number } = {},
): ComplianceResult {
  let r: ComplianceResult;
  const { expect: _expect, maxGapUs, ...base } = options; // parts answer no question of their own
  try {
    r = verify(asObject(bundle) as Json, keys, base, maxGapUs ?? MAX_GAP_US);
  } catch (err) {
    if (err instanceof FlagtrailError) throw err;
    throw new ProofError("COMPLIANCE_REJECTED", `malformed compliance report: ${String(err)}`, { cause: err });
  }
  const want = options.expect;
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== undefined && !names.includes(want.environment.trim())) {
    reject(`this report is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  for (const key of ["from", "to"] as const) {
    if (want?.[key] === undefined) continue;
    const asked = want[key] ? trailTime(want[key] as string) : null;
    if (asked !== r.period[key]) reject(`this report covers ${key} ${String(r.period[key])}, not ${String(asked)}`);
  }
  return r;
}

const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

function readPeriod(b: Json): { from: string; to: string | null } {
  const p = b["period"];
  const keys = isObj(p) ? Object.keys(p).sort() : [];
  const from = isObj(p) ? p["from"] : undefined;
  const to = isObj(p) ? p["to"] : undefined;
  if (!isObj(p) || keys.join() !== "from,to" || typeof from !== "string" || !TIME.test(from)
    || !(to === null || (typeof to === "string" && TIME.test(to) && to > from))) {
    reject("a compliance report states its period: from, and to (or null)");
  }
  return { from: from as string, to: to as string | null };
}

/** Python's ordering of canonical bytes (UTF-8, unsigned). */
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return (a[i] as number) - (b[i] as number);
  return a.length - b.length;
}

function verify(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions,
  maxGapUs: number): ComplianceResult {
  if (b["format"] !== COMPLIANCE_FORMAT) fail("UNSUPPORTED_FORMAT", "not a flagtrail compliance report");
  const period = readPeriod(b);
  const parts = b["parts"];
  if (!Array.isArray(parts) || parts.length < 1 || parts.length > MAX_COMPLIANCE_PARTS) {
    reject(`a compliance report holds 1 to ${MAX_COMPLIANCE_PARTS} parts`);
  }
  const timeline = new Map<number, [string, string]>();
  const results: PostmortemResult[] = [];
  const problems: string[] = [];
  let top = -1; // the highest entry proven so far
  (parts as JsonValue[]).forEach((part, n) => {
    const seen: [number, string, string][] = [];
    const r = verifyPostmortem(part, keys, { ...options, timeline: seen });
    const first = results[0];
    if (first && (r.origin !== first.origin
      || canonicalize(r.environment.id) !== canonicalize(first.environment.id))) {
      reject(`part ${n + 1} is about another log or environment`);
    }
    const want = n === 0 ? period.from : (results[results.length - 1] as PostmortemResult).window.to;
    if (r.window.from !== want) {
      reject(`part ${n + 1} starts at ${r.window.from}, not ${want === null ? "None" : want}: the parts must join up`);
    }
    if (results.length && seen.reduce((m, [s]) => Math.min(m, s), Infinity) > top + 1) {
      reject(`part ${n + 1} leaves entries out of the log before it`);
    }
    for (const [s, at, kind] of seen) {
      timeline.set(s, [at, kind]);
      top = Math.max(top, s);
    }
    problems.push(...r.problems.map((p) => `part ${n + 1}: ${p}`));
    results.push(r);
  });
  const last = results[results.length - 1] as PostmortemResult;
  if (last.window.to !== period.to) reject("the last part ends before the period does");
  const merged = merge(results);
  const unique = [...new Set(problems)];
  const out = {
    origin: (results[0] as PostmortemResult).origin,
    signedSize: Math.max(...results.map((r) => r.signedSize)),
    environment: last.environment, period, parts: results.length, ...merged,
    gaps: gaps(timeline, period, last.covers.to, maxGapUs), maxGapUs, entriesChecked: timeline.size,
    complete: unique.length === 0,
    problems: [...unique.slice(0, MAX_PROBLEMS),
      ...(unique.length > MAX_PROBLEMS ? [`and ${unique.length - MAX_PROBLEMS} more`] : [])],
  };
  return Object.freeze({ ...out, ...assess(out) });
}

function merge(results: readonly PostmortemResult[]): {
  changes: PostmortemChange[]; reports: PostmortemReport[]; alerts: PostmortemAlert[]; alertsElsewhere: number;
} {
  const changes = new Map<string, [Uint8Array, PostmortemChange]>();
  const reports = new Map<number, PostmortemReport>();
  const alerts = new Map<number, PostmortemAlert>();
  let elsewhere = 0;
  for (const r of results) {
    for (const c of r.changes) {
      const key = canonicalize([c.seq, c.path] as JsonValue);
      if (!changes.has(key)) changes.set(key, [canonicalizeBytes(c.path as JsonValue), c]);
    }
    for (const x of r.reports) reports.set(x.seq, x);
    for (const x of r.alerts) alerts.set(x.seq, x);
    elsewhere += r.alertsElsewhere;
  }
  const bySeq = <T>(m: Map<number, T>): T[] => [...m.keys()].sort((a, b) => a - b).map((s) => m.get(s) as T);
  return {
    changes: [...changes.values()].sort(([pa, a], [pb, b]) => a.seq - b.seq || compareBytes(pa, pb)).map(([, c]) => c),
    reports: bySeq(reports), alerts: bySeq(alerts), alertsElsewhere: elsewhere,
  };
}

function gaps(timeline: Map<number, [string, string]>, period: { from: string; to: string | null },
  coversTo: string, maxGapUs: number): ComplianceGap[] {
  const end = period.to ?? coversTo;
  const times = [...new Set([...timeline.values()].map(([at]) => at).filter((at) => period.from <= at && at <= end))].sort();
  const points = [period.from, ...times, end];
  const out: ComplianceGap[] = [];
  for (let i = 0; i + 1 < points.length; i++) {
    const us = microseconds(points[i + 1] as string) - microseconds(points[i] as string);
    if (us > BigInt(maxGapUs)) out.push({ from: points[i] as string, to: points[i + 1] as string, us: Number(us) });
  }
  return out;
}
