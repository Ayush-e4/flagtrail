/**
 * The postmortem itself, derived from proven entries (see postmortem.ts): every
 * change in what was served, the Flagsmith reports the recorder linked to it,
 * the alerts about it, and a verdict per change (uncorroborated, silent,
 * reported, unexplained). Mirrors src/flagtrail/postmortem_report.py. */

import { canonicalize, type JsonValue } from "./canonical.js";
import type { Redaction } from "./disclose.js";

export type Json = { readonly [key: string]: JsonValue };
export interface Opened { readonly entry: Json; readonly redacted: readonly Redaction[] }

export interface PostmortemChange {
  readonly seq: number;
  readonly at: string;
  readonly op: "added" | "removed" | "changed";
  readonly path: readonly string[];
  readonly before: JsonValue;
  readonly after: JsonValue;
  readonly flag: string | null;
  readonly verdict: "reported" | "silent" | "uncorroborated" | "unexplained";
  readonly reported_by: readonly number[];
  readonly alerts: readonly number[];
}

export interface PostmortemReport {
  readonly seq: number; readonly at: string; readonly kind: string; readonly scope: string;
  readonly event: JsonValue; readonly actor: JsonValue; readonly feature: JsonValue; readonly log: JsonValue;
  readonly after: JsonValue; readonly freshness: JsonValue; readonly identity_level: boolean;
}

export interface PostmortemAlert {
  readonly seq: number; readonly at: string; readonly code: JsonValue; readonly severity: JsonValue;
  readonly title: JsonValue; readonly detail: JsonValue; readonly about: JsonValue;
}

export interface PostmortemSummary {
  readonly changes: number; readonly reported: number; readonly silent: number;
  readonly uncorroborated: number; readonly unexplained: number;
  readonly flags: readonly string[]; readonly actors: readonly string[];
  readonly alerts: number; readonly critical: number;
}

export interface Built {
  readonly changes: PostmortemChange[];
  readonly reports: PostmortemReport[];
  readonly alerts: PostmortemAlert[];
  readonly alertsElsewhere: number;
  readonly summary: PostmortemSummary;
  readonly baseline: { readonly seq: number; readonly at: string };
}

export const SNAPSHOT = "flagsmith.snapshot";
export const REPORTS = ["flagsmith.flag", "flagsmith.audit"];
export const ALERT = "flagtrail.alert";
export const EXPLAINED = "flagtrail.explained"; // reports linked to a snapshot after it was written
export const COUNTED = "identity_overrides";
const VERDICTS = [["UNCORROBORATED_CHANGE", "uncorroborated"], ["SILENT_CHANGE", "silent"]] as const;

export const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
export const own = (o: Json, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
/** dict.get: a missing key is null, as None in Python. */
export const get = (o: unknown, k: string): JsonValue => (isObj(o) && own(o, k) ? (o[k] as JsonValue) : null);
export const isInt = (v: unknown): v is number => typeof v === "number" && Number.isInteger(v);
const eq = (a: unknown, b: unknown): boolean => canonicalize(a) === canonicalize(b);
const sorted = (xs: Iterable<string>): string[] => [...new Set(xs)].sort(); // UTF-16 order, as Python's _js
const pathIs = (p: readonly (string | number)[], ...want: string[]): boolean =>
  want.every((w, i) => p[i] === w);
/** str() of a value as Python prints it, for the few messages that show one. */
export const pyStr = (v: unknown): string =>
  v === null || v === undefined ? "None" : v === true ? "True" : v === false ? "False" : String(v);

/** What a snapshot shows was served; identity overrides become a count. Null where
 * Python's served() raises (something withheld: already a problem). */
function served(o: Opened): Json | null {
  const state = get(o.entry["data"], "state");
  if (!isObj(state) || !own(state, "flags") || !isObj(state["flags"]) || !own(state, "segments")
      || !own(state, "settings")) return null;
  const hidden = new Map<string, number>();
  for (const r of o.redacted) {
    const p = r.path;
    if (p.length === 4 && pathIs(p, "state", "flags") && p[3] === COUNTED) hidden.set(String(p[2]), r.hidden);
  }
  const flags: Record<string, JsonValue> = {};
  for (const [f, v] of Object.entries(state["flags"] as Json)) {
    const flag: Record<string, JsonValue> = isObj(v) ? { ...v } : {};
    if (own(flag, COUNTED)) {
      const shown = flag[COUNTED];
      flag[COUNTED] = (isObj(shown) ? Object.keys(shown).length : 0) + (hidden.get(f) ?? 0);
    }
    flags[f] = flag;
  }
  const out: Record<string, JsonValue> = { flags, segments: state["segments"] as JsonValue, settings: state["settings"] as JsonValue };
  if (own(state, "experiments")) out["experiments"] = state["experiments"] as JsonValue;
  return out;
}

type Diff = Pick<PostmortemChange, "op" | "path" | "before" | "after">;

function walk(a: JsonValue, b: JsonValue, path: string[], out: Diff[]): void {
  if (isObj(a) && isObj(b)) {
    for (const key of sorted([...Object.keys(a), ...Object.keys(b)])) {
      const sub = [...path, key];
      if (!own(a, key)) out.push({ op: "added", path: sub, before: null, after: b[key] as JsonValue });
      else if (!own(b, key)) out.push({ op: "removed", path: sub, before: a[key] as JsonValue, after: null });
      else walk(a[key] as JsonValue, b[key] as JsonValue, sub, out);
    }
  } else if (!eq(a, b)) {
    out.push({ op: "changed", path, before: a, after: b });
  }
}

function overlaps(path: readonly string[], other: unknown): boolean {
  if (typeof other !== "string") return false;
  const p = path.join(".");
  return other === p || other.startsWith(p + ".") || p.startsWith(other + ".");
}

function report(o: Opened, scope: string): PostmortemReport {
  const e = o.entry;
  const d = e["data"];
  const hidden = o.redacted.some((r) => r.path.length === 1 && (r.path[0] === "before" || r.path[0] === "after"));
  return {
    seq: e["seq"] as number, at: e["at"] as string, kind: e["kind"] as string, scope,
    event: get(d, "event"), actor: get(d, "actor"), feature: get(d, "feature"), log: get(d, "log"),
    after: get(d, "after"), freshness: get(d, "freshness"), identity_level: hidden,
  };
}

function alert(e: Json): PostmortemAlert {
  const d = e["data"];
  return { seq: e["seq"] as number, at: e["at"] as string, code: get(d, "code"), severity: get(d, "severity"),
    title: get(d, "title"), detail: get(d, "detail"), about: get(d, "about") };
}

export function build(entries: readonly Opened[], scopeOf: (d: JsonValue) => string | null,
                      window: { from: string; to: string | null }, until: string | null, mine: Set<number>,
                      concerns: (d: JsonValue) => boolean, problems: string[]): Built {
  const { from: start, to: end } = window;
  const within = (at: string): boolean => start <= at && (end === null || at <= end);
  const bySeq = new Map(entries.map((o) => [o.entry["seq"] as number, o.entry]));
  const reports = new Map<number, PostmortemReport>();
  for (const o of entries) {
    const seq = o.entry["seq"] as number;
    if (REPORTS.includes(o.entry["kind"] as string) && mine.has(seq)) {
      reports.set(seq, report(o, scopeOf(o.entry["data"] as JsonValue) ?? ""));
    }
  }
  const alerts = entries.map((o) => o.entry).filter((e) => e["kind"] === ALERT && concerns(e["data"] as JsonValue));
  const afterwards = new Map<number, JsonValue[]>(); // snapshot -> reports linked after it was written
  for (const { entry: e } of entries) {
    const snap = get(e["data"], "snapshot");
    const by = get(e["data"], "explained_by");
    if (e["kind"] === EXPLAINED && mine.has(e["seq"] as number) && isInt(snap) && Array.isArray(by)) {
      afterwards.set(snap, [...(afterwards.get(snap) ?? []), ...by]);
    }
  }
  const changes: PostmortemChange[] = [];
  const linked = new Set<number>();
  const first = entries[0]?.entry["seq"] as number;
  let prev: { seq: number; state: Json } | null = null;
  for (const o of entries) {
    const e = o.entry;
    const seq = e["seq"] as number;
    const d = e["data"];
    if (e["kind"] !== SNAPSHOT || !mine.has(seq) || !isObj(d) || !own(d, "state")) continue;
    const now = served(o);
    if (now === null) continue;
    if (prev !== null && !(isInt(get(d, "previous")) && get(d, "previous") === prev.seq)) {
      problems.push(`snapshot ${seq} names snapshot ${pyStr(get(d, "previous"))} as the one before it, `
        + `but the trail's is ${prev.seq}`);
    }
    if (prev !== null && within(e["at"] as string)) {
      changes.push(...judge(e, prev.state, now, reports, alerts, afterwards, linked, first, problems));
    }
    prev = { seq, state: now };
  }
  const shown = [...reports].filter(([s, r]) => within(r.at) || linked.has(s)).map(([, r]) => r);
  const aboutWindow = (a: Json): boolean => {
    const about = get(a["data"], "about");
    const target = isInt(about) ? bySeq.get(about) : undefined;
    return target !== undefined && within(target["at"] as string);
  };
  const late = (a: Json): boolean => within(a["at"] as string)
    || (until !== null && (a["at"] as string) <= until && aboutWindow(a));
  const told = alerts.filter(late).map(alert);
  const elsewhere = entries.filter((o) => o.entry["kind"] === ALERT && !concerns(o.entry["data"] as JsonValue)
    && within(o.entry["at"] as string)).length;
  const actors = sorted(shown.map((r) => r.actor).filter((a): a is string => typeof a === "string"));
  const flags = sorted(changes.filter((c) => c.path.length > 1 && c.path[0] === "flags").map((c) => c.path[1] as string));
  const n = (v: string): number => changes.filter((c) => c.verdict === v).length;
  return {
    changes, reports: shown, alerts: told, alertsElsewhere: elsewhere,
    summary: { changes: changes.length, reported: n("reported"), silent: n("silent"),
      uncorroborated: n("uncorroborated"), unexplained: n("unexplained"), flags, actors,
      alerts: told.length, critical: told.filter((a) => a.severity === "critical").length },
    baseline: { seq: first, at: entries[0]?.entry["at"] as string },
  };
}

function judge(e: Json, before: Json, after: Json, reports: Map<number, PostmortemReport>, alerts: readonly Json[],
               late: Map<number, JsonValue[]>, linked: Set<number>, first: number, problems: string[]): PostmortemChange[] {
  const seq = e["seq"] as number;
  const raw = get(e["data"], "explained_by");
  const refs = [...(Array.isArray(raw) ? raw : []), ...(late.get(seq) ?? [])].filter(isInt);
  for (const s of refs) {
    if (first <= s && !reports.has(s)) {
      problems.push(`snapshot ${seq} says report ${s} explains it, but entry ${s} is no report about this environment`);
    }
  }
  const known = refs.filter((s) => reports.has(s)).map((s) => reports.get(s) as PostmortemReport);
  for (const r of known) linked.add(r.seq);
  const about = alerts.filter((a) => { const x = get(a["data"], "about"); return isInt(x) && x === seq; });
  const diff: Diff[] = [];
  walk(before, after, [], diff);
  return diff.map((c) => {
    let verdict: PostmortemChange["verdict"] = refs.length ? "reported" : "unexplained";
    for (const [code, name] of [...VERDICTS].reverse()) { // the stronger finding wins
      for (const a of about) {
        const listed = get(get(a["data"], "context"), "changes");
        if (get(a["data"], "code") === code && Array.isArray(listed)
            && listed.some((x) => isObj(x) && overlaps(c.path, get(x, "path")))) verdict = name;
      }
    }
    const flag = c.path.length > 1 && c.path[0] === "flags" ? (c.path[1] as string) : null;
    const byFlag = known.filter((r) => flag !== null && r.feature === flag).map((r) => r.seq);
    return { seq, at: e["at"] as string, ...c, flag, verdict,
      reported_by: byFlag.length ? byFlag : known.map((r) => r.seq), alerts: about.map((a) => a["seq"] as number) };
  });
}
