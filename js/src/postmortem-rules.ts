/**
 * What a postmortem must disclose, shared by the checks in postmortem.ts: when
 * an entry concerns the environment, and what may be withheld from one that does.
 * Mirrors src/flagtrail/postmortem_rules.py and _check in postmortem_verify.py.
 */

import { canonicalize, type JsonValue } from "./canonical.js";
import { fail } from "./fields.js";
import { ALERT, COUNTED, EXPLAINED, get, isInt, isObj, type Json, type Opened, own, REPORTS, SNAPSHOT } from "./postmortem-report.js";

export const SETTLE_SECONDS = 120;
export const TIME = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\.(\d{6})Z$/;
const reject = (message: string): never => fail("POSTMORTEM_REJECTED", message);
const q = (s: unknown): string => JSON.stringify(s);
/** Python's `type(a) is type(b) and a == b`, for JSON values. */
export const same = (a: unknown, b: unknown): boolean =>
  typeof a === typeof b && (a === b || (typeof a === "object" && a !== null && b !== null
    && Array.isArray(a) === Array.isArray(b) && canonicalize(a) === canonicalize(b)));
const where = (p: readonly (string | number)[]): string => p.join(".") || "part of the entry";

/** `end` plus SETTLE_SECONDS, in the trail's time format. */
export function settle(end: string): string {
  const m = TIME.exec(end);
  const n = m ? m.slice(1, 7).map(Number) : [];
  const [y, mo, d, h, mi, s] = n as [number, number, number, number, number, number];
  const t = new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h, mi, s, 0);
  const back = [t.getUTCFullYear(), t.getUTCMonth() + 1, t.getUTCDate(), t.getUTCHours(), t.getUTCMinutes(), t.getUTCSeconds()];
  if (!m || y < 1 || back.some((v, i) => v !== n[i])) reject(`not a usable time: ${q(end)}`);
  const later = new Date(t.getTime() + SETTLE_SECONDS * 1000);
  if (later.getUTCFullYear() > 9999) reject(`not a usable time: ${q(end)}`);
  return `${later.toISOString().slice(0, 19)}.${(m as RegExpExecArray)[7] as string}Z`;
}

/** How a Flagsmith report relates to the environment, or null (another environment's). */
export function reportScope(data: unknown, envId: JsonValue, project: JsonValue): string | null {
  if (!isObj(data)) return null;
  const eid = get(data, "environment_id");
  if (eid !== null) return same(eid, envId) ? "environment" : null;
  const p = get(data, "project");
  if (p === null) return "unscoped";
  return same(p, project) ? "project" : null;
}

/** Whether an alert concerns the environment (see alert_concerns in Python). */
export function alertConcerns(data: unknown, envId: JsonValue, mine: Set<number>, first: number, last: number): boolean {
  if (!isObj(data)) return true;
  const groups = get(get(data, "context"), "groups");
  if (Array.isArray(groups) && groups.length && groups.every(isObj)) {
    return groups.some((g) => get(g, "environment_id") === null || same(get(g, "environment_id"), envId));
  }
  const about = get(data, "about");
  if (isInt(about) && first <= about && about <= last) return mine.has(about);
  return true;
}

/** What may be withheld from an entry that concerns the environment. */
export function check(o: Opened, mine: Set<number>, concerns: (d: JsonValue) => boolean, problems: string[]): void {
  const { entry: e, redacted } = o;
  const seq = e["seq"] as number;
  const kind = e["kind"] as string;
  const d = isObj(e["data"]) ? e["data"] : {};
  if (kind === SNAPSHOT && mine.has(seq)) {
    checkSnapshot(seq, d, redacted, problems);
  } else if (kind === EXPLAINED && mine.has(seq)) {
    if (redacted.length) problems.push(`entry ${seq} withholds which reports explain a snapshot`);
  } else if (REPORTS.includes(kind) && mine.has(seq)) {
    for (const r of redacted) { // an identity-level change: only who the customer is stays hidden
      if (!(r.path.length === 1 && (r.path[0] === "before" || r.path[0] === "after") && r.hidden === 1)) {
        problems.push(`report ${seq} withholds ${where(r.path)}`);
      }
    }
  } else if (kind === ALERT) {
    if (!own(d, "code") || !own(d, "about")) {
      problems.push(`alert ${seq} does not disclose its code and what it is about`);
    } else if (concerns(d)) {
      const listed = get(get(d, "context"), "changes");
      if (listed !== null && !(Array.isArray(listed)
          && listed.every((c) => isObj(c) && own(c, "path") && own(c, "op")))) {
        problems.push(`alert ${seq} withholds which changes it is about`);
      }
      for (const r of redacted) { // each change's values (recomputed from snapshots) may stay hidden
        const p = r.path;
        if (!(p.length === 3 && p[0] === "context" && p[1] === "changes")) {
          problems.push(`alert ${seq} concerns this environment but withholds ${where(p)}`);
        }
      }
    }
  }
}

function checkSnapshot(seq: number, d: Json, redacted: Opened["redacted"], problems: string[]): void {
  for (const key of ["environment", "project", "fields", "explained_by", "previous"]) {
    if (!own(d, key)) problems.push(`snapshot ${seq} withholds ${q(key)}`);
  }
  const state = isObj(d["state"]) ? d["state"] : {};
  const flags = get(state, "flags");
  const fields = get(d, "fields");
  if (!isObj(flags) || !isObj(fields) || !["segments", "settings"].every((k) => isObj(get(state, k)))) {
    problems.push(`snapshot ${seq} withholds its flags, segments or settings`);
    return;
  }
  const sameKeys = (a: Iterable<unknown>, b: Iterable<unknown>): boolean => {
    const x = new Set(a);
    const y = new Set(b);
    return x.size === y.size && [...x].every((k) => y.has(k));
  };
  if (!sameKeys(Object.keys(flags), Object.keys(fields))) {
    problems.push(`snapshot ${seq} shows flags its field list doesn't name, or hides some`);
  }
  for (const [f, names] of Object.entries(fields)) {
    const shown = get(flags, f);
    if (!Array.isArray(names) || !isObj(shown) || !sameKeys(Object.keys(shown), names)) {
      problems.push(`snapshot ${seq} withholds part of flag ${q(f)}`);
    }
  }
  for (const r of redacted) {
    const p = r.path;
    const ok = (p.length === 0 && r.hidden === 2) || (p.length === 1 && p[0] === "state" && r.hidden === 2)
      || (p.length === 4 && p[0] === "state" && p[1] === "flags" && p[3] === COUNTED);
    if (!ok) problems.push(`snapshot ${seq} withholds ${where(p)}`);
  }
}
