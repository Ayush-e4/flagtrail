/**
 * What a change-management report concludes: exceptions, and the controls they test.
 * Mirrors src/flagtrail/compliance_controls.py word for word.
 */

import type { JsonValue } from "./canonical.js";
import type { PostmortemAlert, PostmortemChange, PostmortemReport } from "./postmortem.js";

const WS = " \\t\\n\\r\\f\\v"; // Python's ASCII \s
const EMAIL = new RegExp(`^[^@${WS}]+@[^@${WS}]+\\.[^@${WS}]+$`);
const USER = /^user #[0-9]+$/;

export type Attribution = "person" | "api_key" | "unknown";

export interface ComplianceChange extends PostmortemChange {
  readonly actors: readonly string[];
  readonly attribution: Attribution | null;
}
export interface ComplianceException {
  readonly kind: string; readonly seq: number | null; readonly at: string;
  readonly flag: string | null; readonly path: readonly string[] | null; readonly detail: string;
  /** Who explained a change that went around the process: words, never a pass. */
  readonly explained_by?: readonly ExplainedBy[];
}
export interface ExplainedBy { readonly by: string; readonly by_verified: boolean }

function explainedBy(c: object): ExplainedBy[] {
  const xs = (c as { explanations?: readonly ExplainedBy[] }).explanations ?? [];
  return xs.map((x) => ({ by: x.by, by_verified: x.by_verified }));
}
export interface ComplianceControl {
  readonly id: string; readonly title: string; readonly clauses: readonly string[];
  readonly status: "passed" | "exceptions" | "not_assessed"; readonly exceptions: number; readonly detail?: string;
}
export interface ComplianceGap { readonly from: string; readonly to: string; readonly us: number }
export interface ComplianceSummary {
  readonly changes: number; readonly people: readonly string[];
  readonly by_attribution: { readonly person: number; readonly api_key: number; readonly unknown: number };
  readonly exceptions: number; readonly controls_passed: number; readonly controls_assessed: number;
}

const PROCESS: Record<string, [string, string]> = {
  silent: ["SILENT", "changed what users were served, and Flagsmith never reported it "
    + "(a direct database edit, or a change nothing logged)"],
  uncorroborated: ["UNCORROBORATED", "reported, but Flagsmith's own audit log has no "
    + "such change (a forged or replayed report)"],
  unexplained: ["UNEXPLAINED", "changed with no report linked to it"],
};
const ALERT_KINDS: Record<string, string> = {
  HIDDEN_WRITE: "HIDDEN_WRITE",
  FLAGSMITH_AUDIT_HISTORY_CHANGED: "AUDIT_LOG_ALTERED", FLAGSMITH_AUDIT_MISSED: "AUDIT_LOG_ALTERED",
  ...Object.fromEntries(["TRAIL_TAMPERED", "AUDIT_FAILED", "SEALING_BLOCKED", "BULK_REWRITE",
    "UNSEALED_AT_STARTUP", "ANCHOR_PUBLISH_FAILED"].map((c) => [c, "LOG_INTEGRITY"])),
  STALE_WEBHOOK: "REPLAYED_REPORT",
};
const CONTROLS: [string, string, string[], string[]][] = [
  ["change_process", "Every change to what users were served went through Flagsmith's change "
    + "process: it was reported, and Flagsmith's own audit log agrees",
  ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.32"], ["SILENT", "UNCORROBORATED", "UNEXPLAINED", "HIDDEN_WRITE"]],
  ["attribution", "Every change is attributable to a named person",
    ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.15"], ["API_KEY", "UNATTRIBUTED"]],
  ["record_integrity", "The change record is complete and tamper-evident, and Flagsmith's "
    + "audit log was not altered", ["SOC 2 CC7.2", "ISO/IEC 27001:2022 A.8.15"],
  ["LOG_INTEGRITY", "AUDIT_LOG_ALTERED", "INCOMPLETE_EVIDENCE"]],
  ["monitoring", "Changes were monitored without interruption",
    ["SOC 2 CC7.2", "ISO/IEC 27001:2022 A.8.16"], ["MONITORING_GAP"]],
];
const APPROVAL: ComplianceControl = {
  id: "approval", title: "Changes were approved by someone other than their author",
  clauses: ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.32"], status: "not_assessed",
  detail: "no approval policy is configured", exceptions: 0,
};

/** Python's sorted() order for strings: by code point. */
export const byCodePoint = (a: string, b: string): number => {
  const x = Array.from(a, (c) => c.codePointAt(0) as number);
  const y = Array.from(b, (c) => c.codePointAt(0) as number);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) return (x[i] as number) - (y[i] as number);
  }
  return x.length - y.length;
};

function actorKind(actor: JsonValue | undefined): Attribution {
  if (typeof actor !== "string" || actor === "" || actor === "unknown") return "unknown";
  return EMAIL.test(actor) || USER.test(actor) ? "person" : "api_key";
}

/** person, api_key or unknown, from [report kind, actor] of a change's reports. */
export function attribution(said: readonly (readonly [string, JsonValue | undefined])[]): Attribution {
  const kinds = new Set(said.map(([, a]) => actorKind(a)));
  const keyless = said.some(([k, a]) => k === "flagsmith.audit" && actorKind(a) === "unknown");
  if (kinds.has("person") && !keyless) return "person";
  return kinds.has("api_key") || kinds.has("person") ? "api_key" : "unknown";
}

export interface Assessed {
  readonly changes: ComplianceChange[]; readonly exceptions: ComplianceException[];
  readonly controls: ComplianceControl[]; readonly summary: ComplianceSummary;
}

export function assess(r: {
  readonly changes: readonly PostmortemChange[]; readonly reports: readonly PostmortemReport[];
  readonly alerts: readonly PostmortemAlert[]; readonly gaps: readonly ComplianceGap[];
  readonly complete: boolean; readonly problems: readonly string[]; readonly period: { readonly from: string };
}): Assessed {
  const reports = new Map(r.reports.map((x) => [x.seq, x]));
  const changes: ComplianceChange[] = [];
  const found: ComplianceException[] = [];
  for (const c of r.changes) {
    const mine = c.reported_by.filter((s) => reports.has(s)).map((s) => reports.get(s) as PostmortemReport);
    const actors = [...new Set(mine.map((x) => x.actor).filter((a): a is string => actorKind(a) !== "unknown"))]
      .sort(byCodePoint);
    const who = c.verdict === "reported" ? attribution(mine.map((x) => [x.kind, x.actor] as const)) : null;
    changes.push({ ...c, actors, attribution: who });
    const where = { seq: c.seq, at: c.at, flag: c.flag, path: c.path };
    const rule = Object.hasOwn(PROCESS, c.verdict) ? PROCESS[c.verdict] : undefined;
    if (rule) found.push({ kind: rule[0], ...where, detail: rule[1], explained_by: explainedBy(c) });
    else if (who === "api_key") {
      found.push({ kind: "API_KEY", ...where, detail: `made with an API key (${actors.join(", ") || "unnamed"}), not by a named person` });
    } else if (who === "unknown") found.push({ kind: "UNATTRIBUTED", ...where, detail: "no report names who made it" });
  }
  for (const a of r.alerts) {
    if (typeof a.code === "object" && a.code !== null) throw new TypeError("unhashable alert code"); // as Python
    const kind = typeof a.code === "string" && Object.hasOwn(ALERT_KINDS, a.code) ? ALERT_KINDS[a.code] : undefined;
    if (kind !== undefined) {
      found.push({ kind, seq: a.seq, at: a.at, flag: null, path: null, detail: `${String(a.code)}: ${pyStr(a.title)}` });
    }
  }
  for (const g of r.gaps) {
    found.push({ kind: "MONITORING_GAP", seq: null, at: g.from, flag: null, path: null,
      detail: `nothing was recorded from ${g.from} to ${g.to}` });
  }
  if (!r.complete) {
    found.push({ kind: "INCOMPLETE_EVIDENCE", seq: null, at: r.period.from, flag: null, path: null,
      detail: `${r.problems.length} problem(s) with the proof: see problems` });
  }
  found.sort((x, y) => (x.at < y.at ? -1 : x.at > y.at ? 1 : (x.seq ?? -1) - (y.seq ?? -1)));
  const controls: ComplianceControl[] = CONTROLS.map(([id, title, clauses, kinds]) => {
    const n = found.filter((x) => kinds.includes(x.kind)).length;
    return { id, title, clauses, status: n ? "exceptions" : "passed", exceptions: n };
  });
  controls.push(APPROVAL);
  const people = [...new Set(changes.flatMap((c) => (c.attribution === "person"
    ? c.actors.filter((a) => actorKind(a) === "person") : [])))].sort(byCodePoint);
  const count = (k: Attribution): number => changes.filter((c) => c.attribution === k).length;
  return { changes, exceptions: found, controls, summary: {
    changes: changes.length, people,
    by_attribution: { person: count("person"), api_key: count("api_key"), unknown: count("unknown") },
    exceptions: found.length, controls_passed: controls.filter((c) => c.status === "passed").length,
    controls_assessed: CONTROLS.length,
  } };
}

/** str() of a JSON value, as Python's f-string shows it (titles are strings in practice). */
function pyStr(v: JsonValue | undefined): string {
  if (v === null || v === undefined) return "None";
  if (typeof v === "boolean") return v ? "True" : "False";
  return typeof v === "string" ? v : String(v);
}
