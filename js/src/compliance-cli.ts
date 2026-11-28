/** The command-line change-management report, as Markdown (mirrors cli_compliance.py lines()). */

import { canonicalize, type JsonValue } from "./canonical.js";
import type { ComplianceChange, ComplianceResult } from "./compliance.js";
import { pyFloatStr } from "./pyval.js";

const RESULT = { passed: "✓ passed", exceptions: "✗ {n} exception(s)", not_assessed: "– not assessed" };
const WHO: Record<string, string> = { person: "", api_key: " (API key)", unknown: " (nobody named)" };
const HOW: Record<string, string> = {
  reported: "reported", silent: "**silent**", uncorroborated: "**uncorroborated**", unexplained: "**unexplained**",
};
// sanitize.py: C0/C1 controls except tab and newline, bidi and invisible marks
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g;

const clip = (text: string, limit: number): string => {
  const cps = Array.from(text);
  return cps.length <= limit ? text : `${cps.slice(0, Math.max(0, limit - 1)).join("")}…`;
};
const hex = (c: number, n: number): string => c.toString(16).padStart(n, "0");
const term = (text: string, limit: number): string => clip(text.replace(UNSAFE, (m) => {
  const c = m.codePointAt(0) as number;
  return c < 0x100 ? `\\x${hex(c, 2)}` : `\\u${hex(c, 4)}`;
}), limit);
/** sanitize.oneline */
const oneline = (text: string, limit: number): string =>
  clip(term(text, limit * 2).replace(/\r/g, "\\r").replace(/\n/g, "\\n"), limit);
/** str() of a value, as an f-string shows it. */
const py = (v: JsonValue | undefined): string =>
  v === null || v === undefined ? "None" : typeof v === "boolean" ? (v ? "True" : "False") : typeof v === "string" ? v : canonicalize(v);
const md = (v: JsonValue, limit = 120): string =>
  "`" + oneline(typeof v === "string" ? v : canonicalize(v), limit).replace(/`/g, "'") + "`";
const when = (at: string | null): string => (at ? `${at.slice(0, 19).replace("T", " ")} UTC` : "now");
/** "; explained afterwards by alice@shop.com (verified)": the exception stays one. */
const explained = (x: ComplianceResult["exceptions"][number]): string => {
  const who = (x.explained_by ?? []).map((e) => md(e.by, 80) + (e.by_verified ? " (verified)" : " (stated)"));
  return who.length ? `; explained afterwards by ${who.join(", ")}` : "";
};

/** json.dumps(v, ensure_ascii=False) */
function dumps(v: JsonValue | undefined): string {
  if (v === null || v === undefined) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : pyFloatStr(v);
  if (typeof v === "string") {
    return `"${v.replace(/[\\"\u0000-\u001f]/g, (m) => {
      const map: Record<string, string> = { "\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t", "\b": "\\b", "\f": "\\f" };
      return map[m] ?? `\\u${hex(m.charCodeAt(0), 4)}`;
    })}"`;
  }
  if (Array.isArray(v)) return `[${v.map(dumps).join(", ")}]`;
  return `{${Object.entries(v).map(([k, x]) => `${dumps(k)}: ${dumps(x)}`).join(", ")}}`;
}

function what(c: ComplianceChange): string {
  const where = c.path.join(".");
  if (c.op === "added") return `${where} added: ${dumps(c.after)}`;
  if (c.op === "removed") return `${where} removed`;
  return `${where}: ${dumps(c.before)} → ${dumps(c.after)}`;
}

export function describeCompliance(r: ComplianceResult): string[] {
  const s = r.summary;
  const p = r.period;
  const by = s.by_attribution;
  const name = oneline(`${py(r.environment.project)} / ${py(r.environment.name)}`, 200);
  return [
    `# Change-management report: ${name}`, "",
    `${when(p.from)} to ${when(p.to)}. Every line below was checked against the signed log `
      + `(${r.entriesChecked} entries in ${r.parts} part(s), log ${oneline(r.origin, 120)}, size ${r.signedSize}).`,
    "", "## Controls", "", "| Control | Evidence for | Result |", "|---|---|---|",
    ...r.controls.map((c) => `| ${c.title} | ${c.clauses.join(" · ")} | ${RESULT[c.status].replace("{n}", String(c.exceptions))} |`),
    "", "## Summary", "",
    `- ${s.changes} change(s) to what users were served: ${by.person} by named people, ${by.api_key} with an `
      + `API key, ${by.unknown} by nobody named, ${s.changes - by.person - by.api_key - by.unknown} never properly reported`,
    `- made by: ${s.people.map((a) => md(a, 80)).join(", ") || "nobody named"}`,
    `- ${r.reports.length} report(s) from Flagsmith, ${r.alerts.length} alert(s)`,
    `- ${s.exceptions} exception(s); ${s.controls_passed} of ${s.controls_assessed} controls passed`,
    "", "## Exceptions", "",
    ...(r.exceptions.length ? r.exceptions.map((x) => `- ${when(x.at)}` + (x.seq !== null ? `, #${x.seq}` : "")
      + `: **${x.kind}**` + (x.path?.length ? ` ${md(x.path.join("."), 100)}` : "") + `: ${md(x.detail, 300)}` + explained(x)) : ["- none"]),
    "", "## Every change", "", "| When (UTC) | Change | Made by | How |", "|---|---|---|---|",
    ...(r.changes.length ? r.changes.map((c) => `| ${when(c.at)} | ${md(what(c), 160)} | `
      + `${c.actors.map((a) => md(a, 60)).join(", ") || "–"}${WHO[c.attribution ?? ""] ?? ""} | ${HOW[c.verdict] as string} |`)
      : ["| – | no change | | |"]),
    "", "## Verdict", "",
    ...(r.complete ? ["- ✓ complete: every entry of the log in the period was checked; nothing about "
      + "this environment was left out"] : r.problems.map((x) => `- ✗ incomplete: ${md(x, 300)}`)),
  ];
}
