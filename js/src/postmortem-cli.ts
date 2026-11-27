/** The command-line postmortem, as Markdown (mirrors cli_postmortem.py). */

import { canonicalize } from "./canonical.js";
import type { PostmortemChange, PostmortemResult } from "./postmortem.js";

const VERDICT: Record<PostmortemChange["verdict"], string> = {
  reported: "reported", silent: "**SILENT: nobody reported it**",
  uncorroborated: "**UNCORROBORATED: Flagsmith's audit log never recorded it**",
  unexplained: "no report linked (yet)",
};

/** A value as inline code, on one line. */
const md = (v: unknown, limit = 120): string => {
  const text = (typeof v === "string" ? v : canonicalize(v ?? null)).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");
  return "`" + (text.length > limit ? `${text.slice(0, limit - 1)}…` : text).replace(/`/g, "'") + "`";
};
const when = (at: string | null): string => (at ? `${at.slice(0, 19).replace("T", " ")} UTC` : "now");
const plain = (v: unknown): string => String(v ?? "").replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");

function change(c: PostmortemChange): string {
  const at = md(c.path.join("."));
  const what = c.op === "added" ? `${at} added: ${md(c.after)}`
    : c.op === "removed" ? `${at} removed (was ${md(c.before)})` : `${at}: ${md(c.before)} → ${md(c.after)}`;
  const by = c.reported_by.map((s) => `#${s}`).join(", ");
  const tail = by && c.verdict === "reported" ? ` (report ${by})` : "";
  return `- ${when(c.at)}, snapshot #${c.seq}: ${what}: ${VERDICT[c.verdict]}${tail}`;
}

export function describePostmortem(r: PostmortemResult): string[] {
  const s = r.summary;
  const bad = s.silent + s.uncorroborated;
  return [
    `# Postmortem: ${plain(r.environment.project)} / ${plain(r.environment.name)}`, "",
    `${when(r.window.from)} to ${when(r.window.to)}. Every line below was checked against the signed log `
      + `(${r.entriesChecked} consecutive entries, log ${plain(r.origin)}, size ${r.signedSize}).`,
    "", "## Summary", "",
    `- ${s.changes} change(s) to what was served${bad ? `, **${bad} that Flagsmith never properly reported**` : ""}`,
    ...(s.flags.length ? [`- flags touched: ${s.flags.map((f) => md(f, 80)).join(", ")}`] : []),
    `- made by: ${s.actors.map((a) => md(a, 80)).join(", ") || "nobody reported"}`,
    `- ${s.alerts} alert(s), ${s.critical} critical`
      + (r.alertsElsewhere ? `; ${r.alertsElsewhere} more about other environments` : ""),
    "", "## What changed", "",
    ...(r.changes.length ? r.changes.map(change) : ["- nothing: what was served stayed the same"]),
    "", "## What Flagsmith reported", "",
    ...(r.reports.length ? r.reports.map((p) => `- ${when(p.at)}, #${p.seq}: ${md(p.actor ?? "unknown", 80)} `
      + `${md(p.event ?? p.log ?? p.kind, 160)}${p.feature ? ` on ${md(p.feature, 80)}` : ""}`
      + (p.identity_level ? " for one customer (who: withheld)" : "")) : ["- nothing"]),
    "", "## Alerts", "",
    ...(r.alerts.length ? r.alerts.map((a) => `- ${when(a.at)}, #${a.seq}: **${plain(a.code)}** (${plain(a.severity)}): `
      + plain(a.title)) : ["- none"]),
    "", "## Verdict", "",
    ...r.problems.map((p) => `- ✗ ${plain(p)}`),
    r.complete ? "- ✓ complete: nothing about this environment in that window was left out" : "- ✗ incomplete: see above",
  ];
}
