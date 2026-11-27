/** The command-line blast radius (mirrors cli_blast.print_blast). */

import type { BlastCount, BlastResult } from "./blast.js";

// C0/C1 controls except tab and newline, plus bidi and invisible marks (as sanitize.py).
const UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g;
const clip = (s: string, limit: number): string => (s.length <= limit ? s : `${s.slice(0, Math.max(0, limit - 1))}…`);

/** Safe for one line: unsafe characters become visible escapes, no newlines. */
export function oneline(text: unknown, limit = 1000): string {
  const esc = String(text).replace(UNSAFE, (c) => {
    const n = c.charCodeAt(0);
    return n < 0x100 ? `\\x${n.toString(16).padStart(2, "0")}` : `\\u${n.toString(16).padStart(4, "0")}`;
  });
  return clip(clip(esc, limit * 2).replace(/\r/g, "\\r").replace(/\n/g, "\\n"), limit);
}

/** Microseconds as a person reads them: 850ms, 14m 3s, 2h 5m. */
export function span(us: number): string {
  const s = Math.floor(us / 1_000_000);
  if (s < 1) return `${Math.floor(us / 1000)}ms`;
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}

const served = (o: BlastCount): string => {
  const state = o.enabled ? "on" : "off";
  return o.value === null ? state : `${state}, value ${oneline(JSON.stringify(o.value), 80)}`;
};

export function describeBlast(r: BlastResult): string[] {
  const env = r.environment;
  const w = r.window;
  const lines = [
    `✓ blast radius of ${oneline(JSON.stringify(r.flag), 120)} in ${oneline(env.project, 100)} / ${oneline(env.name, 100)} (id ${String(env.id)})`,
    `  ${r.population.identities} identities, stated by ${oneline(r.population.source, 200)}`,
    `  from ${w.from} until ${w.to ?? "the end of the signed log"}, ${r.entriesChecked} consecutive entries checked`,
    ...r.outcomes.map((o) => `  ${served(o)}: ${o.identities} identities, for up to ${span(o.longest_us)} each `
      + `(${span(o.identity_us)} in all), from ${o.first_at.slice(0, 19).replace("T", " ")}`),
    `  ${r.changed} identities were served something different during the window`,
  ];
  if (r.periods.length > 1) {
    lines.push("  periods:", ...r.periods.map((p) => `    ${p.from.slice(11, 19)} for ${span(p.us)}: `
      + p.served.map((s) => `${served(s)}: ${s.identities}`).join(" · ")
      + (p.unevaluated ? ` · unevaluated: ${p.unevaluated}` : "")));
  }
  if (r.traitsUnstated.length) {
    lines.push("  ! read by the flag's segments but not stated for every identity, so evaluated as not set: "
      + r.traitsUnstated.map((t) => oneline(t, 60)).join(", "));
  }
  if (r.alertsInPeriod) lines.push(`  ! ${r.alertsInPeriod} alert(s) were raised in this period (contents withheld)`);
  lines.push(...r.problems.map((p) => `✗ ${oneline(p, 300)}`));
  lines.push(r.complete ? "✓ complete: every identity was evaluated at every snapshot, and no override was left out"
    : "✗ incomplete: see above");
  return lines;
}
