/** The command-line verdict for an experiment proof (mirrors cli_experiment.py). */

import type { JsonValue } from "./canonical.js";
import type { ExperimentResult } from "./experiment.js";

type Json = { readonly [key: string]: JsonValue };
const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const q = (v: unknown): string => JSON.stringify(v ?? null);
const when = (at: string | null): string => (at ? at.slice(0, 19).replace("T", " ") : "-");
const text = (v: unknown): string => (typeof v === "string" ? v : String(v));

function percent(rules: unknown): string | null {
  if (isObj(rules)) {
    if (rules["operator"] === "PERCENTAGE_SPLIT") return text(rules["value"]);
    rules = Object.values(rules);
  }
  for (const r of Array.isArray(rules) ? rules : []) {
    const found = percent(r);
    if (found) return found;
  }
  return null;
}

/** What enrolled users were served when it started, e.g. "blue" 50% / "green" 50%. */
export function split(r: ExperimentResult): string | null {
  const s = r.servedAtStart;
  const overrides = isObj(s?.flag) ? s.flag["segment_overrides"] : undefined;
  const ov = isObj(overrides) ? overrides[`experiment-${r.experiment.id}-rollout`] : undefined;
  if (!isObj(ov)) return null;
  const variants = (Array.isArray(ov["variants"]) ? ov["variants"] : []).filter(isObj)
    .map((v) => [v["value"], Number(v["weight"] ?? 0) || 0] as const);
  const rest = 100 - variants.reduce((sum, [, w]) => sum + w, 0);
  const parts = [`${q(ov["value"])} ${rest}%`, ...variants.map(([value, w]) => `${q(value)} ${w}%`)];
  const pct = s?.rollout ? percent(JSON.parse(s.rollout)) : null;
  return parts.join(" / ") + (pct ? `, for ${pct}% of identities` : "");
}

export function describeExperiment(r: ExperimentResult): string[] {
  const x = r.experiment;
  const env = r.environment;
  const plan = r.plan ?? {};
  const metrics = isObj(plan["metrics"]) ? Object.values(plan["metrics"]).filter(isObj) : [];
  const reasons = [
    ...(r.preRegistered ? [] : [`not pre-registered: flagtrail first saw it already ${text(r.registered.status)}`]),
    ...(r.started ? [] : ["it never started"]),
    ...r.deviations, ...(r.problems.length ? ["the proof is incomplete"] : []),
  ];
  const at = split(r);
  return [
    `✓ signed record of experiment ${x.id} ${q(x.name)} in ${q(env.project)} / ${q(env.name)} (id ${String(env.id)}), testing flag ${q(x.flag)}`,
    `  registered ${when(r.registered.at)} (${text(r.registered.status)}) · started ${when(r.started)} · ended ${when(r.ended)} · ${r.entriesChecked} consecutive entries checked`,
    `  hypothesis: ${q(plan["hypothesis"])}`,
    ...metrics.map((m) => `  metric: ${q(m["name"])} (${text(m["aggregation"])}), expected to ${text(m["expected_direction"]).replace(/_/g, " ")}`),
    ...(at ? [`  split at the start: ${at}`] : []),
    ...r.events.map((e) => `  ${e.deviation ? "✗" : " "} #${e.seq} ${when(e.at)}  ${e.what}`),
    `  users placed by hand (identity overrides on the flag): ${r.served?.hand_placed ?? 0}`,
    ...(r.alertsInPeriod ? [`  ! ${r.alertsInPeriod} alert(s) were raised in this period (contents withheld)`] : []),
    ...r.problems.map((p) => `✗ ${p}`),
    ...(r.clean
      ? [`✓ CLEAN: pre-registered, and neither the plan nor what users were served changed ${r.ended ? "until it completed" : "so far (still running)"}`]
      : ["✗ NOT CLEAN", ...reasons.map((why) => `    - ${why}`)]),
  ];
}
