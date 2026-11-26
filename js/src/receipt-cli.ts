/** The command-line verdict for a receipt (mirrors cli_receipt.py). */

import type { FlagResult } from "./engine.js";
import type { ReceiptResult } from "./receipt.js";

const q = (v: unknown): string => JSON.stringify(v ?? null);
const REASONS: Record<string, string> = { IDENTITY_OVERRIDE: "set for this identity by hand", DEFAULT: "the flag's default" };

function reason(s: FlagResult): string {
  const r = String(s.reason ?? "");
  if (r.startsWith("TARGETING_MATCH; segment=")) return `in segment ${r.split("=").slice(1).join("=")}`;
  if (r.startsWith("SPLIT")) return "by percentage split" + (r.includes(";") ? ` (${r.slice(r.indexOf(";") + 1).trim()})` : "");
  return REASONS[r] ?? (r || "unknown");
}

const served = (s: FlagResult | null): string =>
  s === null ? "(can't be evaluated from this snapshot)" : `${s.enabled ? "on" : "off"}, value ${q(s.value)}: ${reason(s)}`;

export function describeReceipt(r: ReceiptResult): string[] {
  const env = r.environment;
  const traits = Object.entries(r.identity.traits).map(([k, v]) => `${k}=${q(v)}`).join(", ") || "none";
  return [
    `✓ signed receipt for identity ${q(r.identity.identifier)}, flag ${q(r.flag)} in ${q(env.project)} / ${q(env.name)} (id ${String(env.id)})`,
    `  from ${r.window.from} until ${r.window.to ?? "the end of the signed log"}, ${r.entriesChecked} consecutive entries checked`,
    `  traits (stated by whoever made the receipt): ${traits}`,
    ...r.served.map((p) => `  #${p.seq} ${p.at.slice(0, 19).replace("T", " ")}  ${served(p.served)}`),
    ...(r.traitsUnstated.length ? [`  ! read by the flag's segments, but not stated, so evaluated as not set: ${r.traitsUnstated.join(", ")}`] : []),
    ...(r.alertsInPeriod ? [`  ! ${r.alertsInPeriod} alert(s) were raised in this period (contents withheld)`] : []),
    ...r.problems.map((p) => `✗ ${JSON.stringify(p).slice(1, -1)}`),
    r.complete ? "✓ complete: every snapshot in the period was evaluated, and no override for this identity was left out"
      : "✗ incomplete: see above",
  ];
}
