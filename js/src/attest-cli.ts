/** The command-line attestation, as text. */

import type { AttestationResult } from "./attest.js";
import { canonicalize, type JsonValue } from "./canonical.js";

export function describeAttestation(r: AttestationResult): string[] {
  const env = `${JSON.stringify(r.environment.project)} / ${JSON.stringify(r.environment.name)} (id ${JSON.stringify(r.environment.id)})`;
  return [
    `✓ signed history of ${JSON.stringify(r.flag)} in ${env}`,
    `  from ${r.window.from} until ${r.window.to ?? "the end of the signed log"}, `
      + `${r.entriesChecked} consecutive entries checked`,
    ...r.timeline.map((p) => {
      if (!p.disclosed) return `  #${p.seq} ${p.at.slice(0, 19)}  (not disclosed)`;
      const held = p.withheld?.length ? `  [withheld: ${p.withheld.join(", ")}]` : "";
      return `  #${p.seq} ${p.at.slice(0, 19)}  ${canonicalize(p.state as JsonValue)}${held}`;
    }),
    ...(r.alertsInPeriod ? [`  ! ${r.alertsInPeriod} alert(s) were raised in this period (contents withheld; ask the operator)`] : []),
    ...r.problems.map((p) => `✗ ${JSON.stringify(p).slice(1, -1)}`),
    r.complete ? "✓ complete: no change to this flag in that period was left out" : "✗ INCOMPLETE",
  ];
}
