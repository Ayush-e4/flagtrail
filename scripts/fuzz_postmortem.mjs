// The TypeScript half of fuzz_postmortem.py: verify every mutant, compare with Python.
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";

import * as ft from "../js/dist/index.js";

const { verifier, cases } = JSON.parse(readFileSync(process.argv[2], "utf8"));
const asPython = (r) => ({
  format: ft.POSTMORTEM_FORMAT, origin: r.origin, signed_size: r.signedSize, environment: r.environment,
  window: r.window, covers: { from: r.covers.from, to: r.covers.to, log_end: r.covers.logEnd },
  changes: r.changes, reports: r.reports, alerts: r.alerts, alerts_elsewhere: r.alertsElsewhere,
  summary: r.summary, baseline: r.baseline, complete: r.complete, problems: r.problems,
  entries_checked: r.entriesChecked,
});
let differ = 0;
for (const c of cases) {
  let got;
  try {
    got = asPython(ft.verifyPostmortem(c.bundle, verifier));
  } catch (err) {
    if (!(err instanceof ft.ProofError)) got = { crash: String(err) };
    else got = { error: true };
  }
  const want = c.error ? { error: true } : c.result;
  if (!isDeepStrictEqual(got, want)) {
    if (differ++ < 5) {
      console.log(JSON.stringify({ window: c.bundle.window, env: c.bundle.environment_id,
        py: want.error ? "error" : want.problems, js: got.error ? "error" : got.crash ?? got.problems }));
    }
  }
}
console.log(`${differ} of ${cases.length} differ from Python`);
process.exit(differ ? 1 : 0);
