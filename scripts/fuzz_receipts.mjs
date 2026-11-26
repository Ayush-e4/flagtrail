// The TypeScript half of fuzz_receipts.py: verify every receipt, compare with Python.
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";

import * as ft from "../js/dist/index.js";

const { verifier, cases } = JSON.parse(readFileSync(process.argv[2], "utf8"));
const asPython = (r) => ({
  format: ft.RECEIPT_FORMAT, origin: r.origin, signed_size: r.signedSize, identity: r.identity, flag: r.flag,
  environment: r.environment, window: r.window, served: r.served, traits_used: r.traitsUsed,
  traits_unstated: r.traitsUnstated, complete: r.complete, problems: r.problems,
  entries_checked: r.entriesChecked, alerts_in_period: r.alertsInPeriod,
  covers: { from: r.covers.from, to: r.covers.to, log_end: r.covers.logEnd },
});
let differ = 0;
for (const c of cases) {
  let got;
  try {
    got = asPython(ft.verifyReceipt(c.bundle, verifier));
  } catch (err) {
    got = { error: String(err) };
  }
  if (!isDeepStrictEqual(got, c.result)) {
    if (differ++ < 5) {
      console.log(JSON.stringify({ identity: c.bundle.identity, py: c.result.served, problems: c.result.problems, js: got.served ?? got, jsProblems: got.problems }));
    }
  }
}
console.log(`${differ} of ${cases.length} differ from Python`);
process.exit(differ ? 1 : 0);
