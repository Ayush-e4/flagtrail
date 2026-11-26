// Receipts, checked against the Python vectors: same verdict, word for word.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import * as ft from "../dist/index.js";

const v = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/receipt.json", import.meta.url)), "utf8"));
const KEY = v.verifier;
const expand = (b) => ({ ...b, attestation: structuredClone(v.attestations[Number(b.attestation.slice(1))]) });
const byName = (prefix) => v.cases.find((c) => c.name.startsWith(prefix));

// The verdict in Python's field names, so the two can be compared whole.
const asPython = (r) => ({
  format: ft.RECEIPT_FORMAT, origin: r.origin, signed_size: r.signedSize, identity: r.identity, flag: r.flag,
  environment: r.environment, window: r.window, served: r.served, traits_used: r.traitsUsed,
  traits_unstated: r.traitsUnstated, complete: r.complete, problems: r.problems,
  entries_checked: r.entriesChecked, alerts_in_period: r.alertsInPeriod,
  covers: { from: r.covers.from, to: r.covers.to, log_end: r.covers.logEnd },
});

test("every vector gets the verdict Python gives it", () => {
  for (const c of v.cases) {
    if (c.error) {
      assert.throws(() => ft.verifyReceipt(expand(c.bundle), KEY), ft.ProofError, c.name);
    } else {
      assert.deepEqual(asPython(ft.verifyReceipt(expand(c.bundle), KEY, { origin: v.origin })), c.result, c.name);
    }
  }
});

test("an override is shown, and can't be hidden or borrowed", () => {
  const pinned = ft.verifyReceipt(expand(byName("pinned-1").bundle), KEY);
  assert.equal(pinned.served[0].served.reason, "IDENTITY_OVERRIDE");
  assert.equal(pinned.complete, true);
  for (const name of ["withheld", "someone_elses_proof", "no_proof"]) {
    const r = ft.verifyReceipt(expand(byName(name).bundle), KEY);
    assert.equal(r.complete, false, name);
    assert.equal(r.served[0].served, null, name);
  }
});

test("bound to the question", () => {
  const b = expand(byName("anon-1").bundle);
  assert.equal(ft.verifyReceipt(b, KEY, { expect: { identity: "anon-1", flag: "pricing", environment: "Shop/Production" } }).flag, "pricing");
  for (const wrong of [{ identity: "anon-2" }, { flag: "secret_flag" }, { environment: "Development" }]) {
    assert.throws(() => ft.verifyReceipt(b, KEY, { expect: wrong }), (e) => e instanceof ft.ProofError && e.code === "RECEIPT_REJECTED");
  }
});

test("a receipt reveals no other identity or flag", () => {
  const text = JSON.stringify(expand(byName("anon-1").bundle));
  for (const secret of ["pinned-1", "pinned-2", "legacy", "secret_flag\"", "vip\""]) assert.ok(!text.includes(secret), secret);
});

test("flagsmith's percentage hashing", () => {
  // flag_engine.utils.hashing.get_hashed_percentage_for_object_ids([12, 93]), run in Python
  assert.equal(ft.hashedPercentage(["12", "93"]).toFixed(6), "27.655531");
});
