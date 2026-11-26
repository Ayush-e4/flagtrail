// Experiment proofs, checked against the Python vectors: same verdict, word for word.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import * as ft from "../dist/index.js";
import { clone } from "./helpers.js";

const v = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/experiment.json", import.meta.url)), "utf8"));
const KEY = v.verifier;
const proofError = (code) => (err) => err instanceof ft.ProofError && err.code === code;
const byName = (name) => v.cases.find((c) => c.name === name);

// The verdict in Python's field names, so the two can be compared whole.
const asPython = (r) => ({
  format: ft.EXPERIMENT_FORMAT, origin: r.origin, signed_size: r.signedSize, experiment: r.experiment,
  environment: r.environment, window: r.window, registered: r.registered, pre_registered: r.preRegistered,
  started: r.started, ended: r.ended, plan: r.plan, served_at_start: r.servedAtStart, served: r.served,
  events: r.events, deviations: r.deviations, complete: r.complete, problems: r.problems, clean: r.clean,
  entries_checked: r.entriesChecked, alerts_in_period: r.alertsInPeriod,
  covers: { from: r.covers.from, to: r.covers.to, log_end: r.covers.logEnd },
});

test("every vector gets the verdict Python gives it", () => {
  for (const c of v.cases) {
    if (c.error) {
      assert.throws(() => ft.verifyExperiment(c.bundle, KEY), ft.ProofError, c.name);
    } else {
      assert.deepEqual(asPython(ft.verifyExperiment(c.bundle, KEY, { origin: v.origin })), c.result, c.name);
    }
  }
});

test("a clean run is clean, a rigged one says why", () => {
  assert.equal(ft.verifyExperiment(byName("clean").bundle, KEY).clean, true);
  const rigged = ft.verifyExperiment(byName("rigged").bundle, KEY);
  assert.equal(rigged.clean, false);
  assert.match(rigged.deviations.join("\n"), /plan changed: hypothesis/);
  assert.match(rigged.deviations.join("\n"), /hand_placed: 0 → 1/);
  assert.equal(ft.verifyExperiment(byName("late").bundle, KEY).preRegistered, false);
  const blind = ft.verifyExperiment(byName("blind").bundle, KEY);  // overrides out of sight
  assert.equal(blind.clean, false);
  assert.match(blind.problems.join("\n"), /users placed by hand can't be counted/);
});

test("bound to the question, and to the log", () => {
  const b = byName("clean").bundle;
  const ok = { experiment: "Green button", environment: "Shop/Production" };
  assert.equal(ft.verifyExperiment(b, KEY, { expect: ok }).clean, true);
  assert.equal(ft.verifyExperiment(b, KEY, { expect: { experiment: "7", environment: "2" } }).clean, true);
  for (const wrong of [{ experiment: "8" }, { environment: "Development" }]) {
    assert.throws(() => ft.verifyExperiment(b, KEY, { expect: wrong }), proofError("EXPERIMENT_REJECTED"));
  }
  assert.throws(() => ft.verifyExperiment(b, KEY, { origin: "other/log" }), proofError("ORIGIN_MISMATCH"));
  assert.throws(() => ft.verifyExperiment({ ...clone(b), format: "x" }, KEY), proofError("UNSUPPORTED_FORMAT"));
});

test("the proof reveals no other flag, experiment or customer", () => {
  const text = JSON.stringify(byName("clean").bundle);
  for (const secret of ["carol@example.com", "Secret test", "Development"]) assert.ok(!text.includes(secret), secret);
});

const dir = mkdtempSync(join(tmpdir(), "ft-exp-"));
after(() => rmSync(dir, { recursive: true, force: true }));

test("cli: prints the verdict and exits 1 unless clean", () => {
  const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const run = (value, ...extra) => {
    const file = join(dir, "e.json");
    writeFileSync(file, JSON.stringify(value));
    return spawnSync(process.execPath, [cli, file, "--key", KEY, "--origin", v.origin, ...extra], { encoding: "utf8" });
  };
  const ok = run(byName("clean").bundle);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /experiment 7 "Green button"/);
  assert.match(ok.stdout, /split at the start: "blue" 50% \/ "green" 50%, for 100.0% of identities/);
  assert.match(ok.stdout, /✓ CLEAN/);
  const bad = run(byName("rigged").bundle);
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /✗ NOT CLEAN/);
  assert.match(bad.stdout, /plan changed/);
  const other = run(byName("clean").bundle, "--experiment", "8");
  assert.equal(other.status, 1);
  assert.match(other.stdout + other.stderr, /this proof is about experiment 7/);
});
