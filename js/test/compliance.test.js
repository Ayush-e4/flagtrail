// Change-management reports, checked against the Python vectors: the same answer, word for word.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import * as ft from "../dist/index.js";

const v = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/compliance.json", import.meta.url)), "utf8"));
const KEY = v.verifier;
const byName = (name) => v.cases.find((c) => c.name === name);
const proofError = (code) => (err) => err instanceof ft.ProofError && err.code === code;
const opts = (c) => (c.max_gap_us === undefined ? {} : { maxGapUs: c.max_gap_us });

// The result in Python's field names, so the two can be compared whole.
export const asPython = (r) => ({
  format: ft.COMPLIANCE_FORMAT, origin: r.origin, signed_size: r.signedSize, environment: r.environment,
  period: r.period, parts: r.parts, changes: r.changes, reports: r.reports, alerts: r.alerts,
  alerts_elsewhere: r.alertsElsewhere, gaps: r.gaps, max_gap_us: r.maxGapUs, entries_checked: r.entriesChecked,
  complete: r.complete, problems: r.problems, exceptions: r.exceptions, controls: r.controls, summary: r.summary,
});

test("every vector gets the answer Python gives it, and the same Markdown", () => {
  assert.ok(v.cases.length >= 15);
  for (const c of v.cases) {
    if (c.error) {
      assert.throws(() => ft.verifyCompliance(c.bundle, KEY, opts(c)), ft.ProofError, c.name);
    } else {
      const r = ft.verifyCompliance(c.bundle, KEY, { origin: v.origin, ...opts(c) });
      assert.deepEqual(asPython(r), c.result, c.name);
      assert.deepEqual(ft.describeCompliance(r), c.markdown, c.name);
    }
  }
});

test("who made each change, and the controls", () => {
  const r = ft.verifyCompliance(byName("split").bundle, KEY);
  assert.equal(r.parts > 2, true);
  assert.deepEqual(r.changes.map((c) => c.attribution), ["person", "api_key", "unknown", null]);
  assert.deepEqual(r.summary.people, ["alice@example.com"]);
  const status = Object.fromEntries(r.controls.map((c) => [c.id, c.status]));
  assert.deepEqual(status, { change_process: "exceptions", attribution: "exceptions",
    record_integrity: "exceptions", monitoring: "exceptions", approval: "not_assessed" });
});

test("bound to the question, and to the log", () => {
  const b = byName("whole").bundle;
  assert.equal(ft.verifyCompliance(b, KEY, { expect: { environment: "Shop/Production" } }).complete, true);
  for (const wrong of [{ environment: "Development" }, { from: "2026-11-26T01:00:00Z" }, { to: null }]) {
    assert.throws(() => ft.verifyCompliance(b, KEY, { expect: wrong }), proofError("COMPLIANCE_REJECTED"));
  }
  assert.throws(() => ft.verifyCompliance(b, KEY, { origin: "other/log" }), proofError("ORIGIN_MISMATCH"));
  assert.throws(() => ft.verifyCompliance({ ...b, format: "x" }, KEY), proofError("UNSUPPORTED_FORMAT"));
  assert.throws(() => ft.verifyCompliance({ ...b, parts: "x" }, KEY), proofError("COMPLIANCE_REJECTED"));
});

const dir = mkdtempSync(join(tmpdir(), "flagtrail-co-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const run = (name, ...extra) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify(byName(name).bundle));
  return spawnSync(process.execPath, [cli, file, "--key", KEY, "--origin", v.origin, ...extra], { encoding: "utf8" });
};

test("the CLI prints the report as Markdown", () => {
  const good = run("split", "--env", "Production");
  assert.equal(good.status, 0, good.stderr);
  assert.equal(good.stdout, `${byName("split").markdown.join("\n")}\n`);
  assert.equal(run("split", "--env", "Development").status, 1);
  assert.equal(run("withheld_actor").status, 1);
  assert.equal(run("dropped_part").status, 1);
});
