// Postmortems, checked against the Python vectors: the same answer, word for word.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import * as ft from "../dist/index.js";
import { clone } from "./helpers.js";

const v = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/postmortem.json", import.meta.url)), "utf8"));
const KEY = v.verifier;
const byName = (name) => v.cases.find((c) => c.name === name);
const proofError = (code) => (err) => err instanceof ft.ProofError && err.code === code;

// The result in Python's field names, so the two can be compared whole.
export const asPython = (r) => ({
  format: ft.POSTMORTEM_FORMAT, origin: r.origin, signed_size: r.signedSize, environment: r.environment,
  window: r.window, covers: { from: r.covers.from, to: r.covers.to, log_end: r.covers.logEnd },
  changes: r.changes, reports: r.reports, alerts: r.alerts, alerts_elsewhere: r.alertsElsewhere,
  summary: r.summary, baseline: r.baseline, complete: r.complete, problems: r.problems,
  entries_checked: r.entriesChecked,
});

test("every vector gets the answer Python gives it", () => {
  assert.ok(v.cases.length >= 25);
  for (const c of v.cases) {
    if (c.error) {
      assert.throws(() => ft.verifyPostmortem(c.bundle, KEY), ft.ProofError, c.name);
    } else {
      assert.deepEqual(asPython(ft.verifyPostmortem(c.bundle, KEY, { origin: v.origin })), c.result, c.name);
    }
  }
});

test("an incident: who did what, and what nobody reported", () => {
  const r = ft.verifyPostmortem(byName("incident").bundle, KEY);
  assert.equal(r.complete, true);
  assert.deepEqual(r.changes.map((c) => c.verdict), ["reported", "silent", "reported", "reported", "uncorroborated"]);
  assert.ok(r.summary.actors.includes("alice@example.com"));
  assert.ok(!JSON.stringify(r).includes("bob@example.com\",\"enabled")); // identity-level: who stays hidden
  const late = ft.verifyPostmortem(byName("explained_late").bundle, KEY);
  assert.equal(late.changes[0].verdict, "reported");
  assert.deepEqual(late.changes[0].reported_by, [2]);
  const held = ft.verifyPostmortem(byName("explained_late_withheld").bundle, KEY);
  assert.equal(held.complete, false);
  assert.equal(held.changes[0].verdict, "unexplained");
});

test("bound to the question, and to the log", () => {
  const b = byName("incident").bundle;
  const ok = { environment: "Shop/Production", from: "2026-11-26T02:00:00Z", to: "2026-11-26T02:00:30Z" };
  assert.equal(ft.verifyPostmortem(b, KEY, { expect: ok }).complete, true);
  for (const wrong of [{ environment: "Development" }, { from: "2026-11-26T01:00:00Z" }, { to: null }]) {
    assert.throws(() => ft.verifyPostmortem(b, KEY, { expect: wrong }), proofError("POSTMORTEM_REJECTED"));
  }
  assert.throws(() => ft.verifyPostmortem(b, KEY, { origin: "other/log" }), proofError("ORIGIN_MISMATCH"));
  assert.throws(() => ft.verifyPostmortem({ ...clone(b), format: "x" }, KEY), proofError("UNSUPPORTED_FORMAT"));
  assert.throws(() => ft.verifyPostmortem({ ...clone(b), entries: "x" }, KEY), proofError("POSTMORTEM_REJECTED"));
});

const dir = mkdtempSync(join(tmpdir(), "flagtrail-pm-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const run = (name, ...extra) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify(byName(name).bundle));
  return spawnSync(process.execPath, [cli, file, "--key", KEY, "--origin", v.origin, ...extra], { encoding: "utf8" });
};

test("the CLI prints the postmortem as Markdown", () => {
  const good = run("incident", "--env", "Production");
  assert.equal(good.status, 0, good.stderr);
  assert.match(good.stdout, /^# Postmortem: Shop \/ Production/);
  assert.match(good.stdout, /\*\*SILENT: nobody reported it\*\*/);
  assert.match(good.stdout, /\*\*UNCORROBORATED/);
  assert.match(good.stdout, /for one customer \(who: withheld\)/);
  assert.match(good.stdout, /✓ complete/);
  const bad = run("hide_alert");
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /✗ alert 7 does not disclose/);
  assert.equal(run("incident", "--env", "Development").status, 1);
  const json = JSON.parse(run("incident", "--json").stdout);
  assert.equal(json.kind, "postmortem");
  assert.equal(json.summary.silent, 1);
});
