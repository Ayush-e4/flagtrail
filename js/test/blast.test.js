// Blast radius, checked against the Python vectors: the same counts, word for word.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import * as ft from "../dist/index.js";

const v = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/blast.json", import.meta.url)), "utf8"));
const KEY = v.verifier;
const expand = (b) => ({ ...b, attestation: structuredClone(v.attestations[Number(b.attestation.slice(1))]) });
const byName = (name) => expand(v.cases.find((c) => c.name === name).bundle);
const proofError = (code) => (err) => err instanceof ft.ProofError && err.code === code;

// The result in Python's field names, so the two can be compared whole.
export const asPython = (r) => ({
  format: ft.BLAST_FORMAT, origin: r.origin, signed_size: r.signedSize, flag: r.flag, environment: r.environment,
  window: r.window, population: r.population, outcomes: r.outcomes, periods: r.periods, changed: r.changed,
  unevaluated: r.unevaluated, traits_used: r.traitsUsed, traits_unstated: r.traitsUnstated, complete: r.complete,
  problems: r.problems, entries_checked: r.entriesChecked, alerts_in_period: r.alertsInPeriod,
  covers: { from: r.covers.from, to: r.covers.to, log_end: r.covers.logEnd },
});

test("every vector gets the answer Python gives it", () => {
  assert.ok(v.cases.length >= 12);
  for (const c of v.cases) {
    if (c.error) {
      assert.throws(() => ft.verifyBlast(expand(c.bundle), KEY), ft.ProofError, c.name);
    } else {
      assert.deepEqual(asPython(ft.verifyBlast(expand(c.bundle), KEY, { origin: v.origin })), c.result, c.name);
    }
  }
});

test("who got what, and for how long", () => {
  const r = ft.verifyBlast(byName("closed"), KEY);
  assert.equal(r.complete, true);
  assert.deepEqual(r.periods.map((p) => p.us), [4_750_000, 10_000_000, 10_000_000, 0]);
  assert.equal(r.population.identities, 11);
  for (const [name, who] of [["no_proof", "pinned-2"], ["someone_elses_proof", "pinned-1"], ["withheld", "pinned-2"]]) {
    const bad = ft.verifyBlast(byName(name), KEY);
    assert.equal(bad.complete, false, name);
    assert.equal(bad.unevaluated, 1, name);
    assert.ok(bad.problems.every((p) => p.includes(`"${who}"`)), name);
  }
  assert.throws(() => ft.verifyBlast(byName("duplicate"), KEY), /listed twice/);
  assert.throws(() => ft.verifyBlast(byName("empty"), KEY), proofError("BLAST_REJECTED"));
  assert.throws(() => ft.verifyBlast(byName("proofs_null"), KEY), /index proofs/);
  assert.throws(() => ft.verifyBlast(byName("wrong_format"), KEY), proofError("UNSUPPORTED_FORMAT"));
  assert.throws(() => ft.verifyBlast("{", KEY), ft.ProofError);
});

test("microseconds are exact, far from 1970 too", () => {
  for (const [at, us] of [["1970-01-01T00:00:00.000001Z", 1n], ["1969-12-31T23:59:59.500000Z", -500_000n],
    ["9999-12-31T23:59:59.999999Z", 253_402_300_799_999_999n], ["2026-11-26T02:00:05.250000Z", 1_795_658_405_250_000n],
    ["0001-01-01T00:00:00.000000Z", -62_135_596_800_000_000n], ["2024-02-29T00:00:00.5Z", 1_709_164_800_500_000n]]) {
    assert.equal(ft.microseconds(at), us, at);
  }
  for (const bad of ["2023-02-29T00:00:00.000000Z", "2026-11-26T24:00:00.000000Z", "0000-01-01T00:00:00.000000Z",
    "2026-11-26T02:00:05Z", "2026-11-26 02:00:05.000000Z"]) {
    assert.throws(() => ft.microseconds(bad), TypeError, bad);
  }
});

test("bound to the question, and to the log", () => {
  const b = byName("closed");
  const ok = { flag: "pricing", environment: "Shop/Production", from: "2026-11-26T02:00:05.25Z", to: "2026-11-26T02:00:30Z" };
  assert.equal(ft.verifyBlast(b, KEY, { expect: ok }).complete, true);
  for (const wrong of [{ flag: "other" }, { environment: "Development" }, { from: "2026-11-26T02:00:00Z" }, { to: null }]) {
    assert.throws(() => ft.verifyBlast(b, KEY, { expect: wrong }), proofError("BLAST_REJECTED"));
  }
  assert.throws(() => ft.verifyBlast(b, KEY, { origin: "other/log" }), proofError("ORIGIN_MISMATCH"));
});

const dir = mkdtempSync(join(tmpdir(), "flagtrail-blast-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
const run = (name, ...extra) => {
  const file = join(dir, `${name}.json`);
  writeFileSync(file, JSON.stringify(byName(name)));
  return spawnSync(process.execPath, [cli, file, "--key", KEY, "--origin", v.origin, ...extra], { encoding: "utf8" });
};

test("the CLI prints the blast radius", () => {
  const good = run("closed", "--flag", "pricing", "--env", "Production");
  assert.equal(good.status, 0, good.stderr);
  assert.match(good.stdout, /^✓ blast radius of "pricing" in Shop \/ Production \(id 2\)/);
  assert.match(good.stdout, /11 identities, stated by vectors/);
  assert.match(good.stdout, /off, value "legacy": 1 identities, for up to 14s each \(14s in all\), from 2026-11-26 02:00:05/);
  assert.match(good.stdout, /identities were served something different during the window/);
  assert.match(good.stdout, /\n {2}periods:\n {4}02:00:05 for 4s: /);
  assert.match(good.stdout, /✓ complete: every identity was evaluated at every snapshot/);
  const bad = run("withheld");
  assert.equal(bad.status, 1);
  assert.match(bad.stdout, /✗ snapshot 0 withholds identity "pinned-2"'s override/);
  assert.match(bad.stdout, /✗ incomplete: see above/);
  assert.equal(run("closed", "--flag", "other").status, 1);
  const json = JSON.parse(run("open", "--json").stdout);
  assert.equal(json.kind, "blast");
  assert.equal(json.ok, true);
  assert.equal(json.window.to, null);
});
