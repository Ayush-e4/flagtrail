// Format v2: selective disclosure and attestations, checked against the Python vectors.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import * as ft from "../dist/index.js";
import { clone } from "./helpers.js";

const v2 = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/disclosure.json", import.meta.url)), "utf8"));
const KEY = v2.verifier;
const proofError = (code) => (err) => err instanceof ft.ProofError && err.code === code;

test("openView agrees with Python on every vector", () => {
  for (const c of v2.open_view) {
    if (c.error) {
      assert.throws(() => ft.openView(c.committed, c.disclosures), proofError("DISCLOSURE_REJECTED"), JSON.stringify(c.disclosures));
    } else {
      const { view, redacted } = ft.openView(c.committed, c.disclosures);
      assert.deepEqual(view, c.view);
      assert.deepEqual(redacted, c.redacted);
    }
  }
});

test("a disclosed __proto__ key is data, not a prototype", () => {
  const c = v2.open_view.find((x) => !x.error && x.disclosures.length === 2 && x.disclosures.some((d) => d.includes("__proto__")));
  const { view } = ft.openView(c.committed, c.disclosures);
  assert.ok(Object.prototype.hasOwnProperty.call(view, "__proto__"));
  assert.equal(Object.getPrototypeOf(view), Object.prototype);
});

test("v2 inclusion bundles: full and partial disclosure", () => {
  for (const { bundle, entry } of v2.inclusion) {
    const r = ft.verifyInclusionBundle(bundle, KEY, { origin: v2.origin });
    assert.deepEqual({ ...r.entry, redacted: r.redacted }, entry);
  }
  const partial = v2.inclusion[1].bundle;
  assert.ok(!JSON.stringify(partial).includes("alice"));
  const forged = clone(partial);
  const [salt] = JSON.parse(forged.disclosures.find((d) => d.includes("Production")));
  forged.disclosures = forged.disclosures.map((d) => d.includes("Production") ? ft.canonicalize([salt, "environment", "Development"]) : d);
  assert.throws(() => ft.verifyInclusionBundle(forged, KEY), proofError("DISCLOSURE_REJECTED"));
  const none = clone(partial);
  none.disclosures = null;
  assert.throws(() => ft.verifyInclusionBundle(none, KEY), proofError("DISCLOSURE_REJECTED"));
});

test("attestation: same timeline as Python", () => {
  const r = ft.verifyAttestation(v2.attestation.bundle, KEY, { origin: v2.origin });
  const py = v2.attestation.result;
  assert.equal(r.complete, py.complete);
  assert.deepEqual(r.timeline, py.timeline);
  assert.deepEqual(r.problems, py.problems);
  assert.deepEqual(r.environment, py.environment);
  assert.deepEqual(r.covers, { from: py.covers.from, to: py.covers.to, logEnd: py.covers.log_end });
  assert.equal(r.entriesChecked, py.entries_checked);
  assert.equal(r.signedSize, py.signed_size);
  assert.equal(r.alertsInPeriod, py.alerts_in_period);
  assert.deepEqual(r.window, py.window);
});

test("attestation: gaps, withholding and swaps are caught as Python catches them", () => {
  for (const b of v2.broken_attestations) {
    if (b.error) {
      assert.throws(() => ft.verifyAttestation(b.bundle, KEY), (e) => e instanceof ft.ProofError, b.name);
    } else {
      assert.equal(ft.verifyAttestation(b.bundle, KEY).complete, b.complete, b.name);
    }
  }
  assert.throws(() => ft.verifyAttestation({ ...v2.attestation.bundle, entries: [] }, KEY), proofError("ATTESTATION_REJECTED"));
  assert.throws(() => ft.verifyAttestation(v2.attestation.bundle, KEY, { origin: "other/log" }), proofError("ORIGIN_MISMATCH"));
  const w = v2.attestation.result.window;
  const ok = { flag: "kill", environment: "Shop/Production", from: w.from, to: w.to };
  assert.equal(ft.verifyAttestation(v2.attestation.bundle, KEY, { expect: ok }).complete, true);
  assert.equal(ft.verifyAttestation(v2.attestation.bundle, KEY, { expect: { ...ok, environment: "2", from: "2026-11-26T00:00:01Z" } }).complete, true);
  for (const wrong of [{ flag: "other" }, { environment: "Development" }, { from: "2026-11-26T00:00:00Z" }, { to: null }]) {
    assert.throws(() => ft.verifyAttestation(v2.attestation.bundle, KEY, { expect: { ...ok, ...wrong } }), proofError("ATTESTATION_REJECTED"), JSON.stringify(wrong));
  }
});

const dir = mkdtempSync(join(tmpdir(), "flagtrail-v2-"));
after(() => rmSync(dir, { recursive: true, force: true }));

test("cli: attestations and partial proofs", () => {
  const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));
  const run = (value) => {
    const file = join(dir, "b.json");
    writeFileSync(file, JSON.stringify(value));
    return spawnSync(process.execPath, [cli, file, "--key", KEY, "--origin", v2.origin], { encoding: "utf8" });
  };
  const ok = run(v2.attestation.bundle);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /signed history of "kill"/);
  assert.match(ok.stdout, /✓ complete/);
  assert.match(ok.stdout, /withheld: identity_overrides/);
  const withheld = run(v2.broken_attestations.find((b) => b.name === "withheld").bundle);
  assert.equal(withheld.status, 1);
  assert.match(withheld.stdout, /INCOMPLETE/);
  const partial = run(v2.inclusion[1].bundle);
  assert.equal(partial.status, 0, partial.stderr);
  assert.match(partial.stdout, /withheld: {3}3 field\(s\) of state\.flags\.kill/);
});
