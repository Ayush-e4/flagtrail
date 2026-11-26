import assert from "node:assert/strict";
import { test } from "node:test";

import { hasNonIntegerNumber } from "../dist/fields.js";
import * as ft from "../dist/index.js";
import { clone, flipBase64, hex, ledger, otherSigner, path, signCheckpoint, vectorSigner } from "./helpers.js";

const KEY = ledger.verifier;
const proofError = (code) => (err) => err instanceof ft.ProofError && err.code === code;

/** Build and sign a fresh inclusion bundle over arbitrary entry texts. */
function makeInclusion(entries, index, origin = "test.example/log") {
  const leaves = entries.map((e) => ft.leafHash(e));
  const note = signCheckpoint(origin, entries.length, ft.rootFromLeaves(leaves));
  return {
    format: "flagtrail-inclusion-v1", origin, index, tree_size: entries.length, entry: entries[index],
    proof: path(index, leaves).map(ft.encodeBase64), checkpoint: note,
  };
}

test("ledger.json: every inclusion bundle verifies", () => {
  assert.equal(ledger.inclusion.length, 7);
  ledger.inclusion.forEach((bundle, i) => {
    const r = ft.verifyInclusionBundle(bundle, KEY);
    assert.equal(r.kind, "inclusion");
    assert.equal(r.index, i);
    assert.equal(r.treeSize, 7);
    assert.equal(r.body, ledger.entries[i]);
    assert.deepEqual(r.entry, JSON.parse(ledger.entries[i]));
    assert.equal(hex(r.checkpoint.root), ledger.roots[7]);
    assert.equal(r.checkpoint.verifiedBy[0].name, "flagtrail-vectors");
    assert.deepEqual(ft.verifyInclusionBundle(JSON.stringify(bundle), [KEY]).entry, r.entry, "JSON text input");
    assert.equal(ft.verifyBundle(bundle, KEY, { origin: ledger.origin }).kind, "inclusion");
  });
});

test("ledger.json: every consistency bundle verifies", () => {
  assert.equal(ledger.consistency.length, 7);
  ledger.consistency.forEach((bundle, i) => {
    const r = ft.verifyConsistencyBundle(bundle, KEY);
    assert.deepEqual([r.kind, r.origin, r.oldSize, r.newSize], ["consistency", ledger.origin, i + 1, 7]);
    assert.equal(hex(r.old.root), ledger.roots[i + 1]);
    assert.equal(ft.verifyBundle(JSON.stringify(bundle), [KEY]).kind, "consistency");
  });
});

test("inclusion: tampered entry is rejected", () => {
  const b = clone(ledger.inclusion[3]);
  b.entry = b.entry.replace('"enabled":false', '"enabled":true');
  assert.throws(() => ft.verifyInclusionBundle(b, KEY), proofError("INCLUSION_FAILED"));
  const swapped = clone(ledger.inclusion[3]);
  swapped.entry = ledger.inclusion[4].entry; // a genuine entry, but from another position
  assert.throws(() => ft.verifyInclusionBundle(swapped, KEY), proofError("INDEX_MISMATCH"));
});

test("inclusion: tampered proof hash is rejected", () => {
  for (let j = 0; j < ledger.inclusion[3].proof.length; j++) {
    const b = clone(ledger.inclusion[3]);
    b.proof[j] = flipBase64(b.proof[j], 31);
    assert.throws(() => ft.verifyInclusionBundle(b, KEY), proofError("INCLUSION_FAILED"), `hash ${j}`);
  }
  const reordered = clone(ledger.inclusion[3]);
  reordered.proof.reverse();
  assert.throws(() => ft.verifyInclusionBundle(reordered, KEY), proofError("INCLUSION_FAILED"));
  const dropped = clone(ledger.inclusion[3]);
  dropped.proof.pop();
  assert.throws(() => ft.verifyInclusionBundle(dropped, KEY), proofError("INCLUSION_FAILED"));
});

test("inclusion: wrong or missing key is rejected", () => {
  const b = ledger.inclusion[0];
  assert.throws(() => ft.verifyInclusionBundle(b, otherSigner.verifier), proofError("UNTRUSTED_CHECKPOINT"));
  assert.throws(() => ft.verifyInclusionBundle(b, []), proofError("UNTRUSTED_CHECKPOINT"));
  assert.throws(() => ft.verifyInclusionBundle(b, "not a key"), proofError("MALFORMED_KEY"));
  const forged = clone(b);
  forged.checkpoint = signCheckpoint(ledger.origin, 7, ft.decodeBase64(ft.openNote(b.checkpoint).text.split("\n")[2]), otherSigner);
  assert.throws(() => ft.verifyInclusionBundle(forged, KEY), proofError("UNTRUSTED_CHECKPOINT"));
});

test("inclusion: wrong index or tree size is rejected", () => {
  const b = clone(ledger.inclusion[2]);
  b.index = 3;
  assert.throws(() => ft.verifyInclusionBundle(b, KEY), proofError("INDEX_MISMATCH"));
  const both = clone(ledger.inclusion[2]);
  both.index = 3;
  both.entry = both.entry.replace('"seq":2', '"seq":3');
  assert.throws(() => ft.verifyInclusionBundle(both, KEY), proofError("INCLUSION_FAILED"));
  const size = clone(ledger.inclusion[2]);
  size.tree_size = 6;
  assert.throws(() => ft.verifyInclusionBundle(size, KEY), proofError("INDEX_MISMATCH"));
  const out = makeInclusion(['{"seq":0}', '{"seq":1}'], 1);
  out.index = 2;
  out.entry = '{"seq":2}';
  assert.throws(() => ft.verifyInclusionBundle(out, KEY), proofError("INCLUSION_FAILED"));
});

test("inclusion: non-canonical entry is rejected", () => {
  const variants = [
    (e) => e.replace('{"at"', '{ "at"'),
    (e) => e.replace('"v":1}', '"v":1.0}'),
    (e) => e.replace('"seq":3,"v":1}', '"v":1,"seq":3}'),
    (e) => e.replace('"seq":3', '"seq":3,"seq":3'),
    (e) => e.replace('"flag":"f3"', '"flag":"\\u0066\\u0033"'),
    (e) => e + "\n",
    (e) => e.slice(0, -1),
  ];
  for (const change of variants) {
    const b = clone(ledger.inclusion[3]);
    b.entry = change(b.entry);
    assert.notEqual(b.entry, ledger.inclusion[3].entry);
    assert.throws(() => ft.verifyInclusionBundle(b, KEY), proofError("NON_CANONICAL_ENTRY"), b.entry);
  }
  const lone = makeInclusion(['{"seq":0,"x":"\\ud800"}'], 0);
  assert.throws(() => ft.verifyInclusionBundle(lone, KEY), proofError("NON_CANONICAL_ENTRY"));
  const big = makeInclusion(['{"seq":0,"x":12345678901234567890}'], 0);
  assert.throws(() => ft.verifyInclusionBundle(big, KEY), proofError("NON_CANONICAL_ENTRY"));
});

test("inclusion: entry must be a JSON object, seq must be the number index", () => {
  assert.throws(() => ft.verifyInclusionBundle(makeInclusion(["[0]"], 0), KEY), proofError("MALFORMED_BUNDLE"));
  assert.throws(() => ft.verifyInclusionBundle(makeInclusion(['{"seq":"0"}'], 0), KEY), proofError("INDEX_MISMATCH"));
  assert.throws(() => ft.verifyInclusionBundle(makeInclusion(['{"seq":0}', '{"seq":true}'], 1), KEY),
    proofError("INDEX_MISMATCH"));
  assert.equal(ft.verifyInclusionBundle(makeInclusion(['{"seq":0,"v":1}', '{"seq":1,"v":1}', '{"seq":2,"v":1}'], 2), KEY).index, 2);
  assert.throws(() => ft.verifyInclusionBundle(makeInclusion(['{"seq":0}'], 0), KEY), proofError("UNSUPPORTED_FORMAT"));
  assert.throws(() => ft.verifyInclusionBundle(makeInclusion(['{"seq":0,"v":3}'], 0), KEY), proofError("UNSUPPORTED_FORMAT"));
});

test("inclusion: origins must agree", () => {
  const b = clone(ledger.inclusion[1]);
  b.origin = "evil.example/log";
  assert.throws(() => ft.verifyInclusionBundle(b, KEY), proofError("ORIGIN_MISMATCH"));
  assert.throws(() => ft.verifyInclusionBundle(ledger.inclusion[1], KEY, { origin: "other/log" }), proofError("ORIGIN_MISMATCH"));
});

test("inclusion: malformed bundles are rejected", () => {
  const good = ledger.inclusion[0];
  const cases = [
    [null, "MALFORMED_BUNDLE"], ["{", "MALFORMED_BUNDLE"], [[good], "MALFORMED_BUNDLE"],
    [{ ...good, format: "flagtrail-consistency-v1" }, "UNSUPPORTED_FORMAT"], [{ ...good, format: undefined }, "UNSUPPORTED_FORMAT"],
    [{ ...good, index: "0" }, "MALFORMED_BUNDLE"], [{ ...good, index: -1 }, "MALFORMED_BUNDLE"], [{ ...good, index: 0.5 }, "MALFORMED_BUNDLE"],
    [{ ...good, tree_size: 2 ** 53 }, "MALFORMED_BUNDLE"], [{ ...good, entry: {} }, "MALFORMED_BUNDLE"],
    [{ ...good, proof: "x" }, "MALFORMED_BUNDLE"], [{ ...good, proof: [1] }, "MALFORMED_BUNDLE"],
    [{ ...good, proof: ["AAAA"] }, "MALFORMED_BUNDLE"], [{ ...good, proof: [good.proof[0].slice(0, -1)] }, "MALFORMED_BUNDLE"],
    [{ ...good, origin: undefined }, "MALFORMED_BUNDLE"], [{ ...good, checkpoint: 1 }, "MALFORMED_BUNDLE"],
    [{ ...good, checkpoint: "garbage" }, "MALFORMED_NOTE"],
  ];
  for (const [bundle, code] of cases) assert.throws(() => ft.verifyInclusionBundle(bundle, KEY), proofError(code), JSON.stringify(bundle)?.slice(0, 80));
});

test("consistency: tampering is rejected", () => {
  const b = ledger.consistency[2]; // 3 -> 7
  assert.throws(() => ft.verifyConsistencyBundle(b, otherSigner.verifier), proofError("UNTRUSTED_CHECKPOINT"));
  const swapped = { ...b, old: b.new, new: b.old };
  assert.throws(() => ft.verifyConsistencyBundle(swapped, KEY), proofError("CONSISTENCY_FAILED"));
  for (let j = 0; j < b.proof.length; j++) {
    const t = clone(b);
    t.proof[j] = flipBase64(t.proof[j], 0);
    assert.throws(() => ft.verifyConsistencyBundle(t, KEY), proofError("CONSISTENCY_FAILED"), `hash ${j}`);
  }
  const wrongOld = { ...b, old: ledger.checkpoints[3] }; // size 4, proof is for 3
  assert.throws(() => ft.verifyConsistencyBundle(wrongOld, KEY), proofError("CONSISTENCY_FAILED"));
  const fork = { ...b, old: signCheckpoint(ledger.origin, 3, new Uint8Array(32)) }; // split view
  assert.throws(() => ft.verifyConsistencyBundle(fork, KEY), proofError("CONSISTENCY_FAILED"));
  const sameSize = { ...ledger.consistency[6], proof: [b.proof[0]] };
  assert.throws(() => ft.verifyConsistencyBundle(sameSize, KEY), proofError("CONSISTENCY_FAILED"));
});

test("consistency: origins must agree, bundles must be well formed", () => {
  const b = ledger.consistency[0];
  const root1 = ft.decodeBase64(ft.openNote(b.old).text.split("\n")[2]);
  const foreign = { ...b, old: signCheckpoint("other.example/log", 1, root1, vectorSigner) };
  assert.throws(() => ft.verifyConsistencyBundle(foreign, KEY), proofError("ORIGIN_MISMATCH"));
  assert.throws(() => ft.verifyConsistencyBundle(b, KEY, { origin: "x/y" }), proofError("ORIGIN_MISMATCH"));
  assert.equal(ft.verifyConsistencyBundle(b, KEY, { origin: ledger.origin }).newSize, 7);
  assert.throws(() => ft.verifyConsistencyBundle(ledger.inclusion[0], KEY), proofError("UNSUPPORTED_FORMAT"));
  assert.throws(() => ft.verifyConsistencyBundle({ ...b, proof: undefined }, KEY), proofError("MALFORMED_BUNDLE"));
  assert.throws(() => ft.verifyConsistencyBundle({ ...b, new: null }, KEY), proofError("MALFORMED_BUNDLE"));
  assert.throws(() => ft.verifyBundle({ format: "nope" }, KEY), proofError("UNSUPPORTED_FORMAT"));
});

test("ProofError carries a code and is a FlagtrailError", () => {
  try {
    ft.verifyInclusionBundle({ ...ledger.inclusion[0], index: 1 }, KEY);
    assert.fail("should throw");
  } catch (err) {
    assert.ok(err instanceof ft.ProofError && err instanceof ft.FlagtrailError && err instanceof Error);
    assert.equal(err.name, "ProofError");
    assert.equal(err.code, "INDEX_MISMATCH");
  }
});

test("bundles: integer fields written as floats are rejected, like the Python verifier", () => {
  const text = JSON.stringify(ledger.inclusion[3]).replace('"index":3', '"index":3.0');
  assert.ok(text.includes('"index":3.0'));
  assert.throws(() => ft.verifyBundle(text, ledger.verifier), /plain integers/);
  assert.equal(hasNonIntegerNumber('{"a":true,"b":false,"c":"1.5e3","d":-12}'), false);
  assert.equal(hasNonIntegerNumber('{"a":1e3}'), true);
});
