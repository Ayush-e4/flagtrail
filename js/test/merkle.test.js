import assert from "node:assert/strict";
import { test } from "node:test";

import * as ft from "../dist/index.js";
import { consistencyProof, hex, ledger, makeLeaves, path } from "./helpers.js";

const leaves = ledger.entries.map((e) => ft.leafHash(e));

test("ledger.json: every root reproduces (sizes 0..7)", () => {
  assert.equal(ledger.roots.length, 8);
  ledger.roots.forEach((root, size) => assert.equal(hex(ft.rootFromLeaves(leaves.slice(0, size))), root));
});

test("empty root, leaf and node hashing", () => {
  assert.equal(hex(ft.EMPTY_ROOT), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert.deepEqual(ft.leafHash(new TextEncoder().encode(ledger.entries[0])), leaves[0]);
  assert.equal(hex(ft.nodeHash(leaves[0], leaves[1])), ledger.roots[2]);
  assert.throws(() => ft.nodeHash(leaves[0], new Uint8Array(31)), RangeError);
  assert.throws(() => ft.leafHash("\ud800"), SyntaxError);
  assert.throws(() => ft.rootFromLeaves([new Uint8Array(1)]), RangeError);
});

test("inclusion: every (index, size) up to 40 leaves verifies", () => {
  const all = makeLeaves(40);
  for (let size = 1; size <= all.length; size++) {
    const tree = all.slice(0, size);
    const root = ft.rootFromLeaves(tree);
    for (let i = 0; i < size; i++) {
      const proof = path(i, tree);
      assert.ok(ft.verifyInclusion(tree[i], i, size, proof, root), `${i}/${size}`);
      if (size > 1) assert.ok(!ft.verifyInclusion(tree[i], (i + 1) % size, size, proof, root), `wrong index ${i}/${size}`);
      if (proof.length > 0) {
        assert.ok(!ft.verifyInclusion(tree[i], i, size, proof.slice(1), root), "truncated proof");
        assert.ok(!ft.verifyInclusion(tree[i], i, size, [...proof, root], root), "extended proof");
      }
    }
  }
});

test("inclusion: rejects bad inputs", () => {
  const tree = makeLeaves(5);
  const root = ft.rootFromLeaves(tree);
  const proof = path(2, tree);
  assert.ok(ft.verifyInclusion(tree[2], 2, 5, proof, root));
  assert.ok(!ft.verifyInclusion(tree[3], 2, 5, proof, root), "wrong leaf");
  // The size is only bound to the root by the signed checkpoint: sizes 6 and 8
  // give the same proof shape for index 2 as size 5, so they pass here by design.
  assert.ok(!ft.verifyInclusion(tree[2], 2, 3, proof, root), "wrong size (shape differs)");
  assert.ok(!ft.verifyInclusion(tree[2], 2, 4, proof, root), "wrong size (proof too long)");
  assert.ok(!ft.verifyInclusion(tree[2], 5, 5, proof, root), "index == size");
  assert.ok(!ft.verifyInclusion(tree[2], 2, 5, proof, tree[0]), "wrong root");
  assert.ok(!ft.verifyInclusion(tree[2], 2, 5, [proof[0], new Uint8Array(31)], root), "short hash");
  assert.ok(!ft.verifyInclusion(tree[2], 2, 5, proof, root.slice(1)), "short root");
  const tampered = proof.map((p) => p.slice());
  tampered[1][0] ^= 1;
  assert.ok(!ft.verifyInclusion(tree[2], 2, 5, tampered, root), "tampered proof hash");
  assert.ok(!ft.verifyInclusion(tree[0], 0, 0, [], ft.EMPTY_ROOT), "empty tree has no leaves");
  assert.throws(() => ft.verifyInclusion(tree[2], -1, 5, proof, root), TypeError);
  assert.throws(() => ft.verifyInclusion(tree[2], 1.5, 5, proof, root), TypeError);
  assert.throws(() => ft.verifyInclusion(tree[2], 2, 2 ** 53, proof, root), TypeError);
  assert.throws(() => ft.verifyInclusion("x", 2, 5, proof, root), TypeError);
});

test("inclusion: large indices do not overflow 32-bit arithmetic", () => {
  // A single-leaf tree proven at size 2^40 cannot verify with an empty proof.
  assert.ok(!ft.verifyInclusion(ft.EMPTY_ROOT, 2 ** 40, 2 ** 40 + 1, [], ft.EMPTY_ROOT));
  assert.ok(!ft.verifyInclusion(ft.EMPTY_ROOT, 2 ** 52, 2 ** 53 - 1, new Array(53).fill(ft.EMPTY_ROOT), ft.EMPTY_ROOT));
});

test("consistency: every (old, new) up to 40 leaves verifies", () => {
  const all = makeLeaves(40);
  for (let n = 0; n <= all.length; n++) {
    const newRoot = ft.rootFromLeaves(all.slice(0, n));
    for (let m = 0; m <= n; m++) {
      const oldRoot = ft.rootFromLeaves(all.slice(0, m));
      const proof = consistencyProof(m, all.slice(0, n));
      assert.ok(ft.verifyConsistency(m, n, oldRoot, newRoot, proof), `${m} -> ${n}`);
      if (m > 0 && m < n) {
        assert.ok(!ft.verifyConsistency(m, n, newRoot, newRoot, proof), `wrong old root ${m} -> ${n}`);
        assert.ok(!ft.verifyConsistency(m, n, oldRoot, oldRoot, proof), `wrong new root ${m} -> ${n}`);
        assert.ok(!ft.verifyConsistency(m, n, oldRoot, newRoot, proof.slice(0, -1)), `truncated ${m} -> ${n}`);
        assert.ok(!ft.verifyConsistency(m, n, oldRoot, newRoot, [...proof, oldRoot]), `extended ${m} -> ${n}`);
        if (n - m > 1) assert.ok(!ft.verifyConsistency(m + 1, n, oldRoot, newRoot, proof), `wrong size ${m} -> ${n}`);
      }
    }
  }
});

test("consistency: edge cases mirror merkle.py", () => {
  const tree = makeLeaves(8);
  const r4 = ft.rootFromLeaves(tree.slice(0, 4));
  const r8 = ft.rootFromLeaves(tree);
  assert.ok(ft.verifyConsistency(4, 4, r4, r4, []));
  assert.ok(!ft.verifyConsistency(4, 4, r4, r8, []), "same size, different roots");
  assert.ok(!ft.verifyConsistency(4, 4, r4, r4, [r4]), "same size, non-empty proof");
  assert.ok(!ft.verifyConsistency(8, 4, r8, r4, consistencyProof(4, tree)), "shrinking log");
  assert.ok(!ft.verifyConsistency(4, 8, r4, r8, []), "missing proof");
  assert.ok(!ft.verifyConsistency(0, 8, ft.EMPTY_ROOT, r8, [r8]), "empty tree, non-empty proof");
  assert.throws(() => ft.verifyConsistency(-1, 8, r4, r8, []), TypeError);
});

test("merkle: a consistency proof from size 0 needs the empty root", () => {
  const junk = new Uint8Array(32).fill(7);
  assert.equal(ft.verifyConsistency(0, 0, junk, junk, []), false);
  assert.equal(ft.verifyConsistency(0, 0, ft.EMPTY_ROOT, ft.EMPTY_ROOT, []), true);
});
