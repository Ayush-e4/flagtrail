import assert from "node:assert/strict";
import { test } from "node:test";

import * as ft from "../dist/index.js";
import { consistencyProof, makeLeaves, otherSigner, signCheckpoint, vectorSigner } from "./helpers.js";

const ORIGIN = "witness.flagtrail.dev/test";
const KEY = vectorSigner.verifier;
const leaves = makeLeaves(9);
const cp = (n, root = ft.rootFromLeaves(leaves.slice(0, n)), signer = vectorSigner) =>
  signCheckpoint(ORIGIN, n, root, signer);
const proof = (m, n) => consistencyProof(m, leaves.slice(0, n)).map(ft.encodeBase64);
const check = (latest, held, extra = {}) =>
  ft.witnessCheckpoint({ latest, held, keys: KEY, origin: ORIGIN, ...extra });

test("witness: first, unchanged, extended", () => {
  const first = check(cp(4), null);
  assert.equal(first.code, "FIRST_SEEN");
  assert.equal(first.accept, cp(4));
  assert.equal(check(cp(4), cp(4)).code, "UNCHANGED");
  const need = check(cp(7), cp(4));
  assert.equal(need.code, "PROOF_REQUIRED");
  assert.deepEqual(need.proofRange, { from: 4, to: 7 });
  const done = check(cp(7), cp(4), { proof: proof(4, 7) });
  assert.ok(done.ok);
  assert.equal(done.code, "EXTENDED");
  assert.equal(done.size, 7);
});

test("witness: rollback, fork and re-signed rewrite fail", () => {
  assert.equal(check(cp(3), cp(5)).code, "LOG_ROLLED_BACK");
  const forked = cp(5, new Uint8Array(32).fill(9));
  assert.equal(check(forked, cp(5)).code, "HISTORY_REWRITTEN");
  const rewritten = cp(8, new Uint8Array(32).fill(1));
  const r = check(rewritten, cp(5), { proof: proof(5, 8) });
  assert.equal(r.ok, false);
  assert.equal(r.code, "HISTORY_REWRITTEN");
  assert.equal(r.accept, undefined);
  assert.equal(check(cp(8), cp(5), { proof: ["AAAA"] }).code, "HISTORY_REWRITTEN");
});

test("witness: untrusted key, wrong origin, unreadable state", () => {
  assert.equal(check(cp(4, undefined, otherSigner), null).code, "CHECKPOINT_FORGED");
  assert.equal(ft.witnessCheckpoint({ latest: cp(4), held: null, keys: KEY, origin: "evil/log" }).code, "ORIGIN_MISMATCH");
  assert.equal(check(cp(4), "garbage").code, "WITNESS_UNREADABLE");
  assert.throws(() => ft.witnessCheckpoint({ latest: cp(4), held: null, keys: KEY, origin: "" }), TypeError);
});

test("witness cli: refuses to share a state file with a running witness", async () => {
  const { spawnSync } = await import("node:child_process");
  const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const dir = mkdtempSync(join(tmpdir(), "ft-witness-"));
  try {
    const state = join(dir, "w");
    writeFileSync(state + ".jslock", "");
    const cli = fileURLToPath(new URL("../dist/cli.js", import.meta.url));  // .pathname breaks on Windows
    const r = spawnSync(process.execPath, [cli, "witness", "--url", "http://127.0.0.1:9", "--state", state,
      "--key", KEY, "--origin", ORIGIN], { encoding: "utf8" });
    assert.equal(r.status, 2);
    assert.match(r.stderr, /another witness is using/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
