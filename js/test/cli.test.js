import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import { fileURLToPath } from "node:url";

import { clone, ledger, otherSigner } from "./helpers.js";

const dist = fileURLToPath(new URL("../dist/", import.meta.url));
const cli = join(dist, "cli.js");
const dir = mkdtempSync(join(tmpdir(), "flagtrail-cli-"));
after(() => rmSync(dir, { recursive: true, force: true }));

function write(name, value) {
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(value));
  return file;
}

const ORIGIN = "vectors.flagtrail.dev/v1";
const run = (args, input, origin = ORIGIN) =>
  spawnSync(process.execPath, [cli, ...args], {
    encoding: "utf8",
    input,
    env: { ...process.env, FLAGTRAIL_ORIGIN: origin },
  });

test("cli: valid inclusion and consistency bundles exit 0", () => {
  const inc = run([write("inc.json", ledger.inclusion[3]), "--key", ledger.verifier]);
  assert.equal(inc.status, 0, inc.stderr);
  assert.match(inc.stdout, /^✓ inclusion proof is valid/);
  assert.match(inc.stdout, /#3 of 7 \(flag\.updated at 2026-11-26T00:00:03\.000000Z\)/);
  const con = run([write("con.json", ledger.consistency[1]), `--key=${ledger.verifier}`]);
  assert.equal(con.status, 0, con.stderr);
  assert.match(con.stdout, /^✓ consistency proof is valid/);
  assert.match(con.stdout, /2 -> 7/);
});

test("cli: several keys, stdin input and JSON output", () => {
  const res = run(["-", "--key", otherSigner.verifier, "--key", ledger.verifier, "--json"], JSON.stringify(ledger.inclusion[0]));
  assert.equal(res.status, 0, res.stderr);
  const out = JSON.parse(res.stdout);
  assert.deepEqual([out.ok, out.kind, out.index, out.tree_size], [true, "inclusion", 0, 7]);
});

test("cli: invalid proofs exit 1 with a clear message", () => {
  const bad = clone(ledger.inclusion[3]);
  bad.entry = bad.entry.replace('"f3"', '"f9"');
  const res = run([write("bad.json", bad), "--key", ledger.verifier]);
  assert.equal(res.status, 1);
  assert.match(res.stderr, /^✗ proof is NOT valid: .*\[INCLUSION_FAILED\]/);
  const wrongKey = run([write("inc2.json", ledger.inclusion[0]), "--key", otherSigner.verifier, "--json"]);
  assert.equal(wrongKey.status, 1);
  assert.equal(JSON.parse(wrongKey.stdout).code, "UNTRUSTED_CHECKPOINT");
  const badKey = run([write("inc3.json", ledger.inclusion[0]), "--key", "nonsense"]);
  assert.equal(badKey.status, 1);
  assert.match(badKey.stderr, /MALFORMED_KEY/);
});

test("cli: usage and I/O errors exit 2", () => {
  assert.equal(run([]).status, 2);
  assert.equal(run([join(dir, "missing.json"), "--key", ledger.verifier]).status, 2);
  assert.equal(run([write("x.json", {}), "--key"]).status, 2);
  assert.equal(run([write("y.json", {}), "--key", ledger.verifier, "--bogus"]).status, 2);
  const help = run(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /^Usage: flagtrail-verify/);
});

test("library build is browser-safe: only the CLI touches Node built-ins", () => {
  const cliFiles = new Set(["cli.js", "witness-cli.js"]); // never imported by index.js
  const files = readdirSync(dist).filter((f) => f.endsWith(".js") && !cliFiles.has(f));
  assert.ok(files.includes("index.js"));
  for (const f of files) {
    const src = readFileSync(join(dist, f), "utf8").replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
    assert.doesNotMatch(src, /from\s+["']node:|require\(|\bBuffer\b|\bprocess\s*[.[]/, f); // process.env etc.
    for (const [, spec] of src.matchAll(/from\s+["']([^"']+)["']/g)) {
      assert.ok(spec.startsWith("./") || spec.startsWith("@noble/"), `${f} imports ${spec}`);
    }
  }
});

test("cli: refuses to run without an expected origin", () => {
  const res = run([write("o.json", ledger.inclusion[0]), "--key", ledger.verifier], undefined, "");
  assert.equal(res.status, 2);
  assert.match(res.stderr, /--origin/);
  const wrong = run([write("o2.json", ledger.inclusion[0]), "--key", ledger.verifier], undefined, "other/log");
  assert.equal(wrong.status, 1);
});

test("cli: receipts say what the identity was served, and why", () => {
  const rv = JSON.parse(readFileSync(fileURLToPath(new URL("../../tests/vectors/receipt.json", import.meta.url)), "utf8"));
  const bundle = (prefix) => {
    const c = rv.cases.find((x) => x.name.startsWith(prefix));
    return { ...c.bundle, attestation: rv.attestations[Number(c.bundle.attestation.slice(1))] };
  };
  const check = (name, args = []) => run([write(`${name}.json`, bundle(name)), "--key", rv.verifier, ...args], undefined, rv.origin);
  const pinned = check("pinned-1:");
  assert.equal(pinned.status, 0, pinned.stderr);
  assert.match(pinned.stdout, /^✓ signed receipt for identity "pinned-1", flag "pricing"/);
  assert.match(pinned.stdout, /traits \(stated by whoever made the receipt\): plan="enterprise"/);
  assert.match(pinned.stdout, /off, value "legacy": set for this identity by hand/);
  assert.match(pinned.stdout, /✓ complete/);
  const staff = check("anon-7:");
  assert.equal(staff.status, 1);  // its last snapshot reads another flag
  assert.match(staff.stdout, /on, value "staff": in segment staff/);
  assert.match(staff.stdout, /not stated, so evaluated as not set: app_version, beta/);
  assert.match(staff.stdout, /✗ snapshot 2 can't be evaluated/);
  const split = check("anon-1:", ["--json"]);
  assert.equal(JSON.parse(split.stdout).kind, "receipt");
  const other = check("pinned-1:", ["--identity", "pinned-2"]);
  assert.equal(other.status, 1);
  assert.match(other.stderr, /not "pinned-2" \[RECEIPT_REJECTED\]/);
  assert.equal(check("someone_elses_proof").status, 1);
});
