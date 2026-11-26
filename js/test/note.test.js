import assert from "node:assert/strict";
import { test } from "node:test";

import * as ft from "../dist/index.js";
import { flipBase64, hex, ledger, otherSigner, signCheckpoint, signNote, vectorSigner } from "./helpers.js";

const isCode = (code) => (err) => err instanceof ft.NoteError && err.code === code;

test("verifier key from the vectors parses and re-encodes", () => {
  const key = ft.parseVerifierKey(ledger.verifier);
  assert.equal(key.name, "flagtrail-vectors");
  assert.equal(hex(key.keyId), "75e5a6ba");
  assert.equal(key.publicKey.length, 32);
  assert.equal(ft.encodeVerifierKey(key), ledger.verifier);
  assert.equal(vectorSigner.verifier, ledger.verifier, "seed 0..31 derives the published key");
  assert.deepEqual(ft.parseVerifierKey(`  ${ledger.verifier}\n`), key, "surrounding whitespace is ignored");
});

test("verifier key: base64 containing '+' splits on the first two '+' only", () => {
  assert.ok(ledger.verifier.split("+").length > 3, "this vector key has '+' inside its base64");
  assert.equal(ft.parseVerifierKey(ledger.verifier).name, "flagtrail-vectors");
});

test("verifier key: malformed strings are rejected", () => {
  const [name, id] = ["flagtrail-vectors", "75e5a6ba"];
  const b64 = ledger.verifier.slice(`${name}+${id}+`.length);
  const bad = [
    "", "name", "name+75e5a6ba", `+${id}+${b64}`, `bad name+${id}+${b64}`, `${name}+75e5a6b+${b64}`,
    `${name}+75e5a6bz+${b64}`, `${name}+75e5a6ba00+${b64}`, `${name}+00000000+${b64}`,
    `other-name+${id}+${b64}`, `${name}+${id}+${b64.slice(0, -4)}`, `${name}+${id}+${b64} x`,
    `${name}+${id}+${flipBase64(b64, 0)}`, `${name}+${id}+${flipBase64(b64, 5)}`,
  ];
  for (const text of bad) assert.throws(() => ft.parseVerifierKey(text), isCode("MALFORMED_KEY"), text);
  assert.throws(() => ft.parseVerifierKey(42), isCode("MALFORMED_KEY"));
  assert.throws(() => ft.toVerifierKeys([{ name: "x", keyId: new Uint8Array(4), publicKey: new Uint8Array(32) }]),
    isCode("MALFORMED_KEY"), "object whose key id does not match");
  assert.equal(ft.parseVerifierKey(`${name}+75E5A6BA+${b64}`).name, name, "uppercase hex key id is accepted");
});

test("ledger.json: every checkpoint signature verifies", () => {
  assert.equal(ledger.checkpoints.length, 7);
  ledger.checkpoints.forEach((note, i) => {
    const { text, verifiedBy } = ft.verifyNote(note, ledger.verifier);
    assert.equal(verifiedBy.length, 1);
    assert.ok(note.startsWith(text));
    const cp = ft.verifyCheckpoint(note, [ledger.verifier]);
    assert.equal(cp.origin, ledger.origin);
    assert.equal(cp.size, i + 1);
    assert.equal(hex(cp.root), ledger.roots[i + 1]);
    assert.deepEqual(cp.extensions, []);
    assert.equal(ft.encodeCheckpoint(cp), text);
  });
});

test("our own signatures match the Python ones (Ed25519 is deterministic)", () => {
  for (const note of ledger.checkpoints) {
    const { text } = ft.openNote(note);
    assert.equal(signNote(text, vectorSigner), note);
  }
});

test("checkpoint: wrong key, tampered text or signature is untrusted", () => {
  const note = ledger.checkpoints[2];
  assert.throws(() => ft.verifyCheckpoint(note, otherSigner.verifier), isCode("UNTRUSTED_CHECKPOINT"));
  assert.throws(() => ft.verifyCheckpoint(note, []), isCode("UNTRUSTED_CHECKPOINT"));
  assert.throws(() => ft.verifyCheckpoint(note.replace("\n3\n", "\n4\n"), ledger.verifier), isCode("UNTRUSTED_CHECKPOINT"));
  const [body, sigLine] = note.split("\n\n");
  const blob = sigLine.split(" ")[2].trimEnd();
  for (const byte of [0, 4, 40, 67]) {
    const forged = `${body}\n\n— flagtrail-vectors ${flipBase64(blob, byte)}\n`;
    assert.throws(() => ft.verifyCheckpoint(forged, ledger.verifier), isCode("UNTRUSTED_CHECKPOINT"), `byte ${byte}`);
  }
  const renamed = note.replace("— flagtrail-vectors ", "— someone-else ");
  assert.throws(() => ft.verifyCheckpoint(renamed, ledger.verifier), isCode("UNTRUSTED_CHECKPOINT"));
});

test("note: several signatures, one trusted key is enough", () => {
  const text = ft.openNote(ledger.checkpoints[0]).text;
  const note = signNote(text, otherSigner, vectorSigner);
  assert.equal(ft.openNote(note).signatures.length, 2);
  assert.deepEqual(ft.verifyNote(note, ledger.verifier).verifiedBy.map((k) => k.name), ["flagtrail-vectors"]);
  const both = ft.verifyNote(note, [ledger.verifier, otherSigner.verifier]).verifiedBy;
  assert.deepEqual(both.map((k) => k.name), ["flagtrail-vectors", "someone-else"]);
  const foreign = `${note}— witness.example AAAAAAA=\n`; // short signature of another kind: ignored
  assert.equal(ft.verifyCheckpoint(foreign, ledger.verifier).size, 1);
});

test("note: structural problems are malformed", () => {
  const note = ledger.checkpoints[0];
  const bad = [
    note.replace("\n\n", "\n"), note.slice(0, -1), note.replace("— ", "- "), note.replace("— ", "—"),
    note.replace(/ (\S+)\n$/, " $1x\n"), note.replace(/ (\S+)\n$/, " AAAA\n"), `extra\n\n${note}`, `${note}\n`,
    note + "— x\n",
  ];
  for (const n of bad) assert.throws(() => ft.verifyNote(n, ledger.verifier), isCode("MALFORMED_NOTE"), JSON.stringify(n));
  const many = note + `— x ${"A".repeat(92)}\n`.repeat(100);
  assert.throws(() => ft.openNote(many), isCode("MALFORMED_NOTE"));
});

test("parseCheckpoint: strict body format", () => {
  const root = ft.encodeBase64(new Uint8Array(32));
  assert.deepEqual(ft.parseCheckpoint(`o\n0\n${root}\n`).size, 0);
  assert.deepEqual(ft.parseCheckpoint(`o\n12\n${root}\next one\next two\n`).extensions, ["ext one", "ext two"]);
  assert.equal(ft.parseCheckpoint(`o\n9007199254740991\n${root}\n`).size, 2 ** 53 - 1);
  const bad = [
    `o\n1\n${root}`, `o\n1\n`, `o\n01\n${root}\n`, `o\n-1\n${root}\n`, `o\n+1\n${root}\n`, `o\n1.0\n${root}\n`,
    `o\n١\n${root}\n`, `o\n9007199254740992\n${root}\n`, `o\n1\n${root.slice(0, -1)}\n`,
    `o\n1\n${ft.encodeBase64(new Uint8Array(31))}\n`, `\n1\n${root}\n`, `o\n1\n${root}\n\n`, `o\n1\n${root} \n`,
  ];
  for (const text of bad) assert.throws(() => ft.parseCheckpoint(text), isCode("MALFORMED_CHECKPOINT"), JSON.stringify(text));
});

test("signed checkpoint with extension lines round-trips", () => {
  const root = ft.decodeBase64(ft.encodeBase64(new Uint8Array(32).fill(9)));
  const note = signCheckpoint("example.org/log", 5, root, vectorSigner, ["timestamp 123"]);
  const cp = ft.verifyCheckpoint(note, ledger.verifier);
  assert.deepEqual([cp.origin, cp.size, cp.extensions], ["example.org/log", 5, ["timestamp 123"]]);
});
