import assert from "node:assert/strict";
import { test } from "node:test";

import { decodeBase64, decodeHex, encodeBase64, encodeHex } from "../dist/index.js";

test("base64 round-trips every length and matches Node's encoder", () => {
  for (let n = 0; n < 70; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255);
    const text = encodeBase64(bytes);
    assert.equal(text, Buffer.from(bytes).toString("base64"));
    assert.deepEqual(decodeBase64(text), bytes);
  }
  assert.equal(encodeBase64(new Uint8Array([0xfb, 0xff, 0xbf])), "+/+/");
});

test("base64 decoding is strict", () => {
  const bad = ["A", "AA", "AAA", "AA=", "A===", "====", "AA==AA==", "AB==", "AAB=", "AA A", " AAA", "AAAA\n",
    "AA-_", "AAAé", "Zm9v\u0000", "Zg=a"];
  for (const text of bad) assert.throws(() => decodeBase64(text), SyntaxError, JSON.stringify(text));
  assert.throws(() => decodeBase64(null), TypeError);
  assert.deepEqual(decodeBase64(""), new Uint8Array(0));
  assert.deepEqual(decodeBase64("Zg=="), new Uint8Array([0x66]));
  assert.deepEqual(decodeBase64("Zm8="), new Uint8Array([0x66, 0x6f]));
});

test("hex", () => {
  assert.equal(encodeHex(new Uint8Array([0, 15, 255])), "000fff");
  assert.deepEqual(decodeHex("000fFF"), new Uint8Array([0, 15, 255]));
  for (const text of ["0", "0g", "00 ", "+1"]) assert.throws(() => decodeHex(text), SyntaxError);
});
