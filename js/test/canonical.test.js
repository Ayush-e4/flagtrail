import assert from "node:assert/strict";
import { test } from "node:test";

import { CanonicalizationError, canonicalize, canonicalizeBytes } from "../dist/index.js";
import { canonicalVectors, ledger } from "./helpers.js";

test("canonical.json: every vector reproduces byte for byte", () => {
  assert.equal(canonicalVectors.length, 8);
  for (const { input, canonical } of canonicalVectors) {
    assert.equal(canonicalize(input), canonical);
    assert.deepEqual(canonicalizeBytes(input), new TextEncoder().encode(canonical));
  }
});

test("ledger.json: every entry is already canonical", () => {
  for (const entry of ledger.entries) assert.equal(canonicalize(JSON.parse(entry)), entry);
});

test("RFC 8785 number serialization", () => {
  const cases = [
    [0, "0"], [-0, "0"], [1, "1"], [-1.5, "-1.5"], [1e21, "1e+21"], [1e20, "100000000000000000000"],
    [1e-6, "0.000001"], [1e-7, "1e-7"], [123456789.123, "123456789.123"], [5e-324, "5e-324"],
    [1.7976931348623157e308, "1.7976931348623157e+308"], [9007199254740991, "9007199254740991"],
    [0.1 + 0.2, "0.30000000000000004"], [-1e-7, "-1e-7"], [333333333.3333333, "333333333.3333333"],
  ];
  for (const [n, s] of cases) assert.equal(canonicalize(n), s, `number ${n}`);
});

test("RFC 8785 string escaping", () => {
  assert.equal(canonicalize("\u0000\u0008\u0009\u000a\u000c\u000d\u001f"), '"\\u0000\\b\\t\\n\\f\\r\\u001f"');
  assert.equal(canonicalize("\u007f é\u{1f600}/"), '"\u007f é\u{1f600}/"');
  assert.equal(canonicalize('a"b\\c'), '"a\\"b\\\\c"');
});

test("keys sort by UTF-16 code units, recursively", () => {
  const value = { b: { z: 1, a: 2 }, a: [{ y: 1, x: null }], "\u{1f600}": 0, "｡": 0 };
  // U+1F600 is the surrogate pair D83D DE00, which sorts before U+FF61.
  assert.equal(canonicalize(value), '{"a":[{"x":null,"y":1}],"b":{"a":2,"z":1},"\u{1f600}":0,"｡":0}');
});

test("bigint follows the Python rules for large integers", () => {
  assert.equal(canonicalize(9007199254740991n), "9007199254740991");
  assert.equal(canonicalize(-9007199254740991n), "-9007199254740991");
  assert.equal(canonicalize(1152921504606847000n), "1152921504606847000");
  assert.throws(() => canonicalize(9007199254740993n), CanonicalizationError);
  assert.throws(() => canonicalize(10n ** 21n), CanonicalizationError);
});

test("rejects values that are not JSON", () => {
  const bad = [
    NaN, Infinity, -Infinity, undefined, () => 1, Symbol("x"), "\ud800", "a\udc00", { k: "\ud83d" },
    { "\ud800": 1 }, { a: undefined }, new Date(0), new Map(), [1, , 3], new (class X {})(),
  ];
  for (const value of bad) {
    assert.throws(() => canonicalize(value), (err) => err instanceof CanonicalizationError
      && err.code === "NOT_CANONICALIZABLE", String(typeof value));
  }
  const cyclic = { a: 1 };
  cyclic.self = cyclic;
  assert.throws(() => canonicalize(cyclic), CanonicalizationError);
  const shared = { x: 1 };
  assert.equal(canonicalize([shared, shared]), '[{"x":1},{"x":1}]'); // repeated, not cyclic
});

test("null-prototype objects and __proto__ keys are handled as plain data", () => {
  const o = Object.create(null);
  o.b = 1;
  o.a = 2;
  assert.equal(canonicalize(o), '{"a":2,"b":1}');
  assert.equal(canonicalize(JSON.parse('{"__proto__":1,"a":2}')), '{"__proto__":1,"a":2}');
});
