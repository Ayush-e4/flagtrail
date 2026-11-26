// ECVRF-EDWARDS25519-SHA512-TAI against the RFC 9381 test vectors (appendix B.3).
import assert from "node:assert/strict";
import { test } from "node:test";

import { vrfVerify } from "../dist/vrf.js";

const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));
const VECTORS = [
  ["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
    "8657106690b5526245a92b003bb079ccd1a92130477671f6fc01ad16f26f723f26f8a57ccaed74ee1b190bed1f479d9727d2d0f9b005a6e456a35d4fb0daab1268a1b0db10836d9826a528ca76567805",
    "90cf1df3b703cce59e2a35b925d411164068269d7b2d29f3301c03dd757876ff66b71dda49d2de59d03450451af026798e8f81cd2e333de5cdf4f3e140fdd8ae"],
  ["3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
    "f3141cd382dc42909d19ec5110469e4feae18300e94f304590abdced48aed5933bf0864a62558b3ed7f2fea45c92a465301b3bbf5e3e54ddf2d935be3b67926da3ef39226bbc355bdc9850112c8f4b02",
    "eb4440665d3891d668e7e0fcaf587f1b4bd7fbfe99d0eb2211ccec90496310eb5e33821bc613efb94db5e5b54c70a848a0bef4553a41befc57663b56373a5031"],
  ["fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
    "9bc0f79119cc5604bf02d23b4caede71393cedfbb191434dd016d30177ccbf8096bb474e53895c362d8628ee9f9ea3c0e52c7a5c691b6c18c9979866568add7a2d41b00b05081ed0f58ee5e31b3a970e",
    "645427e5d00c62a23fb703732fa5d892940935942101e456ecca7bb217c61c452118fec1219202a0edcf038bb6373241578be7217ba85a2687f7a0310b2df19f"],
];

test("rfc 9381 vectors verify", () => {
  for (const [pk, alpha, pi, beta] of VECTORS) {
    assert.equal(Buffer.from(vrfVerify(hex(pk), hex(pi), hex(alpha))).toString("hex"), beta);
  }
});

test("anything else is rejected", () => {
  const [pk, , pi] = VECTORS[1];
  assert.equal(vrfVerify(hex(pk), hex(pi), hex("73")), null);
  assert.equal(vrfVerify(hex(VECTORS[0][0]), hex(pi), hex("72")), null);
  for (const i of [0, 40, 79]) {
    const bad = hex(pi);
    bad[i] ^= 1;
    assert.equal(vrfVerify(hex(pk), bad, hex("72")), null);
  }
  assert.equal(vrfVerify(hex(pk), hex(pi).subarray(0, 79), hex("72")), null);
  const identity = new Uint8Array(32);
  identity[0] = 1;
  assert.equal(vrfVerify(identity, hex(pi), hex("72")), null);
});
