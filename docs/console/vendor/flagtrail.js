// ../js/node_modules/@noble/hashes/esm/crypto.js
var crypto = typeof globalThis === "object" && "crypto" in globalThis ? globalThis.crypto : void 0;

// ../js/node_modules/@noble/hashes/esm/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
}
function anumber(n) {
  if (!Number.isSafeInteger(n) || n < 0)
    throw new Error("positive integer expected, got " + n);
}
function abytes(b, ...lengths) {
  if (!isBytes(b))
    throw new Error("Uint8Array expected");
  if (lengths.length > 0 && !lengths.includes(b.length))
    throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
}
function aexists(instance, checkFinished = true) {
  if (instance.destroyed)
    throw new Error("Hash instance has been destroyed");
  if (checkFinished && instance.finished)
    throw new Error("Hash#digest() has already been called");
}
function aoutput(out, instance) {
  abytes(out);
  const min = instance.outputLen;
  if (out.length < min) {
    throw new Error("digestInto() expects output buffer of length at least " + min);
  }
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
function rotr(word, shift) {
  return word << 32 - shift | word >>> shift;
}
function rotl(word, shift) {
  return word << shift | word >>> 32 - shift >>> 0;
}
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  let hex2 = "";
  for (let i = 0; i < bytes.length; i++) {
    hex2 += hexes[bytes[i]];
  }
  return hex2;
}
var asciis = { _0: 48, _9: 57, A: 65, F: 70, a: 97, f: 102 };
function asciiToBase16(ch) {
  if (ch >= asciis._0 && ch <= asciis._9)
    return ch - asciis._0;
  if (ch >= asciis.A && ch <= asciis.F)
    return ch - (asciis.A - 10);
  if (ch >= asciis.a && ch <= asciis.f)
    return ch - (asciis.a - 10);
  return;
}
function hexToBytes(hex2) {
  if (typeof hex2 !== "string")
    throw new Error("hex string expected, got " + typeof hex2);
  if (hasHexBuiltin)
    return Uint8Array.fromHex(hex2);
  const hl = hex2.length;
  const al = hl / 2;
  if (hl % 2)
    throw new Error("hex string expected, got unpadded hex of length " + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex2.charCodeAt(hi));
    const n2 = asciiToBase16(hex2.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0) {
      const char = hex2[hi] + hex2[hi + 1];
      throw new Error('hex string expected, got non-hex character "' + char + '" at index ' + hi);
    }
    array[ai] = n1 * 16 + n2;
  }
  return array;
}
function utf8ToBytes(str2) {
  if (typeof str2 !== "string")
    throw new Error("string expected");
  return new Uint8Array(new TextEncoder().encode(str2));
}
function toBytes(data) {
  if (typeof data === "string")
    data = utf8ToBytes(data);
  abytes(data);
  return data;
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
var Hash = class {
};
function createHasher(hashCons) {
  const hashC = (msg) => hashCons().update(toBytes(msg)).digest();
  const tmp = hashCons();
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.create = () => hashCons();
  return hashC;
}
function randomBytes(bytesLength = 32) {
  if (crypto && typeof crypto.getRandomValues === "function") {
    return crypto.getRandomValues(new Uint8Array(bytesLength));
  }
  if (crypto && typeof crypto.randomBytes === "function") {
    return Uint8Array.from(crypto.randomBytes(bytesLength));
  }
  throw new Error("crypto.getRandomValues must be defined");
}

// ../js/dist/encoding.js
var ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var DECODE = new Int16Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++)
  DECODE[ALPHABET.charCodeAt(i)] = i;
function sextet(text, i) {
  const c = text.charCodeAt(i);
  const v = c < 128 ? DECODE[c] ?? -1 : -1;
  if (v < 0)
    throw new SyntaxError(`invalid base64 character at offset ${i}`);
  return v;
}
function encodeBase64(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const n = bytes.length - i;
    const b0 = bytes[i] ?? 0;
    const b1 = bytes[i + 1] ?? 0;
    const b2 = bytes[i + 2] ?? 0;
    const triple = b0 << 16 | b1 << 8 | b2;
    out += ALPHABET[triple >> 18 & 63];
    out += ALPHABET[triple >> 12 & 63];
    out += n > 1 ? ALPHABET[triple >> 6 & 63] : "=";
    out += n > 2 ? ALPHABET[triple & 63] : "=";
  }
  return out;
}
function decodeBase64(text) {
  if (typeof text !== "string")
    throw new TypeError("base64 input must be a string");
  if (text.length % 4 !== 0)
    throw new SyntaxError("base64 length must be a multiple of 4");
  let pad = 0;
  if (text.endsWith("=="))
    pad = 2;
  else if (text.endsWith("="))
    pad = 1;
  const out = new Uint8Array(text.length / 4 * 3 - pad);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const last = i + 4 === text.length;
    const a = sextet(text, i);
    const b = sextet(text, i + 1);
    const c = last && pad === 2 ? 0 : sextet(text, i + 2);
    const d = last && pad >= 1 ? 0 : sextet(text, i + 3);
    const triple = a << 18 | b << 12 | c << 6 | d;
    out[o++] = triple >> 16 & 255;
    if (!(last && pad === 2))
      out[o++] = triple >> 8 & 255;
    else if (b & 15)
      throw new SyntaxError("non-canonical base64 (trailing bits set)");
    if (!(last && pad >= 1))
      out[o++] = triple & 255;
    else if (pad === 1 && c & 3)
      throw new SyntaxError("non-canonical base64 (trailing bits set)");
  }
  return out;
}
function encodeHex(bytes) {
  let out = "";
  for (const b of bytes)
    out += b.toString(16).padStart(2, "0");
  return out;
}
function decodeHex(text) {
  if (typeof text !== "string" || text.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(text)) {
    throw new SyntaxError("invalid hex string");
  }
  const out = new Uint8Array(text.length / 2);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  return out;
}
function isWellFormed(s2) {
  for (let i = 0; i < s2.length; i++) {
    const c = s2.charCodeAt(i);
    if (c >= 55296 && c <= 56319) {
      const next = s2.charCodeAt(i + 1);
      if (!(next >= 56320 && next <= 57343))
        return false;
      i++;
    } else if (c >= 56320 && c <= 57343) {
      return false;
    }
  }
  return true;
}
function utf8(s2) {
  if (!isWellFormed(s2))
    throw new SyntaxError("string contains an unpaired surrogate");
  return utf8ToBytes(s2);
}
function equalBytes(a, b) {
  if (a.length !== b.length)
    return false;
  for (let i = 0; i < a.length; i++)
    if (a[i] !== b[i])
      return false;
  return true;
}
function concatBytes2(...parts) {
  let len = 0;
  for (const p of parts)
    len += p.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

// ../js/dist/errors.js
var FlagtrailError = class extends Error {
  code;
  constructor(code, message, options) {
    super(message, options);
    this.code = code;
    this.name = new.target.name;
  }
};
var NoteError = class extends FlagtrailError {
};
var CanonicalizationError = class extends FlagtrailError {
  constructor(message) {
    super("NOT_CANONICALIZABLE", message);
  }
};
var ProofError = class extends FlagtrailError {
};

// ../js/dist/canonical.js
var MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
function canonicalize(value) {
  return encode(value, []);
}
function canonicalizeBytes(value) {
  return utf8(canonicalize(value));
}
function encode(value, stack) {
  if (value === null)
    return "null";
  switch (typeof value) {
    case "boolean":
      return value ? "true" : "false";
    case "number":
      return encodeNumber(value);
    case "bigint":
      return encodeBigInt(value);
    case "string":
      return encodeString(value);
    case "object":
      return encodeContainer(value, stack);
    default:
      throw new CanonicalizationError(`cannot canonicalize a value of type ${typeof value}`);
  }
}
function encodeNumber(x) {
  if (!Number.isFinite(x))
    throw new CanonicalizationError("NaN and Infinity are not valid JSON");
  return String(x);
}
function encodeBigInt(x) {
  const text = x.toString();
  const abs = x < 0n ? -x : x;
  if (abs <= MAX_SAFE_BIGINT || String(Number(x)) === text)
    return text;
  throw new CanonicalizationError(`integer ${text} cannot be represented exactly in JSON`);
}
function encodeString(s2) {
  if (!isWellFormed(s2))
    throw new CanonicalizationError("string is not valid Unicode (lone surrogate)");
  return JSON.stringify(s2);
}
function encodeContainer(value, stack) {
  if (stack.includes(value))
    throw new CanonicalizationError("cannot canonicalize a cyclic structure");
  stack.push(value);
  try {
    if (Array.isArray(value)) {
      const parts2 = [];
      for (let i = 0; i < value.length; i++) {
        if (!(i in value))
          throw new CanonicalizationError("sparse arrays are not valid JSON");
        parts2.push(encode(value[i], stack));
      }
      return "[" + parts2.join(",") + "]";
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new CanonicalizationError("only plain objects, arrays and JSON primitives can be canonicalized");
    }
    const record = value;
    const keys = Object.keys(record).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
    const parts = [];
    for (const key of keys) {
      const v = record[key];
      if (v === void 0)
        throw new CanonicalizationError(`property ${JSON.stringify(key)} is undefined`);
      parts.push(encodeString(key) + ":" + encode(v, stack));
    }
    return "{" + parts.join(",") + "}";
  } finally {
    stack.pop();
  }
}

// ../js/node_modules/@noble/hashes/esm/_md.js
function setBigUint64(view, byteOffset, value, isLE) {
  if (typeof view.setBigUint64 === "function")
    return view.setBigUint64(byteOffset, value, isLE);
  const _32n2 = BigInt(32);
  const _u32_max = BigInt(4294967295);
  const wh = Number(value >> _32n2 & _u32_max);
  const wl = Number(value & _u32_max);
  const h2 = isLE ? 4 : 0;
  const l = isLE ? 0 : 4;
  view.setUint32(byteOffset + h2, wh, isLE);
  view.setUint32(byteOffset + l, wl, isLE);
}
function Chi(a, b, c) {
  return a & b ^ ~a & c;
}
function Maj(a, b, c) {
  return a & b ^ a & c ^ b & c;
}
var HashMD = class extends Hash {
  constructor(blockLen, outputLen, padOffset, isLE) {
    super();
    this.finished = false;
    this.length = 0;
    this.pos = 0;
    this.destroyed = false;
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    data = toBytes(data);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        continue;
      }
      buffer.set(data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
      }
    }
    this.length += data.length;
    this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    clean(this.buffer.subarray(pos));
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      pos = 0;
    }
    for (let i = pos; i < blockLen; i++)
      buffer[i] = 0;
    setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE);
    this.process(view, 0);
    const oview = createView(out);
    const len = this.outputLen;
    if (len % 4)
      throw new Error("_sha2: outputLen should be aligned to 32bit");
    const outLen = len / 4;
    const state = this.get();
    if (outLen > state.length)
      throw new Error("_sha2: outputLen bigger than state");
    for (let i = 0; i < outLen; i++)
      oview.setUint32(4 * i, state[i], isLE);
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneInto(to) {
    to || (to = new this.constructor());
    to.set(...this.get());
    const { blockLen, buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (length % blockLen)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
var SHA256_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  3144134277,
  1013904242,
  2773480762,
  1359893119,
  2600822924,
  528734635,
  1541459225
]);
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// ../js/node_modules/@noble/hashes/esm/_u64.js
var U32_MASK64 = /* @__PURE__ */ BigInt(2 ** 32 - 1);
var _32n = /* @__PURE__ */ BigInt(32);
function fromBig(n, le2 = false) {
  if (le2)
    return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
  return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
}
function split(lst, le2 = false) {
  const len = lst.length;
  let Ah = new Uint32Array(len);
  let Al = new Uint32Array(len);
  for (let i = 0; i < len; i++) {
    const { h: h2, l } = fromBig(lst[i], le2);
    [Ah[i], Al[i]] = [h2, l];
  }
  return [Ah, Al];
}
var shrSH = (h2, _l, s2) => h2 >>> s2;
var shrSL = (h2, l, s2) => h2 << 32 - s2 | l >>> s2;
var rotrSH = (h2, l, s2) => h2 >>> s2 | l << 32 - s2;
var rotrSL = (h2, l, s2) => h2 << 32 - s2 | l >>> s2;
var rotrBH = (h2, l, s2) => h2 << 64 - s2 | l >>> s2 - 32;
var rotrBL = (h2, l, s2) => h2 >>> s2 - 32 | l << 64 - s2;
function add(Ah, Al, Bh, Bl) {
  const l = (Al >>> 0) + (Bl >>> 0);
  return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
}
var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

// ../js/node_modules/@noble/hashes/esm/sha2.js
var SHA256_K = /* @__PURE__ */ Uint32Array.from([
  1116352408,
  1899447441,
  3049323471,
  3921009573,
  961987163,
  1508970993,
  2453635748,
  2870763221,
  3624381080,
  310598401,
  607225278,
  1426881987,
  1925078388,
  2162078206,
  2614888103,
  3248222580,
  3835390401,
  4022224774,
  264347078,
  604807628,
  770255983,
  1249150122,
  1555081692,
  1996064986,
  2554220882,
  2821834349,
  2952996808,
  3210313671,
  3336571891,
  3584528711,
  113926993,
  338241895,
  666307205,
  773529912,
  1294757372,
  1396182291,
  1695183700,
  1986661051,
  2177026350,
  2456956037,
  2730485921,
  2820302411,
  3259730800,
  3345764771,
  3516065817,
  3600352804,
  4094571909,
  275423344,
  430227734,
  506948616,
  659060556,
  883997877,
  958139571,
  1322822218,
  1537002063,
  1747873779,
  1955562222,
  2024104815,
  2227730452,
  2361852424,
  2428436474,
  2756734187,
  3204031479,
  3329325298
]);
var SHA256_W = /* @__PURE__ */ new Uint32Array(64);
var SHA256 = class extends HashMD {
  constructor(outputLen = 32) {
    super(64, outputLen, 8, false);
    this.A = SHA256_IV[0] | 0;
    this.B = SHA256_IV[1] | 0;
    this.C = SHA256_IV[2] | 0;
    this.D = SHA256_IV[3] | 0;
    this.E = SHA256_IV[4] | 0;
    this.F = SHA256_IV[5] | 0;
    this.G = SHA256_IV[6] | 0;
    this.H = SHA256_IV[7] | 0;
  }
  get() {
    const { A, B, C, D, E, F, G, H } = this;
    return [A, B, C, D, E, F, G, H];
  }
  // prettier-ignore
  set(A, B, C, D, E, F, G, H) {
    this.A = A | 0;
    this.B = B | 0;
    this.C = C | 0;
    this.D = D | 0;
    this.E = E | 0;
    this.F = F | 0;
    this.G = G | 0;
    this.H = H | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getUint32(offset, false);
    for (let i = 16; i < 64; i++) {
      const W15 = SHA256_W[i - 15];
      const W2 = SHA256_W[i - 2];
      const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
      const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
      SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
    }
    let { A, B, C, D, E, F, G, H } = this;
    for (let i = 0; i < 64; i++) {
      const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
      const T1 = H + sigma1 + Chi(E, F, G) + SHA256_K[i] + SHA256_W[i] | 0;
      const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
      const T2 = sigma0 + Maj(A, B, C) | 0;
      H = G;
      G = F;
      F = E;
      E = D + T1 | 0;
      D = C;
      C = B;
      B = A;
      A = T1 + T2 | 0;
    }
    A = A + this.A | 0;
    B = B + this.B | 0;
    C = C + this.C | 0;
    D = D + this.D | 0;
    E = E + this.E | 0;
    F = F + this.F | 0;
    G = G + this.G | 0;
    H = H + this.H | 0;
    this.set(A, B, C, D, E, F, G, H);
  }
  roundClean() {
    clean(SHA256_W);
  }
  destroy() {
    this.set(0, 0, 0, 0, 0, 0, 0, 0);
    clean(this.buffer);
  }
};
var K512 = /* @__PURE__ */ (() => split([
  "0x428a2f98d728ae22",
  "0x7137449123ef65cd",
  "0xb5c0fbcfec4d3b2f",
  "0xe9b5dba58189dbbc",
  "0x3956c25bf348b538",
  "0x59f111f1b605d019",
  "0x923f82a4af194f9b",
  "0xab1c5ed5da6d8118",
  "0xd807aa98a3030242",
  "0x12835b0145706fbe",
  "0x243185be4ee4b28c",
  "0x550c7dc3d5ffb4e2",
  "0x72be5d74f27b896f",
  "0x80deb1fe3b1696b1",
  "0x9bdc06a725c71235",
  "0xc19bf174cf692694",
  "0xe49b69c19ef14ad2",
  "0xefbe4786384f25e3",
  "0x0fc19dc68b8cd5b5",
  "0x240ca1cc77ac9c65",
  "0x2de92c6f592b0275",
  "0x4a7484aa6ea6e483",
  "0x5cb0a9dcbd41fbd4",
  "0x76f988da831153b5",
  "0x983e5152ee66dfab",
  "0xa831c66d2db43210",
  "0xb00327c898fb213f",
  "0xbf597fc7beef0ee4",
  "0xc6e00bf33da88fc2",
  "0xd5a79147930aa725",
  "0x06ca6351e003826f",
  "0x142929670a0e6e70",
  "0x27b70a8546d22ffc",
  "0x2e1b21385c26c926",
  "0x4d2c6dfc5ac42aed",
  "0x53380d139d95b3df",
  "0x650a73548baf63de",
  "0x766a0abb3c77b2a8",
  "0x81c2c92e47edaee6",
  "0x92722c851482353b",
  "0xa2bfe8a14cf10364",
  "0xa81a664bbc423001",
  "0xc24b8b70d0f89791",
  "0xc76c51a30654be30",
  "0xd192e819d6ef5218",
  "0xd69906245565a910",
  "0xf40e35855771202a",
  "0x106aa07032bbd1b8",
  "0x19a4c116b8d2d0c8",
  "0x1e376c085141ab53",
  "0x2748774cdf8eeb99",
  "0x34b0bcb5e19b48a8",
  "0x391c0cb3c5c95a63",
  "0x4ed8aa4ae3418acb",
  "0x5b9cca4f7763e373",
  "0x682e6ff3d6b2b8a3",
  "0x748f82ee5defb2fc",
  "0x78a5636f43172f60",
  "0x84c87814a1f0ab72",
  "0x8cc702081a6439ec",
  "0x90befffa23631e28",
  "0xa4506cebde82bde9",
  "0xbef9a3f7b2c67915",
  "0xc67178f2e372532b",
  "0xca273eceea26619c",
  "0xd186b8c721c0c207",
  "0xeada7dd6cde0eb1e",
  "0xf57d4f7fee6ed178",
  "0x06f067aa72176fba",
  "0x0a637dc5a2c898a6",
  "0x113f9804bef90dae",
  "0x1b710b35131c471b",
  "0x28db77f523047d84",
  "0x32caab7b40c72493",
  "0x3c9ebe0a15c9bebc",
  "0x431d67c49c100d4c",
  "0x4cc5d4becb3e42b6",
  "0x597f299cfc657e2a",
  "0x5fcb6fab3ad6faec",
  "0x6c44198c4a475817"
].map((n) => BigInt(n))))();
var SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
var SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
var SHA512 = class extends HashMD {
  constructor(outputLen = 64) {
    super(128, outputLen, 16, false);
    this.Ah = SHA512_IV[0] | 0;
    this.Al = SHA512_IV[1] | 0;
    this.Bh = SHA512_IV[2] | 0;
    this.Bl = SHA512_IV[3] | 0;
    this.Ch = SHA512_IV[4] | 0;
    this.Cl = SHA512_IV[5] | 0;
    this.Dh = SHA512_IV[6] | 0;
    this.Dl = SHA512_IV[7] | 0;
    this.Eh = SHA512_IV[8] | 0;
    this.El = SHA512_IV[9] | 0;
    this.Fh = SHA512_IV[10] | 0;
    this.Fl = SHA512_IV[11] | 0;
    this.Gh = SHA512_IV[12] | 0;
    this.Gl = SHA512_IV[13] | 0;
    this.Hh = SHA512_IV[14] | 0;
    this.Hl = SHA512_IV[15] | 0;
  }
  // prettier-ignore
  get() {
    const { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
  }
  // prettier-ignore
  set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
    this.Ah = Ah | 0;
    this.Al = Al | 0;
    this.Bh = Bh | 0;
    this.Bl = Bl | 0;
    this.Ch = Ch | 0;
    this.Cl = Cl | 0;
    this.Dh = Dh | 0;
    this.Dl = Dl | 0;
    this.Eh = Eh | 0;
    this.El = El | 0;
    this.Fh = Fh | 0;
    this.Fl = Fl | 0;
    this.Gh = Gh | 0;
    this.Gl = Gl | 0;
    this.Hh = Hh | 0;
    this.Hl = Hl | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset += 4);
    }
    for (let i = 16; i < 80; i++) {
      const W15h = SHA512_W_H[i - 15] | 0;
      const W15l = SHA512_W_L[i - 15] | 0;
      const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
      const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
      const W2h = SHA512_W_H[i - 2] | 0;
      const W2l = SHA512_W_L[i - 2] | 0;
      const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
      const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
      const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
      const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
      SHA512_W_H[i] = SUMh | 0;
      SHA512_W_L[i] = SUMl | 0;
    }
    let { Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
    for (let i = 0; i < 80; i++) {
      const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
      const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
      const CHIh = Eh & Fh ^ ~Eh & Gh;
      const CHIl = El & Fl ^ ~El & Gl;
      const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
      const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
      const T1l = T1ll | 0;
      const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
      const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
      const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
      const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
      Hh = Gh | 0;
      Hl = Gl | 0;
      Gh = Fh | 0;
      Gl = Fl | 0;
      Fh = Eh | 0;
      Fl = El | 0;
      ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
      Dh = Ch | 0;
      Dl = Cl | 0;
      Ch = Bh | 0;
      Cl = Bl | 0;
      Bh = Ah | 0;
      Bl = Al | 0;
      const All = add3L(T1l, sigma0l, MAJl);
      Ah = add3H(All, T1h, sigma0h, MAJh);
      Al = All | 0;
    }
    ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
    ({ h: Bh, l: Bl } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
    ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
    ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
    ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
    ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
    ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
    ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
    this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    clean(this.buffer);
    this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  }
};
var sha256 = /* @__PURE__ */ createHasher(() => new SHA256());
var sha512 = /* @__PURE__ */ createHasher(() => new SHA512());

// ../js/dist/merkle.js
var HASH_SIZE = 32;
var LEAF_PREFIX = Uint8Array.of(0);
var NODE_PREFIX = Uint8Array.of(1);
var EMPTY_ROOT = sha256(new Uint8Array(0));
function checkBytes(value, what2) {
  if (!(value instanceof Uint8Array))
    throw new TypeError(`${what2} must be a Uint8Array`);
}
function checkHash(value, what2) {
  checkBytes(value, what2);
  if (value.length !== HASH_SIZE)
    throw new RangeError(`${what2} must be ${HASH_SIZE} bytes`);
}
function checkSize(value, what2) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new TypeError(`${what2} must be a non-negative safe integer`);
  }
}
function isHashList(proof) {
  return proof.every((p) => p instanceof Uint8Array && p.length === HASH_SIZE);
}
var odd = (x) => x % 2 === 1;
var half = (x) => Math.floor(x / 2);
function isPowerOfTwo(n) {
  if (n < 1)
    return false;
  while (n % 2 === 0)
    n /= 2;
  return n === 1;
}
function leafHash(data) {
  const bytes = typeof data === "string" ? utf8(data) : data;
  checkBytes(bytes, "leaf data");
  return sha256(concatBytes2(LEAF_PREFIX, bytes));
}
function nodeHash(left, right) {
  checkHash(left, "left hash");
  checkHash(right, "right hash");
  return sha256(concatBytes2(NODE_PREFIX, left, right));
}
function rootFromLeaves(leafHashes) {
  if (!Array.isArray(leafHashes))
    throw new TypeError("leafHashes must be an array");
  leafHashes.forEach((h2, i) => checkHash(h2, `leaf hash ${i}`));
  if (leafHashes.length === 0)
    return EMPTY_ROOT.slice();
  const subtree = (start, end) => {
    const n = end - start;
    if (n === 1)
      return leafHashes[start];
    let k = 1;
    while (k * 2 < n)
      k *= 2;
    return nodeHash(subtree(start, start + k), subtree(start + k, end));
  };
  return subtree(0, leafHashes.length);
}
function verifyInclusion(leaf, index, size, proof, root) {
  checkBytes(leaf, "leaf hash");
  checkBytes(root, "root");
  checkSize(index, "index");
  checkSize(size, "size");
  if (!Array.isArray(proof))
    throw new TypeError("proof must be an array");
  if (leaf.length !== HASH_SIZE || root.length !== HASH_SIZE || !isHashList(proof))
    return false;
  if (index >= size)
    return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of proof) {
    if (sn === 0)
      return false;
    if (odd(fn) || fn === sn) {
      r = nodeHash(p, r);
      while (!odd(fn) && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && equalBytes(r, root);
}
function verifyConsistency(oldSize, newSize, oldRoot, newRoot, proof) {
  checkSize(oldSize, "oldSize");
  checkSize(newSize, "newSize");
  checkBytes(oldRoot, "oldRoot");
  checkBytes(newRoot, "newRoot");
  if (!Array.isArray(proof))
    throw new TypeError("proof must be an array");
  if (oldRoot.length !== HASH_SIZE || newRoot.length !== HASH_SIZE || !isHashList(proof))
    return false;
  if (oldSize > newSize)
    return false;
  if (oldSize === 0 && !equalBytes(oldRoot, EMPTY_ROOT))
    return false;
  if (oldSize === newSize)
    return proof.length === 0 && equalBytes(oldRoot, newRoot);
  if (oldSize === 0)
    return proof.length === 0;
  if (proof.length === 0)
    return false;
  const path = isPowerOfTwo(oldSize) ? [oldRoot, ...proof] : [...proof];
  let fn = oldSize - 1;
  let sn = newSize - 1;
  while (odd(fn)) {
    fn = half(fn);
    sn = half(sn);
  }
  let fr = path[0];
  let sr = fr;
  for (const c of path.slice(1)) {
    if (sn === 0)
      return false;
    if (odd(fn) || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      while (!odd(fn) && fn !== 0) {
        fn = half(fn);
        sn = half(sn);
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = half(fn);
    sn = half(sn);
  }
  return sn === 0 && equalBytes(fr, oldRoot) && equalBytes(sr, newRoot);
}

// ../js/node_modules/@noble/curves/esm/utils.js
var _0n = /* @__PURE__ */ BigInt(0);
var _1n = /* @__PURE__ */ BigInt(1);
function _abool2(value, title = "") {
  if (typeof value !== "boolean") {
    const prefix = title && `"${title}"`;
    throw new Error(prefix + "expected boolean, got type=" + typeof value);
  }
  return value;
}
function _abytes2(value, length, title = "") {
  const bytes = isBytes(value);
  const len = value?.length;
  const needsLen = length !== void 0;
  if (!bytes || needsLen && len !== length) {
    const prefix = title && `"${title}" `;
    const ofLen = needsLen ? ` of length ${length}` : "";
    const got = bytes ? `length=${len}` : `type=${typeof value}`;
    throw new Error(prefix + "expected Uint8Array" + ofLen + ", got " + got);
  }
  return value;
}
function hexToNumber(hex2) {
  if (typeof hex2 !== "string")
    throw new Error("hex string expected, got " + typeof hex2);
  return hex2 === "" ? _0n : BigInt("0x" + hex2);
}
function bytesToNumberBE(bytes) {
  return hexToNumber(bytesToHex(bytes));
}
function bytesToNumberLE(bytes) {
  abytes(bytes);
  return hexToNumber(bytesToHex(Uint8Array.from(bytes).reverse()));
}
function numberToBytesBE(n, len) {
  return hexToBytes(n.toString(16).padStart(len * 2, "0"));
}
function numberToBytesLE(n, len) {
  return numberToBytesBE(n, len).reverse();
}
function ensureBytes(title, hex2, expectedLength) {
  let res;
  if (typeof hex2 === "string") {
    try {
      res = hexToBytes(hex2);
    } catch (e) {
      throw new Error(title + " must be hex string or Uint8Array, cause: " + e);
    }
  } else if (isBytes(hex2)) {
    res = Uint8Array.from(hex2);
  } else {
    throw new Error(title + " must be hex string or Uint8Array");
  }
  const len = res.length;
  if (typeof expectedLength === "number" && len !== expectedLength)
    throw new Error(title + " of length " + expectedLength + " expected, got " + len);
  return res;
}
function equalBytes2(a, b) {
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return Uint8Array.from(bytes);
}
var isPosBig = (n) => typeof n === "bigint" && _0n <= n;
function inRange(n, min, max) {
  return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
}
function aInRange(title, n, min, max) {
  if (!inRange(n, min, max))
    throw new Error("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
}
function bitLen(n) {
  let len;
  for (len = 0; n > _0n; n >>= _1n, len += 1)
    ;
  return len;
}
var bitMask = (n) => (_1n << BigInt(n)) - _1n;
function _validateObject(object, fields, optFields = {}) {
  if (!object || typeof object !== "object")
    throw new Error("expected valid options object");
  function checkField(fieldName, expectedType, isOpt) {
    const val = object[fieldName];
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new Error(`param "${fieldName}" is invalid: expected ${expectedType}, got ${current}`);
  }
  Object.entries(fields).forEach(([k, v]) => checkField(k, v, false));
  Object.entries(optFields).forEach(([k, v]) => checkField(k, v, true));
}
var notImplemented = () => {
  throw new Error("not implemented");
};
function memoized(fn) {
  const map = /* @__PURE__ */ new WeakMap();
  return (arg, ...args) => {
    const val = map.get(arg);
    if (val !== void 0)
      return val;
    const computed = fn(arg, ...args);
    map.set(arg, computed);
    return computed;
  };
}

// ../js/node_modules/@noble/curves/esm/abstract/modular.js
var _0n2 = BigInt(0);
var _1n2 = BigInt(1);
var _2n = /* @__PURE__ */ BigInt(2);
var _3n = /* @__PURE__ */ BigInt(3);
var _4n = /* @__PURE__ */ BigInt(4);
var _5n = /* @__PURE__ */ BigInt(5);
var _7n = /* @__PURE__ */ BigInt(7);
var _8n = /* @__PURE__ */ BigInt(8);
var _9n = /* @__PURE__ */ BigInt(9);
var _16n = /* @__PURE__ */ BigInt(16);
function mod(a, b) {
  const result2 = a % b;
  return result2 >= _0n2 ? result2 : b + result2;
}
function pow2(x, power, modulo) {
  let res = x;
  while (power-- > _0n2) {
    res *= res;
    res %= modulo;
  }
  return res;
}
function invert(number, modulo) {
  if (number === _0n2)
    throw new Error("invert: expected non-zero number");
  if (modulo <= _0n2)
    throw new Error("invert: expected positive modulus, got " + modulo);
  let a = mod(number, modulo);
  let b = modulo;
  let x = _0n2, y = _1n2, u = _1n2, v = _0n2;
  while (a !== _0n2) {
    const q6 = b / a;
    const r = b % a;
    const m = x - u * q6;
    const n = y - v * q6;
    b = a, a = r, x = u, y = v, u = m, v = n;
  }
  const gcd = b;
  if (gcd !== _1n2)
    throw new Error("invert: does not exist");
  return mod(x, modulo);
}
function assertIsSquare(Fp2, root, n) {
  if (!Fp2.eql(Fp2.sqr(root), n))
    throw new Error("Cannot find square root");
}
function sqrt3mod4(Fp2, n) {
  const p1div4 = (Fp2.ORDER + _1n2) / _4n;
  const root = Fp2.pow(n, p1div4);
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt5mod8(Fp2, n) {
  const p5div8 = (Fp2.ORDER - _5n) / _8n;
  const n2 = Fp2.mul(n, _2n);
  const v = Fp2.pow(n2, p5div8);
  const nv = Fp2.mul(n, v);
  const i = Fp2.mul(Fp2.mul(nv, _2n), v);
  const root = Fp2.mul(nv, Fp2.sub(i, Fp2.ONE));
  assertIsSquare(Fp2, root, n);
  return root;
}
function sqrt9mod16(P) {
  const Fp_ = Field(P);
  const tn = tonelliShanks(P);
  const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
  const c2 = tn(Fp_, c1);
  const c3 = tn(Fp_, Fp_.neg(c1));
  const c4 = (P + _7n) / _16n;
  return (Fp2, n) => {
    let tv1 = Fp2.pow(n, c4);
    let tv2 = Fp2.mul(tv1, c1);
    const tv3 = Fp2.mul(tv1, c2);
    const tv4 = Fp2.mul(tv1, c3);
    const e1 = Fp2.eql(Fp2.sqr(tv2), n);
    const e2 = Fp2.eql(Fp2.sqr(tv3), n);
    tv1 = Fp2.cmov(tv1, tv2, e1);
    tv2 = Fp2.cmov(tv4, tv3, e2);
    const e3 = Fp2.eql(Fp2.sqr(tv2), n);
    const root = Fp2.cmov(tv1, tv2, e3);
    assertIsSquare(Fp2, root, n);
    return root;
  };
}
function tonelliShanks(P) {
  if (P < _3n)
    throw new Error("sqrt is not defined for small field");
  let Q2 = P - _1n2;
  let S = 0;
  while (Q2 % _2n === _0n2) {
    Q2 /= _2n;
    S++;
  }
  let Z = _2n;
  const _Fp = Field(P);
  while (FpLegendre(_Fp, Z) === 1) {
    if (Z++ > 1e3)
      throw new Error("Cannot find square root: probably non-prime P");
  }
  if (S === 1)
    return sqrt3mod4;
  let cc = _Fp.pow(Z, Q2);
  const Q1div2 = (Q2 + _1n2) / _2n;
  return function tonelliSlow(Fp2, n) {
    if (Fp2.is0(n))
      return n;
    if (FpLegendre(Fp2, n) !== 1)
      throw new Error("Cannot find square root");
    let M = S;
    let c = Fp2.mul(Fp2.ONE, cc);
    let t = Fp2.pow(n, Q2);
    let R = Fp2.pow(n, Q1div2);
    while (!Fp2.eql(t, Fp2.ONE)) {
      if (Fp2.is0(t))
        return Fp2.ZERO;
      let i = 1;
      let t_tmp = Fp2.sqr(t);
      while (!Fp2.eql(t_tmp, Fp2.ONE)) {
        i++;
        t_tmp = Fp2.sqr(t_tmp);
        if (i === M)
          throw new Error("Cannot find square root");
      }
      const exponent = _1n2 << BigInt(M - i - 1);
      const b = Fp2.pow(c, exponent);
      M = i;
      c = Fp2.sqr(b);
      t = Fp2.mul(t, c);
      R = Fp2.mul(R, b);
    }
    return R;
  };
}
function FpSqrt(P) {
  if (P % _4n === _3n)
    return sqrt3mod4;
  if (P % _8n === _5n)
    return sqrt5mod8;
  if (P % _16n === _9n)
    return sqrt9mod16(P);
  return tonelliShanks(P);
}
var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
var FIELD_FIELDS = [
  "create",
  "isValid",
  "is0",
  "neg",
  "inv",
  "sqrt",
  "sqr",
  "eql",
  "add",
  "sub",
  "mul",
  "pow",
  "div",
  "addN",
  "subN",
  "mulN",
  "sqrN"
];
function validateField(field) {
  const initial = {
    ORDER: "bigint",
    MASK: "bigint",
    BYTES: "number",
    BITS: "number"
  };
  const opts = FIELD_FIELDS.reduce((map, val) => {
    map[val] = "function";
    return map;
  }, initial);
  _validateObject(field, opts);
  return field;
}
function FpPow(Fp2, num, power) {
  if (power < _0n2)
    throw new Error("invalid exponent, negatives unsupported");
  if (power === _0n2)
    return Fp2.ONE;
  if (power === _1n2)
    return num;
  let p = Fp2.ONE;
  let d = num;
  while (power > _0n2) {
    if (power & _1n2)
      p = Fp2.mul(p, d);
    d = Fp2.sqr(d);
    power >>= _1n2;
  }
  return p;
}
function FpInvertBatch(Fp2, nums, passZero = false) {
  const inverted = new Array(nums.length).fill(passZero ? Fp2.ZERO : void 0);
  const multipliedAcc = nums.reduce((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = acc;
    return Fp2.mul(acc, num);
  }, Fp2.ONE);
  const invertedAcc = Fp2.inv(multipliedAcc);
  nums.reduceRight((acc, num, i) => {
    if (Fp2.is0(num))
      return acc;
    inverted[i] = Fp2.mul(acc, inverted[i]);
    return Fp2.mul(acc, num);
  }, invertedAcc);
  return inverted;
}
function FpLegendre(Fp2, n) {
  const p1mod2 = (Fp2.ORDER - _1n2) / _2n;
  const powered = Fp2.pow(n, p1mod2);
  const yes = Fp2.eql(powered, Fp2.ONE);
  const zero = Fp2.eql(powered, Fp2.ZERO);
  const no = Fp2.eql(powered, Fp2.neg(Fp2.ONE));
  if (!yes && !zero && !no)
    throw new Error("invalid Legendre symbol result");
  return yes ? 1 : zero ? 0 : -1;
}
function nLength(n, nBitLength) {
  if (nBitLength !== void 0)
    anumber(nBitLength);
  const _nBitLength = nBitLength !== void 0 ? nBitLength : n.toString(2).length;
  const nByteLength = Math.ceil(_nBitLength / 8);
  return { nBitLength: _nBitLength, nByteLength };
}
function Field(ORDER, bitLenOrOpts, isLE = false, opts = {}) {
  if (ORDER <= _0n2)
    throw new Error("invalid field: expected ORDER > 0, got " + ORDER);
  let _nbitLength = void 0;
  let _sqrt = void 0;
  let modFromBytes = false;
  let allowedLengths = void 0;
  if (typeof bitLenOrOpts === "object" && bitLenOrOpts != null) {
    if (opts.sqrt || isLE)
      throw new Error("cannot specify opts in two arguments");
    const _opts = bitLenOrOpts;
    if (_opts.BITS)
      _nbitLength = _opts.BITS;
    if (_opts.sqrt)
      _sqrt = _opts.sqrt;
    if (typeof _opts.isLE === "boolean")
      isLE = _opts.isLE;
    if (typeof _opts.modFromBytes === "boolean")
      modFromBytes = _opts.modFromBytes;
    allowedLengths = _opts.allowedLengths;
  } else {
    if (typeof bitLenOrOpts === "number")
      _nbitLength = bitLenOrOpts;
    if (opts.sqrt)
      _sqrt = opts.sqrt;
  }
  const { nBitLength: BITS, nByteLength: BYTES } = nLength(ORDER, _nbitLength);
  if (BYTES > 2048)
    throw new Error("invalid field: expected ORDER of <= 2048 bytes");
  let sqrtP;
  const f = Object.freeze({
    ORDER,
    isLE,
    BITS,
    BYTES,
    MASK: bitMask(BITS),
    ZERO: _0n2,
    ONE: _1n2,
    allowedLengths,
    create: (num) => mod(num, ORDER),
    isValid: (num) => {
      if (typeof num !== "bigint")
        throw new Error("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < ORDER;
    },
    is0: (num) => num === _0n2,
    // is valid and invertible
    isValidNot0: (num) => !f.is0(num) && f.isValid(num),
    isOdd: (num) => (num & _1n2) === _1n2,
    neg: (num) => mod(-num, ORDER),
    eql: (lhs, rhs) => lhs === rhs,
    sqr: (num) => mod(num * num, ORDER),
    add: (lhs, rhs) => mod(lhs + rhs, ORDER),
    sub: (lhs, rhs) => mod(lhs - rhs, ORDER),
    mul: (lhs, rhs) => mod(lhs * rhs, ORDER),
    pow: (num, power) => FpPow(f, num, power),
    div: (lhs, rhs) => mod(lhs * invert(rhs, ORDER), ORDER),
    // Same as above, but doesn't normalize
    sqrN: (num) => num * num,
    addN: (lhs, rhs) => lhs + rhs,
    subN: (lhs, rhs) => lhs - rhs,
    mulN: (lhs, rhs) => lhs * rhs,
    inv: (num) => invert(num, ORDER),
    sqrt: _sqrt || ((n) => {
      if (!sqrtP)
        sqrtP = FpSqrt(ORDER);
      return sqrtP(f, n);
    }),
    toBytes: (num) => isLE ? numberToBytesLE(num, BYTES) : numberToBytesBE(num, BYTES),
    fromBytes: (bytes, skipValidation = true) => {
      if (allowedLengths) {
        if (!allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes, isLE ? 0 : padded.length - bytes.length);
        bytes = padded;
      }
      if (bytes.length !== BYTES)
        throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
      let scalar = isLE ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
      if (modFromBytes)
        scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!f.isValid(scalar))
          throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    },
    // TODO: we don't need it here, move out to separate fn
    invertBatch: (lst) => FpInvertBatch(f, lst),
    // We can't move this out because Fp6, Fp12 implement it
    // and it's unclear what to return in there.
    cmov: (a, b, c) => c ? b : a
  });
  return Object.freeze(f);
}

// ../js/node_modules/@noble/curves/esm/abstract/curve.js
var _0n3 = BigInt(0);
var _1n3 = BigInt(1);
function negateCt(condition3, item) {
  const neg = item.negate();
  return condition3 ? neg : item;
}
function normalizeZ(c, points) {
  const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
  return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
}
function validateW(W, bits) {
  if (!Number.isSafeInteger(W) || W <= 0 || W > bits)
    throw new Error("invalid window size, expected [1.." + bits + "], got W=" + W);
}
function calcWOpts(W, scalarBits) {
  validateW(W, scalarBits);
  const windows = Math.ceil(scalarBits / W) + 1;
  const windowSize = 2 ** (W - 1);
  const maxNumber = 2 ** W;
  const mask = bitMask(W);
  const shiftBy = BigInt(W);
  return { windows, windowSize, mask, maxNumber, shiftBy };
}
function calcOffsets(n, window, wOpts) {
  const { windowSize, mask, maxNumber, shiftBy } = wOpts;
  let wbits = Number(n & mask);
  let nextN = n >> shiftBy;
  if (wbits > windowSize) {
    wbits -= maxNumber;
    nextN += _1n3;
  }
  const offsetStart = window * windowSize;
  const offset = offsetStart + Math.abs(wbits) - 1;
  const isZero = wbits === 0;
  const isNeg = wbits < 0;
  const isNegF = window % 2 !== 0;
  const offsetF = offsetStart;
  return { nextN, offset, isZero, isNeg, isNegF, offsetF };
}
function validateMSMPoints(points, c) {
  if (!Array.isArray(points))
    throw new Error("array expected");
  points.forEach((p, i) => {
    if (!(p instanceof c))
      throw new Error("invalid point at index " + i);
  });
}
function validateMSMScalars(scalars, field) {
  if (!Array.isArray(scalars))
    throw new Error("array of scalars expected");
  scalars.forEach((s2, i) => {
    if (!field.isValid(s2))
      throw new Error("invalid scalar at index " + i);
  });
}
var pointPrecomputes = /* @__PURE__ */ new WeakMap();
var pointWindowSizes = /* @__PURE__ */ new WeakMap();
function getW(P) {
  return pointWindowSizes.get(P) || 1;
}
function assert0(n) {
  if (n !== _0n3)
    throw new Error("invalid wNAF");
}
var wNAF = class {
  // Parametrized with a given Point class (not individual point)
  constructor(Point2, bits) {
    this.BASE = Point2.BASE;
    this.ZERO = Point2.ZERO;
    this.Fn = Point2.Fn;
    this.bits = bits;
  }
  // non-const time multiplication ladder
  _unsafeLadder(elm, n, p = this.ZERO) {
    let d = elm;
    while (n > _0n3) {
      if (n & _1n3)
        p = p.add(d);
      d = d.double();
      n >>= _1n3;
    }
    return p;
  }
  /**
   * Creates a wNAF precomputation window. Used for caching.
   * Default window size is set by `utils.precompute()` and is equal to 8.
   * Number of precomputed points depends on the curve size:
   * 2^(𝑊−1) * (Math.ceil(𝑛 / 𝑊) + 1), where:
   * - 𝑊 is the window size
   * - 𝑛 is the bitlength of the curve order.
   * For a 256-bit curve and window size 8, the number of precomputed points is 128 * 33 = 4224.
   * @param point Point instance
   * @param W window size
   * @returns precomputed point tables flattened to a single array
   */
  precomputeWindow(point2, W) {
    const { windows, windowSize } = calcWOpts(W, this.bits);
    const points = [];
    let p = point2;
    let base = p;
    for (let window = 0; window < windows; window++) {
      base = p;
      points.push(base);
      for (let i = 1; i < windowSize; i++) {
        base = base.add(p);
        points.push(base);
      }
      p = base.double();
    }
    return points;
  }
  /**
   * Implements ec multiplication using precomputed tables and w-ary non-adjacent form.
   * More compact implementation:
   * https://github.com/paulmillr/noble-secp256k1/blob/47cb1669b6e506ad66b35fe7d76132ae97465da2/index.ts#L502-L541
   * @returns real and fake (for const-time) points
   */
  wNAF(W, precomputes, n) {
    if (!this.Fn.isValid(n))
      throw new Error("invalid scalar");
    let p = this.ZERO;
    let f = this.BASE;
    const wo = calcWOpts(W, this.bits);
    for (let window = 0; window < wo.windows; window++) {
      const { nextN, offset, isZero, isNeg, isNegF, offsetF } = calcOffsets(n, window, wo);
      n = nextN;
      if (isZero) {
        f = f.add(negateCt(isNegF, precomputes[offsetF]));
      } else {
        p = p.add(negateCt(isNeg, precomputes[offset]));
      }
    }
    assert0(n);
    return { p, f };
  }
  /**
   * Implements ec unsafe (non const-time) multiplication using precomputed tables and w-ary non-adjacent form.
   * @param acc accumulator point to add result of multiplication
   * @returns point
   */
  wNAFUnsafe(W, precomputes, n, acc = this.ZERO) {
    const wo = calcWOpts(W, this.bits);
    for (let window = 0; window < wo.windows; window++) {
      if (n === _0n3)
        break;
      const { nextN, offset, isZero, isNeg } = calcOffsets(n, window, wo);
      n = nextN;
      if (isZero) {
        continue;
      } else {
        const item = precomputes[offset];
        acc = acc.add(isNeg ? item.negate() : item);
      }
    }
    assert0(n);
    return acc;
  }
  getPrecomputes(W, point2, transform) {
    let comp = pointPrecomputes.get(point2);
    if (!comp) {
      comp = this.precomputeWindow(point2, W);
      if (W !== 1) {
        if (typeof transform === "function")
          comp = transform(comp);
        pointPrecomputes.set(point2, comp);
      }
    }
    return comp;
  }
  cached(point2, scalar, transform) {
    const W = getW(point2);
    return this.wNAF(W, this.getPrecomputes(W, point2, transform), scalar);
  }
  unsafe(point2, scalar, transform, prev) {
    const W = getW(point2);
    if (W === 1)
      return this._unsafeLadder(point2, scalar, prev);
    return this.wNAFUnsafe(W, this.getPrecomputes(W, point2, transform), scalar, prev);
  }
  // We calculate precomputes for elliptic curve point multiplication
  // using windowed method. This specifies window size and
  // stores precomputed values. Usually only base point would be precomputed.
  createCache(P, W) {
    validateW(W, this.bits);
    pointWindowSizes.set(P, W);
    pointPrecomputes.delete(P);
  }
  hasCache(elm) {
    return getW(elm) !== 1;
  }
};
function pippenger(c, fieldN, points, scalars) {
  validateMSMPoints(points, c);
  validateMSMScalars(scalars, fieldN);
  const plength = points.length;
  const slength = scalars.length;
  if (plength !== slength)
    throw new Error("arrays of points and scalars must have equal length");
  const zero = c.ZERO;
  const wbits = bitLen(BigInt(plength));
  let windowSize = 1;
  if (wbits > 12)
    windowSize = wbits - 3;
  else if (wbits > 4)
    windowSize = wbits - 2;
  else if (wbits > 0)
    windowSize = 2;
  const MASK = bitMask(windowSize);
  const buckets = new Array(Number(MASK) + 1).fill(zero);
  const lastBits = Math.floor((fieldN.BITS - 1) / windowSize) * windowSize;
  let sum = zero;
  for (let i = lastBits; i >= 0; i -= windowSize) {
    buckets.fill(zero);
    for (let j = 0; j < slength; j++) {
      const scalar = scalars[j];
      const wbits2 = Number(scalar >> BigInt(i) & MASK);
      buckets[wbits2] = buckets[wbits2].add(points[j]);
    }
    let resI = zero;
    for (let j = buckets.length - 1, sumI = zero; j > 0; j--) {
      sumI = sumI.add(buckets[j]);
      resI = resI.add(sumI);
    }
    sum = sum.add(resI);
    if (i !== 0)
      for (let j = 0; j < windowSize; j++)
        sum = sum.double();
  }
  return sum;
}
function createField(order, field, isLE) {
  if (field) {
    if (field.ORDER !== order)
      throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
    validateField(field);
    return field;
  } else {
    return Field(order, { isLE });
  }
}
function _createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
  if (FpFnLE === void 0)
    FpFnLE = type === "edwards";
  if (!CURVE || typeof CURVE !== "object")
    throw new Error(`expected valid ${type} CURVE object`);
  for (const p of ["p", "n", "h"]) {
    const val = CURVE[p];
    if (!(typeof val === "bigint" && val > _0n3))
      throw new Error(`CURVE.${p} must be positive bigint`);
  }
  const Fp2 = createField(CURVE.p, curveOpts.Fp, FpFnLE);
  const Fn2 = createField(CURVE.n, curveOpts.Fn, FpFnLE);
  const _b = type === "weierstrass" ? "b" : "d";
  const params = ["Gx", "Gy", "a", _b];
  for (const p of params) {
    if (!Fp2.isValid(CURVE[p]))
      throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
  }
  CURVE = Object.freeze(Object.assign({}, CURVE));
  return { CURVE, Fp: Fp2, Fn: Fn2 };
}

// ../js/node_modules/@noble/curves/esm/abstract/edwards.js
var _0n4 = BigInt(0);
var _1n4 = BigInt(1);
var _2n2 = BigInt(2);
var _8n2 = BigInt(8);
function isEdValidXY(Fp2, CURVE, x, y) {
  const x2 = Fp2.sqr(x);
  const y2 = Fp2.sqr(y);
  const left = Fp2.add(Fp2.mul(CURVE.a, x2), y2);
  const right = Fp2.add(Fp2.ONE, Fp2.mul(CURVE.d, Fp2.mul(x2, y2)));
  return Fp2.eql(left, right);
}
function edwards(params, extraOpts = {}) {
  const validated = _createCurveFields("edwards", params, extraOpts, extraOpts.FpFnLE);
  const { Fp: Fp2, Fn: Fn2 } = validated;
  let CURVE = validated.CURVE;
  const { h: cofactor } = CURVE;
  _validateObject(extraOpts, {}, { uvRatio: "function" });
  const MASK = _2n2 << BigInt(Fn2.BYTES * 8) - _1n4;
  const modP = (n) => Fp2.create(n);
  const uvRatio2 = extraOpts.uvRatio || ((u, v) => {
    try {
      return { isValid: true, value: Fp2.sqrt(Fp2.div(u, v)) };
    } catch (e) {
      return { isValid: false, value: _0n4 };
    }
  });
  if (!isEdValidXY(Fp2, CURVE, CURVE.Gx, CURVE.Gy))
    throw new Error("bad curve params: generator point");
  function acoord(title, n, banZero = false) {
    const min = banZero ? _1n4 : _0n4;
    aInRange("coordinate " + title, n, min, MASK);
    return n;
  }
  function aextpoint(other) {
    if (!(other instanceof Point2))
      throw new Error("ExtendedPoint expected");
  }
  const toAffineMemo = memoized((p, iz) => {
    const { X, Y, Z } = p;
    const is0 = p.is0();
    if (iz == null)
      iz = is0 ? _8n2 : Fp2.inv(Z);
    const x = modP(X * iz);
    const y = modP(Y * iz);
    const zz = Fp2.mul(Z, iz);
    if (is0)
      return { x: _0n4, y: _1n4 };
    if (zz !== _1n4)
      throw new Error("invZ was invalid");
    return { x, y };
  });
  const assertValidMemo = memoized((p) => {
    const { a, d } = CURVE;
    if (p.is0())
      throw new Error("bad point: ZERO");
    const { X, Y, Z, T } = p;
    const X2 = modP(X * X);
    const Y2 = modP(Y * Y);
    const Z2 = modP(Z * Z);
    const Z4 = modP(Z2 * Z2);
    const aX2 = modP(X2 * a);
    const left = modP(Z2 * modP(aX2 + Y2));
    const right = modP(Z4 + modP(d * modP(X2 * Y2)));
    if (left !== right)
      throw new Error("bad point: equation left != right (1)");
    const XY = modP(X * Y);
    const ZT = modP(Z * T);
    if (XY !== ZT)
      throw new Error("bad point: equation left != right (2)");
    return true;
  });
  class Point2 {
    constructor(X, Y, Z, T) {
      this.X = acoord("x", X);
      this.Y = acoord("y", Y);
      this.Z = acoord("z", Z, true);
      this.T = acoord("t", T);
      Object.freeze(this);
    }
    static CURVE() {
      return CURVE;
    }
    static fromAffine(p) {
      if (p instanceof Point2)
        throw new Error("extended point not allowed");
      const { x, y } = p || {};
      acoord("x", x);
      acoord("y", y);
      return new Point2(x, y, _1n4, modP(x * y));
    }
    // Uses algo from RFC8032 5.1.3.
    static fromBytes(bytes, zip215 = false) {
      const len = Fp2.BYTES;
      const { a, d } = CURVE;
      bytes = copyBytes(_abytes2(bytes, len, "point"));
      _abool2(zip215, "zip215");
      const normed = copyBytes(bytes);
      const lastByte = bytes[len - 1];
      normed[len - 1] = lastByte & ~128;
      const y = bytesToNumberLE(normed);
      const max = zip215 ? MASK : Fp2.ORDER;
      aInRange("point.y", y, _0n4, max);
      const y2 = modP(y * y);
      const u = modP(y2 - _1n4);
      const v = modP(d * y2 - a);
      let { isValid, value: x } = uvRatio2(u, v);
      if (!isValid)
        throw new Error("bad point: invalid y coordinate");
      const isXOdd = (x & _1n4) === _1n4;
      const isLastByteOdd = (lastByte & 128) !== 0;
      if (!zip215 && x === _0n4 && isLastByteOdd)
        throw new Error("bad point: x=0 and x_0=1");
      if (isLastByteOdd !== isXOdd)
        x = modP(-x);
      return Point2.fromAffine({ x, y });
    }
    static fromHex(bytes, zip215 = false) {
      return Point2.fromBytes(ensureBytes("point", bytes), zip215);
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(windowSize = 8, isLazy = true) {
      wnaf.createCache(this, windowSize);
      if (!isLazy)
        this.multiply(_2n2);
      return this;
    }
    // Useful in fromAffine() - not for fromBytes(), which always created valid points.
    assertValidity() {
      assertValidMemo(this);
    }
    // Compare one point to another.
    equals(other) {
      aextpoint(other);
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const { X: X2, Y: Y2, Z: Z2 } = other;
      const X1Z2 = modP(X1 * Z2);
      const X2Z1 = modP(X2 * Z1);
      const Y1Z2 = modP(Y1 * Z2);
      const Y2Z1 = modP(Y2 * Z1);
      return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
    }
    is0() {
      return this.equals(Point2.ZERO);
    }
    negate() {
      return new Point2(modP(-this.X), this.Y, this.Z, modP(-this.T));
    }
    // Fast algo for doubling Extended Point.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
    // Cost: 4M + 4S + 1*a + 6add + 1*2.
    double() {
      const { a } = CURVE;
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const A = modP(X1 * X1);
      const B = modP(Y1 * Y1);
      const C = modP(_2n2 * modP(Z1 * Z1));
      const D = modP(a * A);
      const x1y1 = X1 + Y1;
      const E = modP(modP(x1y1 * x1y1) - A - B);
      const G = D + B;
      const F = G - C;
      const H = D - B;
      const X3 = modP(E * F);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F * G);
      return new Point2(X3, Y3, Z3, T3);
    }
    // Fast algo for adding 2 Extended Points.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    // Cost: 9M + 1*a + 1*d + 7add.
    add(other) {
      aextpoint(other);
      const { a, d } = CURVE;
      const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
      const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
      const A = modP(X1 * X2);
      const B = modP(Y1 * Y2);
      const C = modP(T1 * d * T2);
      const D = modP(Z1 * Z2);
      const E = modP((X1 + Y1) * (X2 + Y2) - A - B);
      const F = D - C;
      const G = D + C;
      const H = modP(B - a * A);
      const X3 = modP(E * F);
      const Y3 = modP(G * H);
      const T3 = modP(E * H);
      const Z3 = modP(F * G);
      return new Point2(X3, Y3, Z3, T3);
    }
    subtract(other) {
      return this.add(other.negate());
    }
    // Constant-time multiplication.
    multiply(scalar) {
      if (!Fn2.isValidNot0(scalar))
        throw new Error("invalid scalar: expected 1 <= sc < curve.n");
      const { p, f } = wnaf.cached(this, scalar, (p2) => normalizeZ(Point2, p2));
      return normalizeZ(Point2, [p, f])[0];
    }
    // Non-constant-time multiplication. Uses double-and-add algorithm.
    // It's faster, but should only be used when you don't care about
    // an exposed private key e.g. sig verification.
    // Does NOT allow scalars higher than CURVE.n.
    // Accepts optional accumulator to merge with multiply (important for sparse scalars)
    multiplyUnsafe(scalar, acc = Point2.ZERO) {
      if (!Fn2.isValid(scalar))
        throw new Error("invalid scalar: expected 0 <= sc < curve.n");
      if (scalar === _0n4)
        return Point2.ZERO;
      if (this.is0() || scalar === _1n4)
        return this;
      return wnaf.unsafe(this, scalar, (p) => normalizeZ(Point2, p), acc);
    }
    // Checks if point is of small order.
    // If you add something to small order point, you will have "dirty"
    // point with torsion component.
    // Multiplies point by cofactor and checks if the result is 0.
    isSmallOrder() {
      return this.multiplyUnsafe(cofactor).is0();
    }
    // Multiplies point by curve order and checks if the result is 0.
    // Returns `false` is the point is dirty.
    isTorsionFree() {
      return wnaf.unsafe(this, CURVE.n).is0();
    }
    // Converts Extended point to default (x, y) coordinates.
    // Can accept precomputed Z^-1 - for example, from invertBatch.
    toAffine(invertedZ) {
      return toAffineMemo(this, invertedZ);
    }
    clearCofactor() {
      if (cofactor === _1n4)
        return this;
      return this.multiplyUnsafe(cofactor);
    }
    toBytes() {
      const { x, y } = this.toAffine();
      const bytes = Fp2.toBytes(y);
      bytes[bytes.length - 1] |= x & _1n4 ? 128 : 0;
      return bytes;
    }
    toHex() {
      return bytesToHex(this.toBytes());
    }
    toString() {
      return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
    }
    // TODO: remove
    get ex() {
      return this.X;
    }
    get ey() {
      return this.Y;
    }
    get ez() {
      return this.Z;
    }
    get et() {
      return this.T;
    }
    static normalizeZ(points) {
      return normalizeZ(Point2, points);
    }
    static msm(points, scalars) {
      return pippenger(Point2, Fn2, points, scalars);
    }
    _setWindowSize(windowSize) {
      this.precompute(windowSize);
    }
    toRawBytes() {
      return this.toBytes();
    }
  }
  Point2.BASE = new Point2(CURVE.Gx, CURVE.Gy, _1n4, modP(CURVE.Gx * CURVE.Gy));
  Point2.ZERO = new Point2(_0n4, _1n4, _1n4, _0n4);
  Point2.Fp = Fp2;
  Point2.Fn = Fn2;
  const wnaf = new wNAF(Point2, Fn2.BITS);
  Point2.BASE.precompute(8);
  return Point2;
}
var PrimeEdwardsPoint = class {
  constructor(ep) {
    this.ep = ep;
  }
  // Static methods that must be implemented by subclasses
  static fromBytes(_bytes) {
    notImplemented();
  }
  static fromHex(_hex) {
    notImplemented();
  }
  get x() {
    return this.toAffine().x;
  }
  get y() {
    return this.toAffine().y;
  }
  // Common implementations
  clearCofactor() {
    return this;
  }
  assertValidity() {
    this.ep.assertValidity();
  }
  toAffine(invertedZ) {
    return this.ep.toAffine(invertedZ);
  }
  toHex() {
    return bytesToHex(this.toBytes());
  }
  toString() {
    return this.toHex();
  }
  isTorsionFree() {
    return true;
  }
  isSmallOrder() {
    return false;
  }
  add(other) {
    this.assertSame(other);
    return this.init(this.ep.add(other.ep));
  }
  subtract(other) {
    this.assertSame(other);
    return this.init(this.ep.subtract(other.ep));
  }
  multiply(scalar) {
    return this.init(this.ep.multiply(scalar));
  }
  multiplyUnsafe(scalar) {
    return this.init(this.ep.multiplyUnsafe(scalar));
  }
  double() {
    return this.init(this.ep.double());
  }
  negate() {
    return this.init(this.ep.negate());
  }
  precompute(windowSize, isLazy) {
    return this.init(this.ep.precompute(windowSize, isLazy));
  }
  /** @deprecated use `toBytes` */
  toRawBytes() {
    return this.toBytes();
  }
};
function eddsa(Point2, cHash, eddsaOpts = {}) {
  if (typeof cHash !== "function")
    throw new Error('"hash" function param is required');
  _validateObject(eddsaOpts, {}, {
    adjustScalarBytes: "function",
    randomBytes: "function",
    domain: "function",
    prehash: "function",
    mapToCurve: "function"
  });
  const { prehash } = eddsaOpts;
  const { BASE, Fp: Fp2, Fn: Fn2 } = Point2;
  const randomBytes2 = eddsaOpts.randomBytes || randomBytes;
  const adjustScalarBytes2 = eddsaOpts.adjustScalarBytes || ((bytes) => bytes);
  const domain = eddsaOpts.domain || ((data, ctx, phflag) => {
    _abool2(phflag, "phflag");
    if (ctx.length || phflag)
      throw new Error("Contexts/pre-hash are not supported");
    return data;
  });
  function modN_LE(hash) {
    return Fn2.create(bytesToNumberLE(hash));
  }
  function getPrivateScalar(key) {
    const len = lengths.secretKey;
    key = ensureBytes("private key", key, len);
    const hashed = ensureBytes("hashed private key", cHash(key), 2 * len);
    const head = adjustScalarBytes2(hashed.slice(0, len));
    const prefix = hashed.slice(len, 2 * len);
    const scalar = modN_LE(head);
    return { head, prefix, scalar };
  }
  function getExtendedPublicKey(secretKey) {
    const { head, prefix, scalar } = getPrivateScalar(secretKey);
    const point2 = BASE.multiply(scalar);
    const pointBytes = point2.toBytes();
    return { head, prefix, scalar, point: point2, pointBytes };
  }
  function getPublicKey(secretKey) {
    return getExtendedPublicKey(secretKey).pointBytes;
  }
  function hashDomainToScalar(context = Uint8Array.of(), ...msgs) {
    const msg = concatBytes(...msgs);
    return modN_LE(cHash(domain(msg, ensureBytes("context", context), !!prehash)));
  }
  function sign(msg, secretKey, options = {}) {
    msg = ensureBytes("message", msg);
    if (prehash)
      msg = prehash(msg);
    const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
    const r = hashDomainToScalar(options.context, prefix, msg);
    const R = BASE.multiply(r).toBytes();
    const k = hashDomainToScalar(options.context, R, pointBytes, msg);
    const s2 = Fn2.create(r + k * scalar);
    if (!Fn2.isValid(s2))
      throw new Error("sign failed: invalid s");
    const rs = concatBytes(R, Fn2.toBytes(s2));
    return _abytes2(rs, lengths.signature, "result");
  }
  const verifyOpts = { zip215: true };
  function verify7(sig, msg, publicKey, options = verifyOpts) {
    const { context, zip215 } = options;
    const len = lengths.signature;
    sig = ensureBytes("signature", sig, len);
    msg = ensureBytes("message", msg);
    publicKey = ensureBytes("publicKey", publicKey, lengths.publicKey);
    if (zip215 !== void 0)
      _abool2(zip215, "zip215");
    if (prehash)
      msg = prehash(msg);
    const mid = len / 2;
    const r = sig.subarray(0, mid);
    const s2 = bytesToNumberLE(sig.subarray(mid, len));
    let A, R, SB;
    try {
      A = Point2.fromBytes(publicKey, zip215);
      R = Point2.fromBytes(r, zip215);
      SB = BASE.multiplyUnsafe(s2);
    } catch (error) {
      return false;
    }
    if (!zip215 && A.isSmallOrder())
      return false;
    const k = hashDomainToScalar(context, R.toBytes(), A.toBytes(), msg);
    const RkA = R.add(A.multiplyUnsafe(k));
    return RkA.subtract(SB).clearCofactor().is0();
  }
  const _size = Fp2.BYTES;
  const lengths = {
    secretKey: _size,
    publicKey: _size,
    signature: 2 * _size,
    seed: _size
  };
  function randomSecretKey(seed = randomBytes2(lengths.seed)) {
    return _abytes2(seed, lengths.seed, "seed");
  }
  function keygen(seed) {
    const secretKey = utils.randomSecretKey(seed);
    return { secretKey, publicKey: getPublicKey(secretKey) };
  }
  function isValidSecretKey(key) {
    return isBytes(key) && key.length === Fn2.BYTES;
  }
  function isValidPublicKey(key, zip215) {
    try {
      return !!Point2.fromBytes(key, zip215);
    } catch (error) {
      return false;
    }
  }
  const utils = {
    getExtendedPublicKey,
    randomSecretKey,
    isValidSecretKey,
    isValidPublicKey,
    /**
     * Converts ed public key to x public key. Uses formula:
     * - ed25519:
     *   - `(u, v) = ((1+y)/(1-y), sqrt(-486664)*u/x)`
     *   - `(x, y) = (sqrt(-486664)*u/v, (u-1)/(u+1))`
     * - ed448:
     *   - `(u, v) = ((y-1)/(y+1), sqrt(156324)*u/x)`
     *   - `(x, y) = (sqrt(156324)*u/v, (1+u)/(1-u))`
     */
    toMontgomery(publicKey) {
      const { y } = Point2.fromBytes(publicKey);
      const size = lengths.publicKey;
      const is25519 = size === 32;
      if (!is25519 && size !== 57)
        throw new Error("only defined for 25519 and 448");
      const u = is25519 ? Fp2.div(_1n4 + y, _1n4 - y) : Fp2.div(y - _1n4, y + _1n4);
      return Fp2.toBytes(u);
    },
    toMontgomerySecret(secretKey) {
      const size = lengths.secretKey;
      _abytes2(secretKey, size);
      const hashed = cHash(secretKey.subarray(0, size));
      return adjustScalarBytes2(hashed).subarray(0, size);
    },
    /** @deprecated */
    randomPrivateKey: randomSecretKey,
    /** @deprecated */
    precompute(windowSize = 8, point2 = Point2.BASE) {
      return point2.precompute(windowSize, false);
    }
  };
  return Object.freeze({
    keygen,
    getPublicKey,
    sign,
    verify: verify7,
    utils,
    Point: Point2,
    lengths
  });
}
function _eddsa_legacy_opts_to_new(c) {
  const CURVE = {
    a: c.a,
    d: c.d,
    p: c.Fp.ORDER,
    n: c.n,
    h: c.h,
    Gx: c.Gx,
    Gy: c.Gy
  };
  const Fp2 = c.Fp;
  const Fn2 = Field(CURVE.n, c.nBitLength, true);
  const curveOpts = { Fp: Fp2, Fn: Fn2, uvRatio: c.uvRatio };
  const eddsaOpts = {
    randomBytes: c.randomBytes,
    adjustScalarBytes: c.adjustScalarBytes,
    domain: c.domain,
    prehash: c.prehash,
    mapToCurve: c.mapToCurve
  };
  return { CURVE, curveOpts, hash: c.hash, eddsaOpts };
}
function _eddsa_new_output_to_legacy(c, eddsa2) {
  const Point2 = eddsa2.Point;
  const legacy = Object.assign({}, eddsa2, {
    ExtendedPoint: Point2,
    CURVE: c,
    nBitLength: Point2.Fn.BITS,
    nByteLength: Point2.Fn.BYTES
  });
  return legacy;
}
function twistedEdwards(c) {
  const { CURVE, curveOpts, hash, eddsaOpts } = _eddsa_legacy_opts_to_new(c);
  const Point2 = edwards(CURVE, curveOpts);
  const EDDSA = eddsa(Point2, hash, eddsaOpts);
  return _eddsa_new_output_to_legacy(c, EDDSA);
}

// ../js/node_modules/@noble/curves/esm/ed25519.js
var _0n5 = /* @__PURE__ */ BigInt(0);
var _1n5 = BigInt(1);
var _2n3 = BigInt(2);
var _3n2 = BigInt(3);
var _5n2 = BigInt(5);
var _8n3 = BigInt(8);
var ed25519_CURVE_p = BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
var ed25519_CURVE = /* @__PURE__ */ (() => ({
  p: ed25519_CURVE_p,
  n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
  h: _8n3,
  a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
  d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
  Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
  Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
}))();
function ed25519_pow_2_252_3(x) {
  const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
  const P = ed25519_CURVE_p;
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, _2n3, P) * b2 % P;
  const b5 = pow2(b4, _1n5, P) * x % P;
  const b10 = pow2(b5, _5n2, P) * b5 % P;
  const b20 = pow2(b10, _10n, P) * b10 % P;
  const b40 = pow2(b20, _20n, P) * b20 % P;
  const b80 = pow2(b40, _40n, P) * b40 % P;
  const b160 = pow2(b80, _80n, P) * b80 % P;
  const b240 = pow2(b160, _80n, P) * b80 % P;
  const b250 = pow2(b240, _10n, P) * b10 % P;
  const pow_p_5_8 = pow2(b250, _2n3, P) * x % P;
  return { pow_p_5_8, b2 };
}
function adjustScalarBytes(bytes) {
  bytes[0] &= 248;
  bytes[31] &= 127;
  bytes[31] |= 64;
  return bytes;
}
var ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
function uvRatio(u, v) {
  const P = ed25519_CURVE_p;
  const v3 = mod(v * v * v, P);
  const v7 = mod(v3 * v3 * v, P);
  const pow = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
  let x = mod(u * v3 * pow, P);
  const vx2 = mod(v * x * x, P);
  const root1 = x;
  const root2 = mod(x * ED25519_SQRT_M1, P);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u, P);
  const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if (isNegativeLE(x, P))
    x = mod(-x, P);
  return { isValid: useRoot1 || useRoot2, value: x };
}
var Fp = /* @__PURE__ */ (() => Field(ed25519_CURVE.p, { isLE: true }))();
var Fn = /* @__PURE__ */ (() => Field(ed25519_CURVE.n, { isLE: true }))();
var ed25519Defaults = /* @__PURE__ */ (() => ({
  ...ed25519_CURVE,
  Fp,
  hash: sha512,
  adjustScalarBytes,
  // dom2
  // Ratio of u to v. Allows us to combine inversion and square root. Uses algo from RFC8032 5.1.3.
  // Constant-time, u/√v
  uvRatio
}))();
var ed25519 = /* @__PURE__ */ (() => twistedEdwards(ed25519Defaults))();
var SQRT_M1 = ED25519_SQRT_M1;
var SQRT_AD_MINUS_ONE = /* @__PURE__ */ BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235");
var INVSQRT_A_MINUS_D = /* @__PURE__ */ BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578");
var ONE_MINUS_D_SQ = /* @__PURE__ */ BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838");
var D_MINUS_ONE_SQ = /* @__PURE__ */ BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952");
var invertSqrt = (number) => uvRatio(_1n5, number);
var MAX_255B = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
var bytes255ToNumberLE = (bytes) => ed25519.Point.Fp.create(bytesToNumberLE(bytes) & MAX_255B);
function calcElligatorRistrettoMap(r0) {
  const { d } = ed25519_CURVE;
  const P = ed25519_CURVE_p;
  const mod2 = (n) => Fp.create(n);
  const r = mod2(SQRT_M1 * r0 * r0);
  const Ns = mod2((r + _1n5) * ONE_MINUS_D_SQ);
  let c = BigInt(-1);
  const D = mod2((c - d * r) * mod2(r + d));
  let { isValid: Ns_D_is_sq, value: s2 } = uvRatio(Ns, D);
  let s_ = mod2(s2 * r0);
  if (!isNegativeLE(s_, P))
    s_ = mod2(-s_);
  if (!Ns_D_is_sq)
    s2 = s_;
  if (!Ns_D_is_sq)
    c = r;
  const Nt = mod2(c * (r - _1n5) * D_MINUS_ONE_SQ - D);
  const s22 = s2 * s2;
  const W0 = mod2((s2 + s2) * D);
  const W1 = mod2(Nt * SQRT_AD_MINUS_ONE);
  const W2 = mod2(_1n5 - s22);
  const W3 = mod2(_1n5 + s22);
  return new ed25519.Point(mod2(W0 * W3), mod2(W2 * W1), mod2(W1 * W3), mod2(W0 * W2));
}
function ristretto255_map(bytes) {
  abytes(bytes, 64);
  const r1 = bytes255ToNumberLE(bytes.subarray(0, 32));
  const R1 = calcElligatorRistrettoMap(r1);
  const r2 = bytes255ToNumberLE(bytes.subarray(32, 64));
  const R2 = calcElligatorRistrettoMap(r2);
  return new _RistrettoPoint(R1.add(R2));
}
var _RistrettoPoint = class __RistrettoPoint extends PrimeEdwardsPoint {
  constructor(ep) {
    super(ep);
  }
  static fromAffine(ap) {
    return new __RistrettoPoint(ed25519.Point.fromAffine(ap));
  }
  assertSame(other) {
    if (!(other instanceof __RistrettoPoint))
      throw new Error("RistrettoPoint expected");
  }
  init(ep) {
    return new __RistrettoPoint(ep);
  }
  /** @deprecated use `import { ristretto255_hasher } from '@noble/curves/ed25519.js';` */
  static hashToCurve(hex2) {
    return ristretto255_map(ensureBytes("ristrettoHash", hex2, 64));
  }
  static fromBytes(bytes) {
    abytes(bytes, 32);
    const { a, d } = ed25519_CURVE;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const s2 = bytes255ToNumberLE(bytes);
    if (!equalBytes2(Fp.toBytes(s2), bytes) || isNegativeLE(s2, P))
      throw new Error("invalid ristretto255 encoding 1");
    const s22 = mod2(s2 * s2);
    const u1 = mod2(_1n5 + a * s22);
    const u2 = mod2(_1n5 - a * s22);
    const u1_2 = mod2(u1 * u1);
    const u2_2 = mod2(u2 * u2);
    const v = mod2(a * d * u1_2 - u2_2);
    const { isValid, value: I } = invertSqrt(mod2(v * u2_2));
    const Dx = mod2(I * u2);
    const Dy = mod2(I * Dx * v);
    let x = mod2((s2 + s2) * Dx);
    if (isNegativeLE(x, P))
      x = mod2(-x);
    const y = mod2(u1 * Dy);
    const t = mod2(x * y);
    if (!isValid || isNegativeLE(t, P) || y === _0n5)
      throw new Error("invalid ristretto255 encoding 2");
    return new __RistrettoPoint(new ed25519.Point(x, y, _1n5, t));
  }
  /**
   * Converts ristretto-encoded string to ristretto point.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-decode).
   * @param hex Ristretto-encoded 32 bytes. Not every 32-byte string is valid ristretto encoding
   */
  static fromHex(hex2) {
    return __RistrettoPoint.fromBytes(ensureBytes("ristrettoHex", hex2, 32));
  }
  static msm(points, scalars) {
    return pippenger(__RistrettoPoint, ed25519.Point.Fn, points, scalars);
  }
  /**
   * Encodes ristretto point to Uint8Array.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-encode).
   */
  toBytes() {
    let { X, Y, Z, T } = this.ep;
    const P = ed25519_CURVE_p;
    const mod2 = (n) => Fp.create(n);
    const u1 = mod2(mod2(Z + Y) * mod2(Z - Y));
    const u2 = mod2(X * Y);
    const u2sq = mod2(u2 * u2);
    const { value: invsqrt } = invertSqrt(mod2(u1 * u2sq));
    const D1 = mod2(invsqrt * u1);
    const D2 = mod2(invsqrt * u2);
    const zInv = mod2(D1 * D2 * T);
    let D;
    if (isNegativeLE(T * zInv, P)) {
      let _x = mod2(Y * SQRT_M1);
      let _y = mod2(X * SQRT_M1);
      X = _x;
      Y = _y;
      D = mod2(D1 * INVSQRT_A_MINUS_D);
    } else {
      D = D2;
    }
    if (isNegativeLE(X * zInv, P))
      Y = mod2(-Y);
    let s2 = mod2((Z - Y) * D);
    if (isNegativeLE(s2, P))
      s2 = mod2(-s2);
    return Fp.toBytes(s2);
  }
  /**
   * Compares two Ristretto points.
   * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-equals).
   */
  equals(other) {
    this.assertSame(other);
    const { X: X1, Y: Y1 } = this.ep;
    const { X: X2, Y: Y2 } = other.ep;
    const mod2 = (n) => Fp.create(n);
    const one = mod2(X1 * Y2) === mod2(Y1 * X2);
    const two = mod2(Y1 * Y2) === mod2(X1 * X2);
    return one || two;
  }
  is0() {
    return this.equals(__RistrettoPoint.ZERO);
  }
};
_RistrettoPoint.BASE = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.BASE))();
_RistrettoPoint.ZERO = /* @__PURE__ */ (() => new _RistrettoPoint(ed25519.Point.ZERO))();
_RistrettoPoint.Fp = /* @__PURE__ */ (() => Fp)();
_RistrettoPoint.Fn = /* @__PURE__ */ (() => Fn)();

// ../js/dist/note.js
var ALG_ED25519 = 1;
var SIG_PREFIX = "\u2014 ";
var MAX_SIGNATURES = 100;
var WHITESPACE = /[\s\u001c-\u001f\u0085]/u;
function isValidName(name) {
  return name.length > 0 && !name.includes("+") && !WHITESPACE.test(name);
}
function keyId(name, publicKey) {
  return sha256(concatBytes2(utf8(name + "\n"), Uint8Array.of(ALG_ED25519), publicKey)).slice(0, 4);
}
function parseVerifierKey(text) {
  if (typeof text !== "string")
    throw new NoteError("MALFORMED_KEY", "verifier key must be a string");
  const s2 = text.trim();
  const first = s2.indexOf("+");
  const second = first < 0 ? -1 : s2.indexOf("+", first + 1);
  if (second < 0)
    throw new NoteError("MALFORMED_KEY", "malformed verifier key: expected name+keyid+key");
  const name = s2.slice(0, first);
  const hexId = s2.slice(first + 1, second);
  let id;
  let raw;
  try {
    id = decodeHex(hexId);
    raw = decodeBase64(s2.slice(second + 1));
  } catch (cause) {
    throw new NoteError("MALFORMED_KEY", "malformed verifier key", { cause });
  }
  if (!isValidName(name))
    throw new NoteError("MALFORMED_KEY", `invalid key name ${JSON.stringify(name)}`);
  if (id.length !== 4 || raw.length !== 33 || raw[0] !== ALG_ED25519) {
    throw new NoteError("MALFORMED_KEY", "unsupported verifier key (expected an Ed25519 key)");
  }
  return checkedKey(name, id, raw.slice(1));
}
function checkedKey(name, id, publicKey) {
  if (!equalBytes(keyId(name, publicKey), id)) {
    throw new NoteError("MALFORMED_KEY", "verifier key id does not match the key");
  }
  return Object.freeze({ name, keyId: id.slice(), publicKey: publicKey.slice() });
}
function encodeVerifierKey(key) {
  const raw = concatBytes2(Uint8Array.of(ALG_ED25519), key.publicKey);
  return `${key.name}+${encodeHex(key.keyId)}+${encodeBase64(raw)}`;
}
function toVerifierKeys(keys) {
  const list = Array.isArray(keys) ? keys : [keys];
  return list.map((k) => {
    if (typeof k === "string")
      return parseVerifierKey(k);
    if (typeof k !== "object" || k === null || typeof k.name !== "string" || !isValidName(k.name) || !(k.keyId instanceof Uint8Array) || k.keyId.length !== 4 || !(k.publicKey instanceof Uint8Array) || k.publicKey.length !== 32) {
      throw new NoteError("MALFORMED_KEY", "invalid verifier key object");
    }
    return checkedKey(k.name, k.keyId, k.publicKey);
  });
}
function openNote(signed) {
  if (typeof signed !== "string")
    throw new NoteError("MALFORMED_NOTE", "signed note must be a string");
  const split2 = signed.lastIndexOf("\n\n");
  if (split2 < 0)
    throw new NoteError("MALFORMED_NOTE", "malformed signed note: no signature block");
  const text = signed.slice(0, split2 + 1);
  const block = signed.slice(split2 + 2);
  if (!block.endsWith("\n"))
    throw new NoteError("MALFORMED_NOTE", "malformed signed note: missing final newline");
  if (text.includes("\n\n") || text.startsWith("\n")) {
    throw new NoteError("MALFORMED_NOTE", "malformed signed note: blank line in note text");
  }
  const lines = block.slice(0, -1).split("\n");
  if (lines.length > MAX_SIGNATURES)
    throw new NoteError("MALFORMED_NOTE", "too many signatures on note");
  const signatures = lines.map((line) => {
    if (!line.startsWith(SIG_PREFIX))
      throw new NoteError("MALFORMED_NOTE", "malformed signature line");
    const rest = line.slice(SIG_PREFIX.length);
    const space = rest.indexOf(" ");
    if (space < 0)
      throw new NoteError("MALFORMED_NOTE", "malformed signature line");
    let raw;
    try {
      raw = decodeBase64(rest.slice(space + 1));
    } catch (cause) {
      throw new NoteError("MALFORMED_NOTE", "malformed signature encoding", { cause });
    }
    if (raw.length < 5)
      throw new NoteError("MALFORMED_NOTE", "malformed signature: too short");
    return { name: rest.slice(0, space), keyId: raw.slice(0, 4), signature: raw.slice(4) };
  });
  return { text, signatures };
}
function ed25519Verify(signature, message, publicKey) {
  if (signature.length !== 64)
    return false;
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
}
function verifyNote(signed, keys) {
  const trusted3 = toVerifierKeys(keys);
  const { text, signatures } = openNote(signed);
  let message;
  try {
    message = utf8(text);
  } catch (cause) {
    throw new NoteError("MALFORMED_NOTE", "note text is not valid Unicode", { cause });
  }
  const verifiedBy = trusted3.filter((key) => signatures.some((s2) => s2.name === key.name && equalBytes(s2.keyId, key.keyId) && ed25519Verify(s2.signature, message, key.publicKey)));
  return { text, verifiedBy };
}

// ../js/dist/checkpoint.js
var SIZE_RE = /^(0|[1-9][0-9]*)$/;
function malformed(message, cause) {
  return new NoteError("MALFORMED_CHECKPOINT", `malformed checkpoint: ${message}`, cause === void 0 ? {} : { cause });
}
function parseCheckpoint(text) {
  if (typeof text !== "string")
    throw malformed("text must be a string");
  if (!text.endsWith("\n"))
    throw malformed("text must end in a newline");
  const lines = text.slice(0, -1).split("\n");
  const [origin, sizeLine, rootLine] = lines;
  if (origin === void 0 || sizeLine === void 0 || rootLine === void 0) {
    throw malformed("expected origin, size and root lines");
  }
  if (lines.some((l) => l.length === 0))
    throw malformed("blank line");
  if (!SIZE_RE.test(sizeLine))
    throw malformed("tree size must be a decimal number without leading zeros");
  const size = Number(sizeLine);
  if (!Number.isSafeInteger(size))
    throw malformed("tree size is too large");
  let root;
  try {
    root = decodeBase64(rootLine);
  } catch (cause) {
    throw malformed("root is not valid base64", cause);
  }
  if (root.length !== HASH_SIZE)
    throw malformed(`root must be ${HASH_SIZE} bytes`);
  return Object.freeze({ origin, size, root, extensions: Object.freeze(lines.slice(3)) });
}
function encodeCheckpoint(cp) {
  return [cp.origin, String(cp.size), encodeBase64(cp.root), ...cp.extensions].join("\n") + "\n";
}
function verifyCheckpoint(signed, keys) {
  const { text, verifiedBy } = verifyNote(signed, keys);
  if (verifiedBy.length === 0) {
    throw new NoteError("UNTRUSTED_CHECKPOINT", "checkpoint has no valid signature from a trusted key");
  }
  return Object.freeze({ ...parseCheckpoint(text), verifiedBy });
}

// ../js/dist/fields.js
function fail(code, message) {
  throw new ProofError(code, message);
}
function hasNonIntegerNumber(text) {
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      if (c === "\\")
        i++;
      else if (c === '"')
        inString = false;
    } else if (c === '"') {
      inString = true;
    } else if (c === "-" || c >= "0" && c <= "9") {
      let j = i;
      while (j < text.length && "-+.eE0123456789".includes(text[j]))
        j++;
      if (/[.eE]/.test(text.slice(i, j)))
        return true;
      i = j - 1;
    }
  }
  return false;
}
function asObject(bundle) {
  let value = bundle;
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      fail("MALFORMED_BUNDLE", "proof bundle is not valid JSON");
    }
    if (hasNonIntegerNumber(bundle)) {
      fail("MALFORMED_BUNDLE", "proof bundle numbers must be plain integers");
    }
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail("MALFORMED_BUNDLE", "proof bundle must be a JSON object");
  }
  return value;
}
function str(b, key) {
  const v = b[key];
  if (typeof v !== "string")
    fail("MALFORMED_BUNDLE", `bundle field "${key}" must be a string`);
  return v;
}
function count(b, key) {
  const v = b[key];
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < 0) {
    fail("MALFORMED_BUNDLE", `bundle field "${key}" must be a non-negative integer`);
  }
  return v;
}
function hashes(b) {
  const v = b["proof"];
  if (!Array.isArray(v))
    fail("MALFORMED_BUNDLE", 'bundle field "proof" must be an array');
  return v.map((item, i) => {
    let h2;
    try {
      h2 = typeof item === "string" ? decodeBase64(item) : void 0;
    } catch {
      h2 = void 0;
    }
    if (h2 === void 0 || h2.length !== HASH_SIZE) {
      fail("MALFORMED_BUNDLE", `proof hash ${i} is not a base64-encoded ${HASH_SIZE}-byte hash`);
    }
    return h2;
  });
}

// ../js/dist/disclose.js
var SALT_BYTES = 16;
var reject = (message) => fail("DISCLOSURE_REJECTED", message);
function disclosureDigest(disclosure) {
  return encodeBase64(sha256(utf8(disclosure)));
}
function decodes(value, size) {
  if (typeof value !== "string")
    return false;
  try {
    return decodeBase64(value).length === size;
  } catch {
    return false;
  }
}
function parse(d) {
  if (typeof d !== "string")
    reject("each disclosure must be a string");
  let parsed;
  let canonical;
  try {
    parsed = JSON.parse(d);
    canonical = canonicalize(parsed);
  } catch {
    return reject("disclosure is not valid JSON");
  }
  if (canonical !== d)
    reject("disclosure is not in canonical form");
  if (!Array.isArray(parsed) || parsed.length !== 2 && parsed.length !== 3 || !decodes(parsed[0], SALT_BYTES) || parsed.length === 3 && typeof parsed[1] !== "string") {
    reject("disclosure must be [salt, key, value] or [salt, value]");
  }
  return parsed;
}
function openView(committed, disclosures) {
  if (!Array.isArray(disclosures))
    reject("disclosures must be a list");
  const table = /* @__PURE__ */ new Map();
  for (const d of disclosures) {
    const parsed = parse(d);
    const dg = disclosureDigest(d);
    if (table.has(dg))
      reject("the same disclosure is given twice");
    table.set(dg, parsed);
  }
  const used = /* @__PURE__ */ new Set();
  const redacted = [];
  const view = walk(committed, [], table, used, redacted);
  if (used.size !== table.size)
    reject("a disclosure does not belong to this entry");
  return { view, redacted };
}
function walk(node, path, table, used, redacted) {
  if (Array.isArray(node))
    return reject("a v2 entry holds arrays only as {_sdl: [...]}");
  if (typeof node !== "object" || node === null)
    return node;
  const keys = Object.keys(node);
  const isObj6 = keys.length === 1 && keys[0] === "_sd";
  const digests = isObj6 ? node["_sd"] : node["_sdl"];
  if (keys.length !== 1 || !Array.isArray(digests)) {
    return reject("a v2 entry holds objects only as {_sd: [...]} or {_sdl: [...]}");
  }
  for (const dg of digests) {
    if (!decodes(dg, 32))
      reject("a commitment digest must be base64 of 32 bytes");
  }
  const list = digests;
  if (isObj6 && list.some((d, i) => i > 0 && list[i - 1] >= d)) {
    reject("object digests must be sorted and unique");
  }
  const out = [];
  const labels = /* @__PURE__ */ new Set();
  let hidden = 0;
  list.forEach((dg, i) => {
    const d = table.get(dg);
    if (d === void 0) {
      hidden++;
      return;
    }
    if (used.has(dg) || d.length !== (isObj6 ? 3 : 2))
      reject("a disclosure does not fit where it is committed");
    used.add(dg);
    const label = isObj6 ? d[1] : String(i);
    if (labels.has(label))
      reject(`key ${JSON.stringify(label)} is disclosed twice`);
    labels.add(label);
    out.push([label, walk(d[d.length - 1], [...path, isObj6 ? label : i], table, used, redacted)]);
  });
  if (hidden)
    redacted.push(Object.freeze({ path: Object.freeze([...path]), hidden }));
  if (!isObj6 && !hidden)
    return out.map(([, v]) => v);
  return Object.fromEntries(out);
}

// ../js/dist/bundles.js
var INCLUSION_FORMAT = "flagtrail-inclusion-v1";
var CONSISTENCY_FORMAT = "flagtrail-consistency-v1";
function trusted(note, keys, what2) {
  try {
    return verifyCheckpoint(note, keys);
  } catch (err) {
    if (err instanceof FlagtrailError)
      throw new ProofError(err.code, `${what2}: ${err.message}`, { cause: err });
    throw err;
  }
}
function checkOrigin(origin, options) {
  if (options.origin !== void 0 && origin !== options.origin) {
    fail("ORIGIN_MISMATCH", `checkpoint is for log ${JSON.stringify(origin)}, expected ${JSON.stringify(options.origin)}`);
  }
}
function parseEntry(body) {
  let entry;
  try {
    entry = JSON.parse(body);
  } catch {
    fail("NON_CANONICAL_ENTRY", "entry is not valid JSON");
  }
  let canonical;
  try {
    canonical = canonicalize(entry);
  } catch {
    fail("NON_CANONICAL_ENTRY", "entry is not in canonical form");
  }
  if (canonical !== body)
    fail("NON_CANONICAL_ENTRY", "entry is not in canonical form");
  if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
    fail("MALFORMED_BUNDLE", "entry must be a JSON object");
  }
  return entry;
}
function verifyInclusionBundle(bundle, keys, options = {}) {
  const b = asObject(bundle);
  if (b["format"] !== INCLUSION_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail inclusion proof");
  const note = str(b, "checkpoint");
  const body = str(b, "entry");
  const origin = str(b, "origin");
  const index = count(b, "index");
  const treeSize = count(b, "tree_size");
  const proof = hashes(b);
  const cp = trusted(note, keys, "checkpoint");
  if (cp.origin !== origin)
    fail("ORIGIN_MISMATCH", "bundle origin does not match the signed checkpoint");
  checkOrigin(cp.origin, options);
  const entry = parseEntry(body);
  if (entry["seq"] !== index || cp.size !== treeSize)
    fail("INDEX_MISMATCH", "entry index does not match the proof");
  const leaf = leafHash(body);
  if (!verifyInclusion(leaf, index, cp.size, proof, cp.root)) {
    fail("INCLUSION_FAILED", "inclusion proof does not match the signed checkpoint");
  }
  const version = entry["v"];
  if (version !== 1 && version !== 2)
    fail("UNSUPPORTED_FORMAT", `unsupported entry format ${JSON.stringify(version)}`);
  const disclosures = "disclosures" in b ? b["disclosures"] : [];
  if (version === 1) {
    if (!Array.isArray(disclosures) || disclosures.length > 0)
      fail("DISCLOSURE_REJECTED", "a v1 entry has no disclosures");
    return Object.freeze({ kind: "inclusion", entry, redacted: [], body, index, treeSize, leafHash: leaf, checkpoint: cp });
  }
  const { view, redacted } = openView(entry["data"] ?? null, disclosures);
  return Object.freeze({
    kind: "inclusion",
    entry: { ...entry, data: view },
    redacted,
    body,
    index,
    treeSize,
    leafHash: leaf,
    checkpoint: cp
  });
}
function verifyConsistencyBundle(bundle, keys, options = {}) {
  const b = asObject(bundle);
  if (b["format"] !== CONSISTENCY_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail consistency proof");
  const oldNote = str(b, "old");
  const newNote = str(b, "new");
  const proof = hashes(b);
  const oldCp = trusted(oldNote, keys, "old checkpoint");
  const newCp = trusted(newNote, keys, "new checkpoint");
  if (oldCp.origin !== newCp.origin)
    fail("ORIGIN_MISMATCH", "checkpoints are from different logs");
  checkOrigin(oldCp.origin, options);
  if (!verifyConsistency(oldCp.size, newCp.size, oldCp.root, newCp.root, proof)) {
    fail("CONSISTENCY_FAILED", `log at size ${newCp.size} does not extend the log at size ${oldCp.size}`);
  }
  return Object.freeze({
    kind: "consistency",
    origin: oldCp.origin,
    oldSize: oldCp.size,
    newSize: newCp.size,
    old: oldCp,
    new: newCp
  });
}
function verifyBundle(bundle, keys, options = {}) {
  const b = asObject(bundle);
  if (b["format"] === INCLUSION_FORMAT)
    return verifyInclusionBundle(b, keys, options);
  if (b["format"] === CONSISTENCY_FORMAT)
    return verifyConsistencyBundle(b, keys, options);
  return fail("UNSUPPORTED_FORMAT", "not a flagtrail proof bundle (unknown format)");
}

// ../js/dist/attest-bind.js
var TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/;
var reject2 = (message) => fail("ATTESTATION_REJECTED", message);
var q = (s2) => JSON.stringify(s2);
function trailTime(value) {
  if (TIME.test(value))
    return value;
  const ms = Date.parse(value);
  if (Number.isNaN(ms))
    throw new TypeError(`not a usable ISO 8601 time: ${q(value.slice(0, 40))}`);
  return new Date(ms).toISOString().replace("Z", "000Z");
}
function bind(r, expect) {
  const env = r.environment;
  if (expect.flag !== void 0 && expect.flag !== r.flag) {
    reject2(`this attestation is about flag ${q(r.flag)}, not ${q(expect.flag)}`);
  }
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (expect.environment !== void 0 && !names.includes(expect.environment.trim())) {
    reject2(`this attestation is about ${String(env.project)}/${String(env.name)}, not ${expect.environment}`);
  }
  for (const key of ["from", "to"]) {
    if (expect[key] === void 0)
      continue;
    const want = expect[key] ? trailTime(expect[key]) : null;
    if (want !== r.window[key])
      reject2(`this attestation covers ${key} ${String(r.window[key])}, not ${String(want)}`);
  }
}

// ../js/dist/attest.js
var ATTESTATION_FORMAT = "flagtrail-attestation-v1";
var MAX_ATTESTED_ENTRIES = 5e3;
var SNAPSHOT_KIND = "flagsmith.snapshot";
var OVERRIDES = ["segment_overrides", "identity_overrides"];
var TIME2 = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/;
var reject3 = (message) => fail("ATTESTATION_REJECTED", message);
var own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var isObj = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var q2 = (s2) => JSON.stringify(s2);
function verifyAttestation(bundle, keys, options = {}) {
  const result2 = verify(asObject(bundle), keys, options, [], []);
  if (options.expect)
    bind(result2, options.expect);
  return result2;
}
function openAttestation(bundle, keys, options, counted) {
  const entries = [];
  return { result: verify(asObject(bundle), keys, options, counted, entries), entries };
}
function readWindow(b) {
  const w = b["window"];
  const from = isObj(w) ? w["from"] : void 0;
  const to = isObj(w) && own(w, "to") ? w["to"] : void 0;
  const okFrom = typeof from === "string" && TIME2.test(from);
  const okTo = to === null || typeof to === "string" && TIME2.test(to) && okFrom && to >= from;
  if (!okFrom || !okTo)
    reject3("an attestation needs a window: from (and to, or null), in the trail's time format");
  return { from, to };
}
function verify(b, keys, options, counted, opened) {
  if (b["format"] !== ATTESTATION_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail attestation");
  const { entries: items, flag, environment_id: envId } = b;
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_ATTESTED_ENTRIES) {
    reject3(`an attestation holds 1 to ${MAX_ATTESTED_ENTRIES} entries`);
  }
  const okId = typeof envId === "string" || typeof envId === "number" && Number.isSafeInteger(envId);
  if (typeof flag !== "string" || !okId)
    reject3("malformed attestation header");
  const window = readWindow(b);
  const list = items;
  const start = isObj(list[0]) ? list[0]["index"] : void 0;
  const timeline = [];
  const problems = [];
  const proven = [];
  list.forEach((item, n) => {
    if (!isObj(item) || typeof start !== "number" || item["index"] !== start + n) {
      reject3("entries must be consecutive, with nothing left out");
    }
    const it = item;
    const r = verifyInclusionBundle({
      format: INCLUSION_FORMAT,
      origin: b["origin"],
      index: it["index"],
      tree_size: b["tree_size"],
      entry: it["entry"],
      proof: it["proof"],
      checkpoint: b["checkpoint"],
      disclosures: "disclosures" in it ? it["disclosures"] : []
    }, keys, options);
    const e = r.entry;
    if (e["v"] !== 2)
      reject3("attestations cover format v2 entries only");
    const prev = proven[proven.length - 1];
    if (prev && e["at"] < prev["at"]) {
      problems.push(`entry ${e["seq"]} is dated before the entry preceding it`);
    }
    proven.push(e);
    opened.push({ entry: e, redacted: r.redacted });
    const p = point(e, r.redacted, n, flag, envId, problems, counted);
    if (p && (timeline.length === 0 || stateOf(timeline[timeline.length - 1]) !== stateOf(p))) {
      timeline.push(p);
    }
  });
  const first = proven[0];
  const last = proven[proven.length - 1];
  const logEnd = last["seq"] === b["tree_size"] - 1;
  if (first["at"] > window.from)
    problems.push("the proof starts after the window does");
  if (window.to === null && !logEnd)
    problems.push("the proof stops before the end of the signed log");
  if (window.to !== null && last["at"] <= window.to && !logEnd)
    problems.push("the proof stops before the window ends");
  const data = first["data"];
  return Object.freeze({
    origin: b["origin"],
    flag,
    signedSize: b["tree_size"],
    environment: { id: envId, name: data["environment"] ?? null, project: data["project"] ?? null },
    covers: { from: first["at"], to: last["at"], logEnd },
    window,
    complete: problems.length === 0,
    problems,
    timeline,
    entriesChecked: proven.length,
    alertsInPeriod: proven.filter((e) => e["kind"] === "flagtrail.alert").length
  });
}
function stateOf(p) {
  return canonicalize(Object.fromEntries(Object.entries(p).filter(([k]) => k !== "seq" && k !== "at")));
}
function point(e, redacted, n, flag, envId, problems, counted) {
  const seq = e["seq"];
  const at = e["at"];
  const data = e["data"];
  if (e["kind"] !== SNAPSHOT_KIND || !isObj(data)) {
    if (n === 0)
      reject3("an attestation must start at a snapshot");
    return null;
  }
  if (!own(data, "environment_id")) {
    if (n === 0)
      reject3("the first snapshot does not disclose its environment");
    problems.push(`snapshot ${seq} does not disclose its environment`);
    return null;
  }
  const id = data["environment_id"];
  if (typeof id !== typeof envId || id !== envId) {
    if (n === 0)
      reject3("the first snapshot is of another environment");
    return null;
  }
  if (n === 0 && !(own(data, "environment") && own(data, "project"))) {
    reject3("the first snapshot does not disclose its environment's name and project");
  }
  const state = data["state"];
  const flags = isObj(state) && own(state, "flags") ? state["flags"] : void 0;
  const f = isObj(flags) && own(flags, flag) ? flags[flag] : void 0;
  const fields = data["fields"];
  const names = isObj(fields) && own(fields, flag) ? fields[flag] : void 0;
  if (!isObj(f) || !Array.isArray(names) || !names.every((k) => typeof k === "string")) {
    problems.push(`snapshot ${seq} does not disclose ${q2(flag)} and its fields: it was deleted, or whoever made this attestation withheld it`);
    return { seq, at, disclosed: false };
  }
  const withheld = [];
  for (const k of names) {
    if (own(f, k))
      continue;
    if (OVERRIDES.includes(k))
      withheld.push(k);
    else
      problems.push(`snapshot ${seq} withholds ${q2(flag)}'s ${q2(k)}`);
  }
  if (Object.keys(f).some((k) => !names.includes(k))) {
    problems.push(`snapshot ${seq} shows ${q2(flag)} fields its field list doesn't name`);
  }
  const counts = {};
  for (const k of counted)
    if (isObj(f[k]))
      counts[k] = Object.keys(f[k]).length;
  for (const r of redacted) {
    const p = r.path;
    const k = p[3];
    const mine = p.length > 3 && p[0] === "state" && p[1] === "flags" && p[2] === flag && typeof k === "string";
    if (mine && p.length === 4 && own(counts, k))
      counts[k] = (counts[k] ?? 0) + r.hidden;
    else if (mine && own(f, k))
      problems.push(`snapshot ${seq} withholds part of ${q2(flag)}'s ${q2(k)}`);
  }
  const shown = Object.fromEntries(Object.entries(f).filter(([k]) => !own(counts, k)));
  const pt = { seq, at, disclosed: true, state: shown, withheld: withheld.sort() };
  return counted.length ? { ...pt, counts } : pt;
}

// ../js/dist/pyval.js
var NONE = { t: "none" };
var INT = /^-?[0-9]+$/;
var FLOAT = /^-?[0-9]+\.[0-9]+$/;
var DIGITS = "[0-9]+(?:_[0-9]+)*";
var PY_INT = new RegExp(`^ *[+-]?${DIGITS} *$`);
var PY_FLOAT = new RegExp(`^ *[+-]?(?:(?:${DIGITS})?\\.?(?:${DIGITS})?(?:[eE][+-]?${DIGITS})?) *$`);
var PY_SPECIAL = /^ *([+-]?)(inf|infinity|nan) *$/i;
function contextValue(v) {
  if (v === null || v === void 0)
    return NONE;
  if (typeof v === "boolean")
    return { t: "bool", v };
  if (typeof v === "number")
    return Number.isInteger(v) ? { t: "int", v: BigInt(v) } : { t: "float", v };
  if (typeof v === "string") {
    if (INT.test(v))
      return { t: "int", v: BigInt(v) };
    if (FLOAT.test(v))
      return { t: "float", v: Number(v) };
    return { t: "str", v };
  }
  return { t: "str", v: String(v) };
}
function pyFloatStr(x) {
  if (Number.isNaN(x))
    return "nan";
  if (!Number.isFinite(x))
    return x > 0 ? "inf" : "-inf";
  if (x === 0)
    return Object.is(x, -0) ? "-0.0" : "0.0";
  const [m, e] = x.toExponential().split("e");
  const digits = m.replace("-", "").replace(".", "");
  const exp = Number(e);
  const sign = x < 0 ? "-" : "";
  if (exp >= -4 && exp < 16) {
    if (exp < 0)
      return `${sign}0.${"0".repeat(-exp - 1)}${digits}`;
    const whole = digits.slice(0, exp + 1).padEnd(exp + 1, "0");
    return `${sign}${whole}.${digits.slice(exp + 1) || "0"}`;
  }
  const mant = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  return `${sign}${mant}e${exp < 0 ? "-" : "+"}${String(Math.abs(exp)).padStart(2, "0")}`;
}
function pyStr(c) {
  switch (c.t) {
    case "none":
      return "None";
    case "bool":
      return c.v ? "True" : "False";
    case "int":
      return c.v.toString();
    case "float":
      return pyFloatStr(c.v);
    case "str":
      return c.v;
  }
}
function pyInt(s2) {
  return s2 !== null && PY_INT.test(s2) ? BigInt(s2.replace(/[ _]/g, "")) : null;
}
function pyFloat(s2) {
  if (s2 === null)
    return null;
  const special = PY_SPECIAL.exec(s2);
  if (special) {
    if (special[2].toLowerCase() === "nan")
      return NaN;
    return special[1] === "-" ? -Infinity : Infinity;
  }
  if (!PY_FLOAT.test(s2) || !/[0-9]/.test(s2.split(/[eE]/)[0]))
    return null;
  return Number(s2.replace(/[ _]/g, ""));
}
function pyMod(a, b) {
  let mod2 = a % b;
  if (mod2) {
    if (b < 0 !== mod2 < 0)
      mod2 += b;
  } else {
    mod2 = b < 0 ? -0 : 0;
  }
  return mod2;
}
var SEMVER = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+(?:[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;
function parseSemver(s2) {
  const m = SEMVER.exec(s2);
  if (!m)
    return null;
  return { core: [BigInt(m[1]), BigInt(m[2]), BigInt(m[3])], pre: m[4] ?? null };
}
var cmp = (a, b) => (a > b ? 1 : 0) - (a < b ? 1 : 0);
function preKey(id) {
  if (!/^[0-9]+$/.test(id))
    return [1, 0, id];
  const n = id.replace(/^0+/, "") || "0";
  return [0, n.length, n];
}
function compareSemver(a, b) {
  for (let i = 0; i < 3; i++) {
    const x = cmp(a.core[i], b.core[i]);
    if (x)
      return x;
  }
  if (a.pre === b.pre)
    return 0;
  if (!a.pre)
    return b.pre ? 1 : 0;
  if (!b.pre)
    return -1;
  const pa = a.pre.split(".").map(preKey);
  const pb = b.pre.split(".").map(preKey);
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
    const [x, y] = [pa[i], pb[i]];
    const r = cmp(x[0], y[0]) || cmp(x[1], y[1]) || cmp(x[2], y[2]);
    if (r)
      return r;
  }
  return cmp(pa.length, pb.length);
}

// ../js/dist/portable.js
var Unsupported = class extends Error {
};
var MAX_INT = 2n ** 53n - 1n;
var INT2 = /^-?[0-9]+$/;
var QUANT = /^\{[0-9]{1,3}(,[0-9]{0,3})?\}/;
var ESCAPES = new Set("dDwWsSbB.^$*+?()[]{}|\\/-");
var WORDY = /\\[wWbB]/;
var SPACES = /* @__PURE__ */ new Set(["\x85", "\xA0", "\u1680", "\u2028", "\u2029", "\u202F", "\u205F", "\u3000"]);
for (let c = 8192; c < 8203; c++)
  SPACES.add(String.fromCharCode(c));
var DECIMAL = /\p{Nd}/u;
function textOk(s2) {
  for (let i = 0; i < s2.length; i++) {
    const o = s2.charCodeAt(i);
    if (o < 32 || o >= 127 && o <= 159 || o >= 55296 && o <= 57343)
      return false;
    const ch = s2[i];
    if (o > 127 && (SPACES.has(ch) || DECIMAL.test(ch)))
      return false;
  }
  if (INT2.test(s2)) {
    const n = BigInt(s2);
    if ((n < 0n ? -n : n) > MAX_INT)
      return false;
  }
  return true;
}
var isAscii = (s2) => /^[\x00-\x7f]*$/.test(s2);
function regexOk(p) {
  if (!/^[\x20-\x7e]*$/.test(p))
    return false;
  let i = 0;
  let inClass = false;
  let prev = "";
  while (i < p.length) {
    const c = p[i];
    if (c === "\\") {
      if (i + 1 >= p.length || !ESCAPES.has(p[i + 1]))
        return false;
      i += 2;
      prev = "atom";
      continue;
    }
    if (inClass) {
      if (c === "[" || ["&&", "--", "||", "~~"].includes(p.slice(i, i + 2)))
        return false;
      inClass = c !== "]";
      i += 1;
      continue;
    }
    if (c === "[") {
      const start = p.slice(i + 1, i + 2) === "^" ? i + 2 : i + 1;
      if (p.slice(start, start + 1) === "]")
        return false;
      inClass = true;
      i = start;
      prev = "atom";
      continue;
    }
    if (c === "(" && p.slice(i + 1, i + 2) === "?" && ![":", "=", "!"].includes(p.slice(i + 2, i + 3)))
      return false;
    if (c === "{") {
      const m = QUANT.exec(p.slice(i));
      if (!m || !["atom", ")"].includes(prev))
        return false;
      i += m[0].length;
      prev = "q";
      continue;
    }
    if ("*+?".includes(c)) {
      if (prev === "q" && c !== "?")
        return false;
      prev = prev === "q" ? "lazy" : ["atom", ")"].includes(prev) ? "q" : c;
      i += 1;
      continue;
    }
    prev = c === ")" ? ")" : "(|".includes(c) ? "open" : "atom";
    i += 1;
  }
  return !inClass;
}
function checkCondition(op, value, identityAscii) {
  if ((op === "PERCENTAGE_SPLIT" || op === "IN") && value === null)
    throw new Unsupported("a condition with no value");
  let items = Array.isArray(value) ? value : [value];
  if (op === "IN" && typeof value === "string" && value.startsWith("[")) {
    if (value.includes("NaN") || value.includes("Infinity")) {
      throw new Unsupported("an IN list a receipt can't read the same way everywhere");
    }
    let parsed = null;
    try {
      parsed = JSON.parse(value);
    } catch {
    }
    if (Array.isArray(parsed))
      items = [value, ...parsed];
  }
  for (const v of items) {
    if (op === "IN" && typeof v !== "string")
      throw new Unsupported("an IN list with items that aren't strings");
    if (typeof v === "string" && !textOk(v))
      throw new Unsupported("a condition value with characters a receipt can't evaluate");
  }
  if (op === "MODULO" && typeof value === "string" && value.split("|").length === 2) {
    const [d, r] = value.split("|");
    if (pyFloat(d) === 0 && pyFloat(r) !== null)
      throw new Unsupported("a MODULO condition divides by zero");
  }
  if (op === "REGEX") {
    const pattern = value === null ? "None" : String(value);
    if (!regexOk(pattern) || WORDY.test(pattern) && !identityAscii) {
      throw new Unsupported("a regular expression a receipt can't evaluate the same way everywhere");
    }
    try {
      new RegExp(pattern, "y");
    } catch {
      throw new Unsupported("an invalid regular expression");
    }
  }
}

// ../js/dist/receipt-eval.js
var READABLE = ["$.identity.identifier", "$.identity.key", "$.environment.name", "$.environment.key"];
var OPERATORS = /* @__PURE__ */ new Set([
  "EQUAL",
  "GREATER_THAN",
  "LESS_THAN",
  "LESS_THAN_INCLUSIVE",
  "CONTAINS",
  "GREATER_THAN_INCLUSIVE",
  "NOT_CONTAINS",
  "NOT_EQUAL",
  "REGEX",
  "PERCENTAGE_SPLIT",
  "MODULO",
  "IS_SET",
  "IS_NOT_SET",
  "IN"
]);
var MAX_INT2 = 2 ** 53 - 1;
var isObj2 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var q3 = (v) => JSON.stringify(v ?? null);
var get = (o, k) => isObj2(o) && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : void 0;
var or = (v, d) => v === void 0 || v === null || v === false || v === 0 || v === "" || Array.isArray(v) && v.length === 0 || isObj2(v) && Object.keys(v).length === 0 ? d : v;
var utf82 = new TextEncoder();
function byBytes(a, b) {
  const x = utf82.encode(a);
  const y = utf82.encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i])
      return x[i] - y[i];
  }
  return x.length - y.length;
}
function checkTraits(traits) {
  if (!isObj2(traits))
    fail("RECEIPT_REJECTED", "traits must be an object");
  const out = {};
  for (const [k, v] of Object.entries(traits)) {
    if (!k || k.startsWith("$.") || !textOk(k))
      fail("RECEIPT_REJECTED", `unusable trait name ${q3(k)}`);
    if (!(v === null || ["string", "boolean", "number"].includes(typeof v))) {
      fail("RECEIPT_REJECTED", `trait ${q3(k)} must be a string, number, boolean or null`);
    }
    if (typeof v === "number" && (!Number.isFinite(v) || Number.isInteger(v) && Math.abs(v) > MAX_INT2)) {
      fail("RECEIPT_REJECTED", `trait ${q3(k)} is out of range`);
    }
    if (typeof v === "string" && !textOk(v))
      fail("RECEIPT_REJECTED", `trait ${q3(k)} has characters a receipt can't evaluate`);
    out[k] = typeof v === "number" && Object.is(v, -0) ? 0 : v;
  }
  return out;
}
function rule(r, read, ascii) {
  const type = get(r, "type");
  if (!isObj2(r) || type !== "ALL" && type !== "ANY" && type !== "NONE")
    throw new Unsupported("a segment rule of unknown type");
  const conds = or(get(r, "conditions"), []);
  const subs = or(get(r, "rules"), []);
  if (!Array.isArray(conds) || !Array.isArray(subs))
    throw new Unsupported("a malformed segment rule");
  const out = { type };
  if (conds.length)
    out.conditions = conds.map((c) => condition(c, read, ascii));
  if (subs.length)
    out.rules = subs.map((s2) => rule(s2, read, ascii));
  return out;
}
function condition(c, read, ascii) {
  const op = get(c, "operator");
  if (!isObj2(c) || typeof op !== "string" || !OPERATORS.has(op))
    throw new Unsupported("a condition with an unknown operator");
  const prop = or(get(c, "property_"), "");
  const value = get(c, "value") ?? null;
  if (typeof prop !== "string" || !(value === null || typeof value === "string" || op === "IN" && Array.isArray(value))) {
    throw new Unsupported("a malformed condition");
  }
  if (prop.startsWith("$.") && !READABLE.includes(prop))
    throw new Unsupported(`a condition reads ${prop}, which a receipt can't evaluate`);
  checkCondition(op, value, ascii);
  if (prop && !prop.startsWith("$."))
    read.add(prop);
  return { property: prop, operator: op, value };
}
var weightOk = (w) => typeof w === "number" && w >= 0 && w <= 100;
function feature(name, f, keys, priority) {
  const key = get(keys, "key");
  if (!isObj2(keys) || typeof key !== "string")
    throw new Unsupported(`no hashing key for ${q3(name)}`);
  const ordered = or(get(keys, "variants"), []);
  if (!Array.isArray(ordered) || !ordered.every((v) => isObj2(v) && Object.keys(v).length === 2 && Object.prototype.hasOwnProperty.call(v, "value") && weightOk(v["weight"]))) {
    throw new Unsupported(`malformed variants for ${q3(name)}`);
  }
  const sorted2 = [...ordered].map((v) => canonicalize(v)).sort(byBytes);
  if (`[${sorted2.join(",")}]` !== canonicalize(or(get(f, "variants"), []))) {
    throw new Unsupported(`the variant order recorded for ${q3(name)} doesn't match its variants`);
  }
  const out = { key, name, enabled: get(f, "enabled") === true, value: get(f, "value") ?? null };
  if (ordered.length)
    out.variants = ordered.map((v, i) => ({ value: v["value"] ?? null, weight: v["weight"], priority: i }));
  if (typeof priority === "number")
    out.priority = priority;
  return out;
}
function buildContext(state, flag, envName, identity) {
  const ev = get(state, "eval");
  const f = get(get(state, "flags"), flag);
  if (!isObj2(ev) || !isObj2(f))
    throw new Unsupported("the snapshot does not disclose the flag's evaluation keys");
  const envKey = get(ev, "env_key");
  if (typeof envKey !== "string" || typeof envName !== "string" || !textOk(envKey) || !textOk(envName)) {
    throw new Unsupported("the environment's name or key has characters a receipt can't evaluate");
  }
  const texts = [
    envKey,
    envName,
    identity.identifier,
    identity.key,
    ...Object.values(identity.traits).filter((v) => typeof v === "string")
  ];
  const ascii = texts.every(isAscii);
  const read = /* @__PURE__ */ new Set();
  const segments = [];
  const overrides = or(get(f, "segment_overrides"), {});
  if (!isObj2(overrides))
    throw new Unsupported("malformed segment overrides");
  for (const name of Object.keys(overrides).sort()) {
    const o = overrides[name];
    const seg = get(get(state, "segments"), name);
    const segKeys = get(get(ev, "segments"), name);
    const sk = get(segKeys, "key");
    if (!isObj2(seg) || typeof sk !== "string" || !/^[0-9]{1,15}$/.test(sk)) {
      throw new Unsupported(`the snapshot withholds segment ${q3(name)}`);
    }
    const rules = get(seg, "rules");
    if (!Array.isArray(rules) || !isObj2(o))
      throw new Unsupported(`segment ${q3(name)} has malformed rules`);
    const override = feature(flag, o, get(get(segKeys, "overrides"), flag), get(o, "priority"));
    segments.push([BigInt(sk), { key: sk, name, rules: rules.map((r) => rule(r, read, ascii)), overrides: [override] }]);
  }
  segments.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
  const byKey = /* @__PURE__ */ new Map();
  for (const [, s2] of segments)
    byKey.set(s2.key, s2);
  const ctx = {
    environment: { key: envKey, name: envName },
    identity,
    features: { [flag]: feature(flag, f, get(get(ev, "flags"), flag)) },
    segments: [...byKey.values()]
  };
  return { ctx, read };
}

// ../js/node_modules/@noble/hashes/esm/legacy.js
var SHA1_IV = /* @__PURE__ */ Uint32Array.from([
  1732584193,
  4023233417,
  2562383102,
  271733878,
  3285377520
]);
var p32 = /* @__PURE__ */ Math.pow(2, 32);
var K = /* @__PURE__ */ Array.from({ length: 64 }, (_, i) => Math.floor(p32 * Math.abs(Math.sin(i + 1))));
var MD5_IV = /* @__PURE__ */ SHA1_IV.slice(0, 4);
var MD5_W = /* @__PURE__ */ new Uint32Array(16);
var MD5 = class extends HashMD {
  constructor() {
    super(64, 16, 8, true);
    this.A = MD5_IV[0] | 0;
    this.B = MD5_IV[1] | 0;
    this.C = MD5_IV[2] | 0;
    this.D = MD5_IV[3] | 0;
  }
  get() {
    const { A, B, C, D } = this;
    return [A, B, C, D];
  }
  set(A, B, C, D) {
    this.A = A | 0;
    this.B = B | 0;
    this.C = C | 0;
    this.D = D | 0;
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      MD5_W[i] = view.getUint32(offset, true);
    let { A, B, C, D } = this;
    for (let i = 0; i < 64; i++) {
      let F, g, s2;
      if (i < 16) {
        F = Chi(B, C, D);
        g = i;
        s2 = [7, 12, 17, 22];
      } else if (i < 32) {
        F = Chi(D, B, C);
        g = (5 * i + 1) % 16;
        s2 = [5, 9, 14, 20];
      } else if (i < 48) {
        F = B ^ C ^ D;
        g = (3 * i + 5) % 16;
        s2 = [4, 11, 16, 23];
      } else {
        F = C ^ (B | ~D);
        g = 7 * i % 16;
        s2 = [6, 10, 15, 21];
      }
      F = F + A + K[i] + MD5_W[g];
      A = D;
      D = C;
      C = B;
      B = B + rotl(F, s2[i % 4]);
    }
    A = A + this.A | 0;
    B = B + this.B | 0;
    C = C + this.C | 0;
    D = D + this.D | 0;
    this.set(A, B, C, D);
  }
  roundClean() {
    clean(MD5_W);
  }
  destroy() {
    this.set(0, 0, 0, 0);
    clean(this.buffer);
  }
};
var md5 = /* @__PURE__ */ createHasher(() => new MD5());

// ../js/dist/engine.js
function hashedPercentage(ids, iterations = 1) {
  const parts = [];
  for (let i = 0; i < iterations; i++)
    parts.push(...ids);
  const digest = md5(new TextEncoder().encode(parts.join(",")));
  let n = 0n;
  for (const b of digest)
    n = n << 8n | BigInt(b);
  const value = Number(n % 9999n) / 9998 * 100;
  return value === 100 ? hashedPercentage(ids, iterations + 1) : value;
}
function property(ctx, prop) {
  const paths = {
    "$.identity.identifier": ctx.identity.identifier,
    "$.identity.key": ctx.identity.key,
    "$.environment.name": ctx.environment.name,
    "$.environment.key": ctx.environment.key
  };
  if (Object.prototype.hasOwnProperty.call(paths, prop))
    return contextValue(paths[prop]);
  const traits = ctx.identity.traits;
  return Object.prototype.hasOwnProperty.call(traits, prop) ? contextValue(traits[prop]) : NONE;
}
var OPS = {
  EQUAL: "eq",
  NOT_EQUAL: "ne",
  GREATER_THAN: "gt",
  GREATER_THAN_INCLUSIVE: "ge",
  LESS_THAN: "lt",
  LESS_THAN_INCLUSIVE: "le",
  CONTAINS: "in"
};
function compare(op, a, b) {
  switch (op) {
    case "eq":
      return a === b;
    case "ne":
      return a !== b;
    case "gt":
      return a > b;
    case "ge":
      return a >= b;
    case "lt":
      return a < b;
    case "le":
      return a <= b;
    case "in":
      return typeof a === "string" && typeof b === "string" && a.includes(b);
  }
}
function typed(op, seg, c) {
  if (c.t === "str" && seg !== null && seg.endsWith(":semver")) {
    const a = parseSemver(c.v);
    const b = parseSemver(seg.slice(0, -7));
    if (a === null || b === null || op === "in")
      return false;
    const r = compareSemver(a, b);
    return { eq: r === 0, ne: r !== 0, gt: r > 0, ge: r >= 0, lt: r < 0, le: r <= 0 }[op];
  }
  switch (c.t) {
    case "bool":
      return op !== "in" && compare(op, c.v, !(seg === "False" || seg === "false"));
    case "int": {
      const m = pyInt(seg);
      return m !== null && op !== "in" && compare(op, c.v, m);
    }
    case "float": {
      const m = pyFloat(seg);
      return m !== null && op !== "in" && compare(op, c.v, m);
    }
    case "str":
      return compare(op, c.v, seg === null ? "None" : seg);
    case "none":
      return false;
  }
}
function inValues(value) {
  if (Array.isArray(value))
    return new Set(value);
  const text = value;
  if (text.startsWith("[")) {
    try {
      const parsed = JSON.parse(text);
      if (Array.isArray(parsed))
        return new Set(parsed);
    } catch {
    }
  }
  return new Set(text.split(","));
}
function condition2(ctx, cond, segmentKey) {
  const op = cond.operator;
  const c = op === "PERCENTAGE_SPLIT" && !cond.property ? { t: "str", v: ctx.identity.key } : property(ctx, cond.property);
  if (op === "IN")
    return (c.t === "str" || c.t === "int") && inValues(cond.value).has(pyStr(c));
  const seg = cond.value;
  if (op === "PERCENTAGE_SPLIT") {
    if (c.t === "none")
      return false;
    const limit = pyFloat(seg);
    return limit !== null && hashedPercentage([segmentKey, pyStr(c)]) <= limit;
  }
  if (op === "IS_NOT_SET")
    return c.t === "none";
  if (op === "IS_SET")
    return c.t !== "none";
  if (c.t === "none")
    return false;
  if (op === "NOT_CONTAINS")
    return c.t === "str" && !c.v.includes(seg === null ? "None" : seg);
  if (op === "REGEX")
    return new RegExp(seg === null ? "None" : seg, "y").test(pyStr(c));
  if (op === "MODULO") {
    if (c.t !== "int" && c.t !== "float" && c.t !== "bool")
      return false;
    if (!seg)
      return false;
    const parts = seg.split("|");
    const d = parts.length === 2 ? pyFloat(parts[0]) : null;
    const r = parts.length === 2 ? pyFloat(parts[1]) : null;
    if (d === null || r === null)
      return false;
    const x = c.t === "bool" ? c.v ? 1 : 0 : Number(c.v);
    return pyMod(x, d) === r;
  }
  const cmp2 = OPS[op];
  return cmp2 !== void 0 && typed(cmp2, seg, c);
}
var match = (type, items) => {
  if (type === "ALL")
    return items.every((f) => f());
  const any = items.some((f) => f());
  return type === "ANY" ? any : !any;
};
function matchesRule(ctx, rule2, segmentKey) {
  const conds = rule2.conditions ?? [];
  const subs = rule2.rules ?? [];
  const a = conds.length ? match(rule2.type, conds.map((c) => () => condition2(ctx, c, segmentKey))) : true;
  const b = subs.length ? match(rule2.type, subs.map((r) => () => matchesRule(ctx, r, segmentKey))) : true;
  return a && b;
}
var inSegment = (ctx, s2) => s2.rules.length > 0 && s2.rules.every((r) => matchesRule(ctx, r, s2.key));
function result(ctx, f, reason) {
  let value = f.value;
  if (f.variants && f.variants.length) {
    const p = hashedPercentage([f.key, ctx.identity.key]);
    let start = 0;
    for (const v of [...f.variants].sort((a, b) => a.priority - b.priority)) {
      const limit = v.weight + start;
      if (start <= p && p < limit) {
        reason = `SPLIT; weight=${pyStr(contextValue(v.weight))}`;
        value = v.value;
        break;
      }
      start = limit;
    }
  }
  return { enabled: f.enabled, value, reason };
}
function evaluate(ctx, flag) {
  let best = null;
  for (const s2 of ctx.segments) {
    if (!inSegment(ctx, s2))
      continue;
    for (const o of s2.overrides) {
      if (o.name !== flag)
        continue;
      if (best === null || (o.priority ?? Infinity) < (best.f.priority ?? Infinity))
        best = { f: o, segment: s2.name };
    }
  }
  if (best)
    return result(ctx, best.f, `TARGETING_MATCH; segment=${best.segment}`);
  const targeted = ctx.segments.some((s2) => s2.overrides.some((o) => o.name === flag));
  return result(ctx, ctx.features[flag], targeted ? "DEFAULT" : "STATIC");
}

// ../js/dist/vrf.js
var Point = ed25519.Point;
var Q = ed25519.Point.Fn.ORDER;
var SUITE = 3;
var C_LEN = 16;
var PT_LEN = 32;
var le = (b) => {
  let n = 0n;
  for (let i = b.length - 1; i >= 0; i--)
    n = n << 8n | BigInt(b[i]);
  return n;
};
function decode(b) {
  try {
    return Point.fromBytes(b, false);
  } catch {
    return null;
  }
}
var h = (...parts) => sha512(concatBytes2(...parts));
var byte = (n) => Uint8Array.of(n);
function toCurve(pk, alpha) {
  for (let ctr = 0; ctr < 256; ctr++) {
    const p = decode(h(byte(SUITE), byte(1), pk, alpha, byte(ctr), byte(0)).subarray(0, 32));
    if (p !== null) {
      const q6 = p.clearCofactor();
      if (!q6.is0())
        return q6;
    }
  }
  throw new Error("encode_to_curve failed");
}
function challenge(...points) {
  return le(h(byte(SUITE), byte(2), ...points.map((p) => p.toBytes()), byte(0)).subarray(0, C_LEN));
}
function vrfVerify(pk, pi, alpha) {
  const y = decode(pk);
  if (y === null || y.isSmallOrder() || pi.length !== PT_LEN + C_LEN + 32)
    return null;
  const gamma = decode(pi.subarray(0, PT_LEN));
  const c = le(pi.subarray(PT_LEN, PT_LEN + C_LEN));
  const s2 = le(pi.subarray(PT_LEN + C_LEN));
  if (gamma === null || s2 >= Q)
    return null;
  const hp = toCurve(pk, alpha);
  const u = Point.BASE.multiplyUnsafe(s2).subtract(y.multiplyUnsafe(c));
  const v = hp.multiplyUnsafe(s2).subtract(gamma.multiplyUnsafe(c));
  if (challenge(y, hp, gamma, u, v) !== c)
    return null;
  return h(byte(SUITE), byte(3), gamma.clearCofactor().toBytes(), byte(0));
}

// ../js/dist/receipt.js
var RECEIPT_FORMAT = "flagtrail-receipt-v1";
var COUNTED = ["identity_overrides"];
var HEX = /^(?:[0-9a-f]{2})+$/;
var Withheld = class extends Unsupported {
};
var get2 = (o, k) => isObj2(o) && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : void 0;
var reject4 = (message) => fail("RECEIPT_REJECTED", message);
function verifyReceipt(bundle, keys, options = {}) {
  const r = verify2(asObject(bundle), keys, options);
  const want = options.expect;
  if (want?.identity !== void 0 && want.identity !== r.identity.identifier) {
    reject4(`this receipt is for identity ${q3(r.identity.identifier)}, not ${q3(want.identity)}`);
  }
  if (want?.flag !== void 0 && want.flag !== r.flag)
    reject4(`this receipt is about flag ${q3(r.flag)}, not ${q3(want.flag)}`);
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== void 0 && !names.includes(want.environment.trim())) {
    reject4(`this receipt is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  return r;
}
function identityOf(b) {
  const ident = b["identity"];
  const id = get2(ident, "identifier");
  if (!isObj2(ident) || typeof id !== "string" || !id)
    reject4("a receipt must name its identity");
  const i = ident;
  if (Object.keys(i).some((k) => !["identifier", "traits", "key"].includes(k)))
    reject4("unknown field in the receipt's identity");
  const has = (k) => Object.prototype.hasOwnProperty.call(i, k);
  if (has("key") && !(typeof i["key"] === "string" && i["key"]))
    reject4("a stated identity key must be a non-empty string");
  if (!textOk(id) || !textOk(has("key") ? i["key"] : ""))
    reject4("the identity has characters a receipt can't evaluate");
  const traits = checkTraits(has("traits") ? i["traits"] : {});
  return { identifier: id, traits, ...has("key") ? { key: i["key"] } : {} };
}
var betas = /* @__PURE__ */ new Map();
function betaOf(pk, pi, alpha) {
  const k = `${pk}|${pi}|${encodeHex(alpha)}`;
  let beta = betas.get(k);
  if (beta === void 0) {
    if (betas.size >= 1 << 16)
      betas.clear();
    beta = vrfVerify(decodeHex(pk), decodeHex(pi), alpha);
    betas.set(k, beta);
  }
  return beta;
}
function listed(state, flag, ident, envId, proofs, seq, problems) {
  const ev = state["eval"];
  const pk = get2(ev, "index_key");
  const mine = or(get2(get2(state["flags"], flag), "identity_overrides"), {});
  const pi = isObj2(proofs) && typeof pk === "string" ? get2(proofs, pk) : void 0;
  const alpha = canonicalizeBytes(["flagtrail-identity-v1", envId, ident]);
  const beta = typeof pi === "string" && HEX.test(pi) && typeof pk === "string" && HEX.test(pk) ? betaOf(pk, pi, alpha) : null;
  if (beta === null)
    throw new Unsupported("no valid index proof for this identity, so an override can't be ruled out");
  const index = or(get2(get2(get2(ev, "flags"), flag), "identities"), []);
  if (!isObj2(mine) || !Array.isArray(index) || !index.every((t) => typeof t === "string")) {
    throw new Unsupported("a malformed identity index");
  }
  const tags = index;
  const has = Object.prototype.hasOwnProperty.call(mine, ident);
  if (tags.includes(encodeHex(beta.subarray(0, 16)))) {
    if (!has) {
      problems.push(`snapshot ${seq} withholds this identity's override`);
      throw new Withheld();
    }
    if (!isObj2(mine[ident]))
      throw new Unsupported("a malformed identity override");
    return mine[ident];
  }
  if (has)
    throw new Unsupported("an override shown for this identity isn't in the snapshot's index");
  return null;
}
function served(e, flag, ident, env, proofs, problems, read) {
  const state = get2(e["data"], "state");
  const seq = e["seq"];
  try {
    if (!isObj2(state) || !isObj2(state["eval"]) || !isObj2(get2(get2(state, "flags"), flag))) {
      throw new Unsupported("it does not disclose the flag's evaluation keys");
    }
    const settings = get2(state, "settings");
    if (get2(settings, "use_identity_overrides_in_local_eval") !== true) {
      problems.push(`snapshot ${seq} doesn't show Flagsmith including identity overrides in what flagtrail records, so an override can't be ruled out`);
    }
    const override = listed(state, flag, ident.identifier, env.id, proofs, seq, problems);
    if (override !== null) {
      if (or(override["variants"], null) !== null)
        throw new Unsupported("an identity override with variants");
      return { enabled: override["enabled"] === true, value: override["value"] ?? null, reason: "IDENTITY_OVERRIDE" };
    }
    let key;
    if (get2(settings, "use_identity_composite_key_for_hashing") === true) {
      key = `${pyStrOf(get2(state["eval"], "env_key"))}_${ident.identifier}`;
    } else if (ident.key !== void 0) {
      key = ident.key;
    } else {
      throw new Unsupported("Flagsmith hashes this environment's identities by internal id: state it as the identity key");
    }
    const { ctx, read: used } = buildContext(state, flag, env.name, { identifier: ident.identifier, key, traits: ident.traits });
    for (const t of used)
      read.add(t);
    return evaluate(ctx, flag);
  } catch (err) {
    if (err instanceof Withheld)
      return null;
    if (err instanceof Unsupported) {
      problems.push(`snapshot ${seq} can't be evaluated: ${err.message}`);
      return null;
    }
    throw err;
  }
}
var pyStrOf = (v) => typeof v === "string" ? v : v === void 0 || v === null ? "None" : canonicalize(v);
function verify2(b, keys, options) {
  if (b["format"] !== RECEIPT_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail receipt");
  const ident = identityOf(b);
  const { result: att, entries } = openAttestation(b["attestation"], keys, options, COUNTED);
  const env = att.environment;
  const problems = [...att.problems];
  const points = [];
  const read = /* @__PURE__ */ new Set();
  let last = "";
  for (const { entry: e } of entries) {
    const d = e["data"];
    const did = get2(d, "environment_id");
    if (e["kind"] !== SNAPSHOT_KIND || !isObj2(d) || typeof did !== typeof env.id || did !== env.id)
      continue;
    const now = served(e, att.flag, ident, env, b["index_proofs"], problems, read);
    if (canonicalize(now) !== last) {
      points.push({ seq: e["seq"], at: e["at"], served: now });
      last = canonicalize(now);
    }
  }
  return Object.freeze({
    origin: att.origin,
    signedSize: att.signedSize,
    identity: ident,
    flag: att.flag,
    environment: env,
    window: att.window,
    covers: att.covers,
    served: points,
    traitsUsed: [...read].sort(),
    traitsUnstated: [...read].filter((t) => !Object.prototype.hasOwnProperty.call(ident.traits, t)).sort(),
    complete: problems.length === 0,
    problems,
    entriesChecked: att.entriesChecked,
    alertsInPeriod: att.alertsInPeriod
  });
}

// ../js/dist/blast.js
var BLAST_FORMAT = "flagtrail-blast-v1";
var MAX_BLAST_IDENTITIES = 2e3;
var MAX_PROBLEMS = 50;
var COUNTED2 = ["identity_overrides"];
var own2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var reject5 = (message) => fail("BLAST_REJECTED", message);
var TIME3 = /^(\d{4})-(\d{1,2})-(\d{1,2})T(\d{1,2}):(\d{1,2}):(\d{1,2})\.(\d{1,6})Z$/;
function microseconds(at) {
  const m = TIME3.exec(at);
  if (m === null)
    throw new TypeError(`not a trail time: ${q3(at)}`);
  const [y, mo, d, h2, mi, s2] = m.slice(1, 7).map(Number);
  const t = /* @__PURE__ */ new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h2, mi, s2, 0);
  if (y < 1 || t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d || t.getUTCHours() !== h2 || t.getUTCMinutes() !== mi || t.getUTCSeconds() !== s2) {
    throw new TypeError(`not a valid time: ${q3(at)}`);
  }
  return BigInt(t.getTime() / 1e3) * 1000000n + BigInt(m[7].padEnd(6, "0"));
}
function verifyBlast(bundle, keys, options = {}) {
  let r;
  try {
    r = verify3(asObject(bundle), keys, options);
  } catch (err) {
    if (err instanceof FlagtrailError)
      throw err;
    throw new ProofError("BLAST_REJECTED", `malformed blast radius: ${String(err)}`, { cause: err });
  }
  try {
    if (options.expect)
      bind(r, options.expect);
  } catch (err) {
    if (err instanceof ProofError && err.code === "ATTESTATION_REJECTED")
      reject5(err.message);
    throw err;
  }
  return r;
}
function people(b) {
  const pop = b["population"];
  const list = isObj2(pop) && own2(pop, "identities") ? pop["identities"] : void 0;
  const source = isObj2(pop) && own2(pop, "source") ? pop["source"] : void 0;
  if (typeof source !== "string" || !Array.isArray(list) || list.length < 1 || list.length > MAX_BLAST_IDENTITIES) {
    reject5(`a blast radius states a source and 1 to ${MAX_BLAST_IDENTITIES} identities`);
  }
  const out = list.map((p) => identityOf({ identity: p }));
  if (new Set(out.map((p) => p.identifier)).size !== out.length)
    reject5("an identity is listed twice");
  return { source, people: out };
}
function verify3(b, keys, options) {
  if (b["format"] !== BLAST_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail blast radius");
  if (!own2(b, "population"))
    throw new TypeError("no population");
  const { source, people: who } = people(b);
  const proofs = own2(b, "index_proofs") ? b["index_proofs"] : void 0;
  if (!isObj2(proofs))
    reject5("a blast radius needs index proofs");
  const { result: att, entries } = openAttestation(b["attestation"], keys, options, COUNTED2);
  const { flag, environment: env, window } = att;
  const snaps = entries.map((p) => p.entry).filter((e) => {
    const d = e["data"];
    const did = isObj2(d) && own2(d, "environment_id") ? d["environment_id"] : void 0;
    return e["kind"] === SNAPSHOT_KIND && isObj2(d) && typeof did === typeof env.id && did === env.id;
  });
  const end = window.to !== null ? window.to : att.covers.to;
  const spans = [];
  snaps.forEach((e, i) => {
    const at = e["at"];
    const nxt = i + 1 < snaps.length ? snaps[i + 1]["at"] : null;
    if (at > end || nxt !== null && nxt <= window.from)
      return;
    const lo = at > window.from ? at : window.from;
    const hi = nxt !== null ? nxt < end ? nxt : end : end;
    spans.push([i, lo, hi > lo ? hi : lo]);
  });
  const problems = [...att.problems];
  const found = [];
  const read = /* @__PURE__ */ new Set();
  const rows = [];
  for (const p of who) {
    const mine = [];
    const pi = own2(proofs, p.identifier) ? proofs[p.identifier] : void 0;
    const got = spans.map(([i]) => served(snaps[i], flag, p, env, pi, mine, read));
    rows.push(got.map((g) => g === null ? null : canonicalize({ enabled: g.enabled, value: g.value })));
    const name = `identity ${q3(p.identifier)}`;
    found.push(...mine.map((m) => m.split("this identity").join(name)));
  }
  const unique = [...new Set(found)];
  problems.push(...unique.slice(0, MAX_PROBLEMS));
  if (unique.length > MAX_PROBLEMS)
    problems.push(`and ${unique.length - MAX_PROBLEMS} more problems like these`);
  const traitsUsed = [...read].sort();
  return Object.freeze({
    origin: att.origin,
    signedSize: att.signedSize,
    flag,
    environment: env,
    window,
    population: { source, identities: who.length },
    ...tally(rows, spans),
    traitsUsed,
    traitsUnstated: traitsUsed.filter((t) => who.some((p) => !Object.prototype.hasOwnProperty.call(p.traits, t))),
    complete: problems.length === 0,
    problems,
    entriesChecked: att.entriesChecked,
    alertsInPeriod: att.alertsInPeriod,
    covers: att.covers
  });
}
function tally(rows, spans) {
  const lengths = spans.map(([, lo, hi]) => microseconds(hi) - microseconds(lo));
  const periods = spans.map(([, lo, hi], n) => {
    const counts = /* @__PURE__ */ new Map();
    for (const row of rows) {
      const k = row[n];
      if (k !== null && k !== void 0)
        counts.set(k, (counts.get(k) ?? 0) + 1);
    }
    return {
      from: lo,
      to: hi,
      us: Number(lengths[n]),
      served: [...counts.keys()].sort().map((k) => outcome(k, { identities: counts.get(k) })),
      unevaluated: rows.filter((row) => row[n] === null).length
    };
  });
  const stats = /* @__PURE__ */ new Map();
  for (const row of rows) {
    const mine = /* @__PURE__ */ new Map();
    row.forEach((k, n) => {
      if (k === null)
        return;
      mine.set(k, (mine.get(k) ?? 0n) + lengths[n]);
      const start = spans[n][1];
      const s2 = stats.get(k) ?? { identities: 0, longest: 0n, total: 0n, first_at: start };
      if (start < s2.first_at)
        s2.first_at = start;
      stats.set(k, s2);
    });
    for (const [k, us] of mine) {
      const s2 = stats.get(k);
      s2.identities += 1;
      if (us > s2.longest)
        s2.longest = us;
      s2.total += us;
    }
  }
  return {
    outcomes: [...stats.keys()].sort().map((k) => {
      const s2 = stats.get(k);
      return outcome(k, { identities: s2.identities, longest_us: Number(s2.longest), identity_us: Number(s2.total), first_at: s2.first_at });
    }),
    periods,
    changed: rows.filter((row) => new Set(row.filter((k) => k !== null)).size > 1).length,
    unevaluated: rows.filter((row) => row.some((k) => k === null)).length
  };
}
function outcome(key, extra) {
  const s2 = JSON.parse(key);
  return { enabled: s2["enabled"], value: s2["value"], ...extra };
}

// ../js/dist/compliance-controls.js
var WS = " \\t\\n\\r\\f\\v";
var EMAIL = new RegExp(`^[^@${WS}]+@[^@${WS}]+\\.[^@${WS}]+$`);
var USER = /^user #[0-9]+$/;
function explainedBy(c) {
  const xs = c.explanations ?? [];
  return xs.map((x) => ({ by: x.by, by_verified: x.by_verified }));
}
var PROCESS = {
  silent: ["SILENT", "changed what users were served, and Flagsmith never reported it (a direct database edit, or a change nothing logged)"],
  uncorroborated: ["UNCORROBORATED", "reported, but Flagsmith's own audit log has no such change (a forged or replayed report)"],
  unexplained: ["UNEXPLAINED", "changed with no report linked to it"]
};
var ALERT_KINDS = {
  HIDDEN_WRITE: "HIDDEN_WRITE",
  FLAGSMITH_AUDIT_HISTORY_CHANGED: "AUDIT_LOG_ALTERED",
  FLAGSMITH_AUDIT_MISSED: "AUDIT_LOG_ALTERED",
  ...Object.fromEntries([
    "TRAIL_TAMPERED",
    "AUDIT_FAILED",
    "SEALING_BLOCKED",
    "BULK_REWRITE",
    "UNSEALED_AT_STARTUP",
    "ANCHOR_PUBLISH_FAILED"
  ].map((c) => [c, "LOG_INTEGRITY"])),
  STALE_WEBHOOK: "REPLAYED_REPORT"
};
var CONTROLS = [
  [
    "change_process",
    "Every change to what users were served went through Flagsmith's change process: it was reported, and Flagsmith's own audit log agrees",
    ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.32"],
    ["SILENT", "UNCORROBORATED", "UNEXPLAINED", "HIDDEN_WRITE"]
  ],
  [
    "attribution",
    "Every change is attributable to a named person",
    ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.15"],
    ["API_KEY", "UNATTRIBUTED"]
  ],
  [
    "record_integrity",
    "The change record is complete and tamper-evident, and Flagsmith's audit log was not altered",
    ["SOC 2 CC7.2", "ISO/IEC 27001:2022 A.8.15"],
    ["LOG_INTEGRITY", "AUDIT_LOG_ALTERED", "INCOMPLETE_EVIDENCE"]
  ],
  [
    "monitoring",
    "Changes were monitored without interruption",
    ["SOC 2 CC7.2", "ISO/IEC 27001:2022 A.8.16"],
    ["MONITORING_GAP"]
  ]
];
var APPROVAL = {
  id: "approval",
  title: "Changes were approved by someone other than their author",
  clauses: ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.32"],
  status: "not_assessed",
  detail: "no approval policy is configured",
  exceptions: 0
};
var byCodePoint = (a, b) => {
  const x = Array.from(a, (c) => c.codePointAt(0));
  const y = Array.from(b, (c) => c.codePointAt(0));
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i])
      return x[i] - y[i];
  }
  return x.length - y.length;
};
function actorKind(actor) {
  if (typeof actor !== "string" || actor === "" || actor === "unknown")
    return "unknown";
  return EMAIL.test(actor) || USER.test(actor) ? "person" : "api_key";
}
function attribution(said) {
  const kinds = new Set(said.map(([, a]) => actorKind(a)));
  const keyless = said.some(([k, a]) => k === "flagsmith.audit" && actorKind(a) === "unknown");
  if (kinds.has("person") && !keyless)
    return "person";
  return kinds.has("api_key") || kinds.has("person") ? "api_key" : "unknown";
}
function assess(r) {
  const reports = new Map(r.reports.map((x) => [x.seq, x]));
  const changes2 = [];
  const found = [];
  for (const c of r.changes) {
    const mine = c.reported_by.filter((s2) => reports.has(s2)).map((s2) => reports.get(s2));
    const actors = [...new Set(mine.map((x) => x.actor).filter((a) => actorKind(a) !== "unknown"))].sort(byCodePoint);
    const who = c.verdict === "reported" ? attribution(mine.map((x) => [x.kind, x.actor])) : null;
    changes2.push({ ...c, actors, attribution: who });
    const where2 = { seq: c.seq, at: c.at, flag: c.flag, path: c.path };
    const rule2 = Object.hasOwn(PROCESS, c.verdict) ? PROCESS[c.verdict] : void 0;
    if (rule2)
      found.push({ kind: rule2[0], ...where2, detail: rule2[1], explained_by: explainedBy(c) });
    else if (who === "api_key") {
      found.push({ kind: "API_KEY", ...where2, detail: `made with an API key (${actors.join(", ") || "unnamed"}), not by a named person` });
    } else if (who === "unknown")
      found.push({ kind: "UNATTRIBUTED", ...where2, detail: "no report names who made it" });
  }
  for (const a of r.alerts) {
    if (typeof a.code === "object" && a.code !== null)
      throw new TypeError("unhashable alert code");
    const kind = typeof a.code === "string" && Object.hasOwn(ALERT_KINDS, a.code) ? ALERT_KINDS[a.code] : void 0;
    if (kind !== void 0) {
      found.push({ kind, seq: a.seq, at: a.at, flag: null, path: null, detail: `${String(a.code)}: ${pyStr2(a.title)}` });
    }
  }
  for (const g of r.gaps) {
    found.push({
      kind: "MONITORING_GAP",
      seq: null,
      at: g.from,
      flag: null,
      path: null,
      detail: `nothing was recorded from ${g.from} to ${g.to}`
    });
  }
  if (!r.complete) {
    found.push({
      kind: "INCOMPLETE_EVIDENCE",
      seq: null,
      at: r.period.from,
      flag: null,
      path: null,
      detail: `${r.problems.length} problem(s) with the proof: see problems`
    });
  }
  found.sort((x, y) => x.at < y.at ? -1 : x.at > y.at ? 1 : (x.seq ?? -1) - (y.seq ?? -1));
  const controls = CONTROLS.map(([id, title, clauses, kinds]) => {
    const n = found.filter((x) => kinds.includes(x.kind)).length;
    return { id, title, clauses, status: n ? "exceptions" : "passed", exceptions: n };
  });
  controls.push(APPROVAL);
  const people2 = [...new Set(changes2.flatMap((c) => c.attribution === "person" ? c.actors.filter((a) => actorKind(a) === "person") : []))].sort(byCodePoint);
  const count2 = (k) => changes2.filter((c) => c.attribution === k).length;
  return { changes: changes2, exceptions: found, controls, summary: {
    changes: changes2.length,
    people: people2,
    by_attribution: { person: count2("person"), api_key: count2("api_key"), unknown: count2("unknown") },
    exceptions: found.length,
    controls_passed: controls.filter((c) => c.status === "passed").length,
    controls_assessed: CONTROLS.length
  } };
}
function pyStr2(v) {
  if (v === null || v === void 0)
    return "None";
  if (typeof v === "boolean")
    return v ? "True" : "False";
  return typeof v === "string" ? v : String(v);
}

// ../js/dist/postmortem-report.js
var SNAPSHOT = "flagsmith.snapshot";
var REPORTS = ["flagsmith.flag", "flagsmith.audit"];
var ALERT = "flagtrail.alert";
var EXPLAINED = "flagtrail.explained";
var COUNTED3 = "identity_overrides";
var VERDICTS = [["UNCORROBORATED_CHANGE", "uncorroborated"], ["SILENT_CHANGE", "silent"]];
var isObj3 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var own3 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var get3 = (o, k) => isObj3(o) && own3(o, k) ? o[k] : null;
var isInt = (v) => typeof v === "number" && Number.isInteger(v);
var eq = (a, b) => canonicalize(a) === canonicalize(b);
var sorted = (xs) => [...new Set(xs)].sort();
var pathIs = (p, ...want) => want.every((w, i) => p[i] === w);
var pyStr3 = (v) => v === null || v === void 0 ? "None" : v === true ? "True" : v === false ? "False" : String(v);
function served2(o) {
  const state = get3(o.entry["data"], "state");
  if (!isObj3(state) || !own3(state, "flags") || !isObj3(state["flags"]) || !own3(state, "segments") || !own3(state, "settings"))
    return null;
  const hidden = /* @__PURE__ */ new Map();
  for (const r of o.redacted) {
    const p = r.path;
    if (p.length === 4 && pathIs(p, "state", "flags") && p[3] === COUNTED3)
      hidden.set(String(p[2]), r.hidden);
  }
  const flags = {};
  for (const [f, v] of Object.entries(state["flags"])) {
    const flag = isObj3(v) ? { ...v } : {};
    if (own3(flag, COUNTED3)) {
      const shown = flag[COUNTED3];
      flag[COUNTED3] = (isObj3(shown) ? Object.keys(shown).length : 0) + (hidden.get(f) ?? 0);
    }
    flags[f] = flag;
  }
  const out = { flags, segments: state["segments"], settings: state["settings"] };
  if (own3(state, "experiments"))
    out["experiments"] = state["experiments"];
  return out;
}
function walk2(a, b, path, out) {
  if (isObj3(a) && isObj3(b)) {
    for (const key of sorted([...Object.keys(a), ...Object.keys(b)])) {
      const sub = [...path, key];
      if (!own3(a, key))
        out.push({ op: "added", path: sub, before: null, after: b[key] });
      else if (!own3(b, key))
        out.push({ op: "removed", path: sub, before: a[key], after: null });
      else
        walk2(a[key], b[key], sub, out);
    }
  } else if (!eq(a, b)) {
    out.push({ op: "changed", path, before: a, after: b });
  }
}
function overlaps(path, other) {
  if (typeof other !== "string")
    return false;
  const p = path.join(".");
  return other === p || other.startsWith(p + ".") || p.startsWith(other + ".");
}
function report(o, scope) {
  const e = o.entry;
  const d = e["data"];
  const hidden = o.redacted.some((r) => r.path.length === 1 && (r.path[0] === "before" || r.path[0] === "after"));
  return {
    seq: e["seq"],
    at: e["at"],
    kind: e["kind"],
    scope,
    event: get3(d, "event"),
    actor: get3(d, "actor"),
    feature: get3(d, "feature"),
    log: get3(d, "log"),
    after: get3(d, "after"),
    freshness: get3(d, "freshness"),
    identity_level: hidden
  };
}
function alert(e) {
  const d = e["data"];
  return {
    seq: e["seq"],
    at: e["at"],
    code: get3(d, "code"),
    severity: get3(d, "severity"),
    title: get3(d, "title"),
    detail: get3(d, "detail"),
    about: get3(d, "about")
  };
}
function build(entries, scopeOf, window, until, mine, concerns, problems) {
  const { from: start, to: end } = window;
  const within = (at) => start <= at && (end === null || at <= end);
  const bySeq = new Map(entries.map((o) => [o.entry["seq"], o.entry]));
  const reports = /* @__PURE__ */ new Map();
  for (const o of entries) {
    const seq = o.entry["seq"];
    if (REPORTS.includes(o.entry["kind"]) && mine.has(seq)) {
      reports.set(seq, report(o, scopeOf(o.entry["data"]) ?? ""));
    }
  }
  const alerts = entries.map((o) => o.entry).filter((e) => e["kind"] === ALERT && concerns(e["data"]));
  const afterwards = /* @__PURE__ */ new Map();
  for (const { entry: e } of entries) {
    const snap = get3(e["data"], "snapshot");
    const by = get3(e["data"], "explained_by");
    if (e["kind"] === EXPLAINED && mine.has(e["seq"]) && isInt(snap) && Array.isArray(by)) {
      afterwards.set(snap, [...afterwards.get(snap) ?? [], ...by]);
    }
  }
  const changes2 = [];
  const linked = /* @__PURE__ */ new Set();
  const first = entries[0]?.entry["seq"];
  let prev = null;
  for (const o of entries) {
    const e = o.entry;
    const seq = e["seq"];
    const d = e["data"];
    if (e["kind"] !== SNAPSHOT || !mine.has(seq) || !isObj3(d) || !own3(d, "state"))
      continue;
    const now = served2(o);
    if (now === null)
      continue;
    if (prev !== null && !(isInt(get3(d, "previous")) && get3(d, "previous") === prev.seq)) {
      problems.push(`snapshot ${seq} names snapshot ${pyStr3(get3(d, "previous"))} as the one before it, but the trail's is ${prev.seq}`);
    }
    if (prev !== null && within(e["at"])) {
      changes2.push(...judge(e, prev.state, now, reports, alerts, afterwards, linked, first, problems));
    }
    prev = { seq, state: now };
  }
  const shown = [...reports].filter(([s2, r]) => within(r.at) || linked.has(s2)).map(([, r]) => r);
  const aboutWindow = (a) => {
    const about = get3(a["data"], "about");
    const target = isInt(about) ? bySeq.get(about) : void 0;
    return target !== void 0 && within(target["at"]);
  };
  const late = (a) => within(a["at"]) || until !== null && a["at"] <= until && aboutWindow(a);
  const told = alerts.filter(late).map(alert);
  const elsewhere = entries.filter((o) => o.entry["kind"] === ALERT && !concerns(o.entry["data"]) && within(o.entry["at"])).length;
  const actors = sorted(shown.map((r) => r.actor).filter((a) => typeof a === "string"));
  const flags = sorted(changes2.filter((c) => c.path.length > 1 && c.path[0] === "flags").map((c) => c.path[1]));
  const n = (v) => changes2.filter((c) => c.verdict === v).length;
  return {
    changes: changes2,
    reports: shown,
    alerts: told,
    alertsElsewhere: elsewhere,
    summary: {
      changes: changes2.length,
      reported: n("reported"),
      silent: n("silent"),
      uncorroborated: n("uncorroborated"),
      unexplained: n("unexplained"),
      flags,
      actors,
      alerts: told.length,
      critical: told.filter((a) => a.severity === "critical").length
    },
    baseline: { seq: first, at: entries[0]?.entry["at"] }
  };
}
function judge(e, before, after, reports, alerts, late, linked, first, problems) {
  const seq = e["seq"];
  const raw = get3(e["data"], "explained_by");
  const refs = [...Array.isArray(raw) ? raw : [], ...late.get(seq) ?? []].filter(isInt);
  for (const s2 of refs) {
    if (first <= s2 && !reports.has(s2)) {
      problems.push(`snapshot ${seq} says report ${s2} explains it, but entry ${s2} is no report about this environment`);
    }
  }
  const known = refs.filter((s2) => reports.has(s2)).map((s2) => reports.get(s2));
  for (const r of known)
    linked.add(r.seq);
  const about = alerts.filter((a) => {
    const x = get3(a["data"], "about");
    return isInt(x) && x === seq;
  });
  const diff = [];
  walk2(before, after, [], diff);
  return diff.map((c) => {
    let verdict = refs.length ? "reported" : "unexplained";
    for (const [code, name] of [...VERDICTS].reverse()) {
      for (const a of about) {
        const listed2 = get3(get3(a["data"], "context"), "changes");
        if (get3(a["data"], "code") === code && Array.isArray(listed2) && listed2.some((x) => isObj3(x) && overlaps(c.path, get3(x, "path"))))
          verdict = name;
      }
    }
    const flag = c.path.length > 1 && c.path[0] === "flags" ? c.path[1] : null;
    const byFlag = known.filter((r) => flag !== null && r.feature === flag).map((r) => r.seq);
    return {
      seq,
      at: e["at"],
      ...c,
      flag,
      verdict,
      reported_by: byFlag.length ? byFlag : known.map((r) => r.seq),
      alerts: about.map((a) => a["seq"])
    };
  });
}

// ../js/dist/postmortem-rules.js
var SETTLE_SECONDS = 120;
var TIME4 = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)\.(\d{6})Z$/;
var reject6 = (message) => fail("POSTMORTEM_REJECTED", message);
var q4 = (s2) => JSON.stringify(s2);
var same = (a, b) => typeof a === typeof b && (a === b || typeof a === "object" && a !== null && b !== null && Array.isArray(a) === Array.isArray(b) && canonicalize(a) === canonicalize(b));
var where = (p) => p.join(".") || "part of the entry";
function settle(end) {
  const m = TIME4.exec(end);
  const n = m ? m.slice(1, 7).map(Number) : [];
  const [y, mo, d, h2, mi, s2] = n;
  const t = /* @__PURE__ */ new Date(0);
  t.setUTCFullYear(y, mo - 1, d);
  t.setUTCHours(h2, mi, s2, 0);
  const back = [t.getUTCFullYear(), t.getUTCMonth() + 1, t.getUTCDate(), t.getUTCHours(), t.getUTCMinutes(), t.getUTCSeconds()];
  if (!m || y < 1 || back.some((v, i) => v !== n[i]))
    reject6(`not a usable time: ${q4(end)}`);
  const later = new Date(t.getTime() + SETTLE_SECONDS * 1e3);
  if (later.getUTCFullYear() > 9999)
    reject6(`not a usable time: ${q4(end)}`);
  return `${later.toISOString().slice(0, 19)}.${m[7]}Z`;
}
function reportScope(data, envId, project) {
  if (!isObj3(data))
    return null;
  const eid = get3(data, "environment_id");
  if (eid !== null)
    return same(eid, envId) ? "environment" : null;
  const p = get3(data, "project");
  if (p === null)
    return "unscoped";
  return same(p, project) ? "project" : null;
}
function alertConcerns(data, envId, mine, first, last) {
  if (!isObj3(data))
    return true;
  const groups = get3(get3(data, "context"), "groups");
  if (Array.isArray(groups) && groups.length && groups.every(isObj3)) {
    return groups.some((g) => get3(g, "environment_id") === null || same(get3(g, "environment_id"), envId));
  }
  const about = get3(data, "about");
  if (isInt(about) && first <= about && about <= last)
    return mine.has(about);
  return true;
}
function check(o, mine, concerns, problems) {
  const { entry: e, redacted } = o;
  const seq = e["seq"];
  const kind = e["kind"];
  const d = isObj3(e["data"]) ? e["data"] : {};
  if (kind === SNAPSHOT && mine.has(seq)) {
    checkSnapshot(seq, d, redacted, problems);
  } else if (kind === EXPLAINED && mine.has(seq)) {
    if (redacted.length)
      problems.push(`entry ${seq} withholds which reports explain a snapshot`);
  } else if (REPORTS.includes(kind) && mine.has(seq)) {
    for (const r of redacted) {
      if (!(r.path.length === 1 && (r.path[0] === "before" || r.path[0] === "after") && r.hidden === 1)) {
        problems.push(`report ${seq} withholds ${where(r.path)}`);
      }
    }
  } else if (kind === ALERT) {
    if (!own3(d, "code") || !own3(d, "about")) {
      problems.push(`alert ${seq} does not disclose its code and what it is about`);
    } else if (concerns(d)) {
      const listed2 = get3(get3(d, "context"), "changes");
      if (listed2 !== null && !(Array.isArray(listed2) && listed2.every((c) => isObj3(c) && own3(c, "path") && own3(c, "op")))) {
        problems.push(`alert ${seq} withholds which changes it is about`);
      }
      for (const r of redacted) {
        const p = r.path;
        if (!(p.length === 3 && p[0] === "context" && p[1] === "changes")) {
          problems.push(`alert ${seq} concerns this environment but withholds ${where(p)}`);
        }
      }
    }
  }
}
function checkSnapshot(seq, d, redacted, problems) {
  for (const key of ["environment", "project", "fields", "explained_by", "previous"]) {
    if (!own3(d, key))
      problems.push(`snapshot ${seq} withholds ${q4(key)}`);
  }
  const state = isObj3(d["state"]) ? d["state"] : {};
  const flags = get3(state, "flags");
  const fields = get3(d, "fields");
  if (!isObj3(flags) || !isObj3(fields) || !["segments", "settings"].every((k) => isObj3(get3(state, k)))) {
    problems.push(`snapshot ${seq} withholds its flags, segments or settings`);
    return;
  }
  const sameKeys = (a, b) => {
    const x = new Set(a);
    const y = new Set(b);
    return x.size === y.size && [...x].every((k) => y.has(k));
  };
  if (!sameKeys(Object.keys(flags), Object.keys(fields))) {
    problems.push(`snapshot ${seq} shows flags its field list doesn't name, or hides some`);
  }
  for (const [f, names] of Object.entries(fields)) {
    const shown = get3(flags, f);
    if (!Array.isArray(names) || !isObj3(shown) || !sameKeys(Object.keys(shown), names)) {
      problems.push(`snapshot ${seq} withholds part of flag ${q4(f)}`);
    }
  }
  for (const r of redacted) {
    const p = r.path;
    const ok = p.length === 0 && r.hidden === 2 || p.length === 1 && p[0] === "state" && r.hidden === 2 || p.length === 4 && p[0] === "state" && p[1] === "flags" && p[3] === COUNTED3;
    if (!ok)
      problems.push(`snapshot ${seq} withholds ${where(p)}`);
  }
}

// ../js/dist/postmortem-explain.js
var EXPLANATION = "flagtrail.explanation";
var MAX_LATER_EXPLANATIONS = 200;
var reject7 = (message) => fail("POSTMORTEM_REJECTED", message);
function openLater(b, keys, options, last) {
  const items = own3(b, "explanations") ? b["explanations"] : [];
  if (!Array.isArray(items) || items.length > MAX_LATER_EXPLANATIONS) {
    reject7(`a postmortem carries at most ${MAX_LATER_EXPLANATIONS} later explanations`);
  }
  let prev = last;
  return items.map((item) => {
    const index = get3(item, "index");
    if (!isInt(index) || index <= prev)
      reject7("later explanations must follow the entries, in order");
    const it = item;
    const r = verifyInclusionBundle({
      format: INCLUSION_FORMAT,
      origin: b["origin"],
      index,
      tree_size: b["tree_size"],
      entry: it["entry"],
      proof: it["proof"],
      checkpoint: b["checkpoint"],
      disclosures: own3(it, "disclosures") ? it["disclosures"] : []
    }, keys, options);
    if (r.entry["v"] !== 2 || r.entry["kind"] !== EXPLANATION)
      reject7(`entry ${String(index)} is no explanation`);
    prev = index;
    return { entry: r.entry, redacted: r.redacted };
  });
}
function collect(entries, problems, envId) {
  const out = [];
  for (const { entry: e, redacted } of entries) {
    if (e["kind"] !== EXPLANATION)
      continue;
    const d = isObj3(e["data"]) ? e["data"] : {};
    const seq = e["seq"];
    if (!own3(d, "environment_id")) {
      problems.push(`entry ${seq} does not disclose which environment it is about`);
      continue;
    }
    if (!same(d["environment_id"], envId))
      continue;
    if (redacted.length) {
      problems.push(`explanation ${seq} withholds part of itself`);
      continue;
    }
    const about = get3(d, "about");
    if (!isInt(about))
      continue;
    const by = get3(d, "by");
    const text = get3(d, "text");
    out.push({
      seq,
      at: e["at"],
      about,
      paths: get3(d, "paths"),
      by: typeof by === "string" ? by : null,
      by_verified: get3(d, "by_verified") === true,
      text: typeof text === "string" ? text : ""
    });
  }
  return out;
}
function overlaps2(path, other) {
  if (typeof other !== "string")
    return false;
  const p = path.join(".");
  return other === p || other.startsWith(p + ".") || p.startsWith(other + ".");
}
var covers = (path, paths) => paths === null || Array.isArray(paths) && paths.some((p) => overlaps2(path, p));
function explain(b, keys, options, entries, out, envId, problems) {
  const last = entries[entries.length - 1]?.entry["seq"];
  const found = collect([...entries, ...openLater(b, keys, options, last)], problems, envId);
  const changes2 = out.changes.map((c) => ({
    ...c,
    explanations: found.filter((x) => x.about === c.seq && covers(c.path, x.paths)).map(({ seq, at, by, by_verified, text }) => ({ seq, at, by, by_verified, text }))
  }));
  return { ...out, changes: changes2, summary: { ...out.summary, explained: changes2.filter((c) => c.explanations.length).length } };
}

// ../js/dist/postmortem.js
var POSTMORTEM_FORMAT = "flagtrail-postmortem-v1";
var MAX_POSTMORTEM_ENTRIES = 5e3;
var reject8 = (message) => fail("POSTMORTEM_REJECTED", message);
function verifyPostmortem(bundle, keys, options = {}) {
  let r;
  try {
    r = verify4(asObject(bundle), keys, options);
  } catch (err) {
    if (err instanceof FlagtrailError)
      throw err;
    throw new ProofError("POSTMORTEM_REJECTED", `malformed postmortem: ${String(err)}`, { cause: err });
  }
  const want = options.expect;
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== void 0 && !names.includes(want.environment.trim())) {
    reject8(`this postmortem is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  for (const key of ["from", "to"]) {
    if (want?.[key] === void 0)
      continue;
    const asked = want[key] ? trailTime(want[key]) : null;
    if (asked !== r.window[key])
      reject8(`this postmortem covers ${key} ${String(r.window[key])}, not ${String(asked)}`);
  }
  return r;
}
function readWindow2(b) {
  const w = b["window"];
  const from = get3(w, "from");
  const to = isObj3(w) && own3(w, "to") ? w["to"] : void 0;
  const okFrom = typeof from === "string" && TIME4.test(from);
  const okTo = to === null || typeof to === "string" && TIME4.test(to) && okFrom && to >= from;
  if (!isObj3(w) || !okFrom || !okTo) {
    reject8("an attestation needs a window: from (and to, or null), in the trail's time format");
  }
  return { from, to };
}
function open(b, keys, options) {
  const items = b["entries"];
  if (!Array.isArray(items) || items.length < 1 || items.length > MAX_POSTMORTEM_ENTRIES) {
    reject8(`a postmortem holds 1 to ${MAX_POSTMORTEM_ENTRIES} entries`);
  }
  const list = items;
  const start = get3(list[0], "index");
  return list.map((item, n) => {
    if (!isObj3(item) || !isObj3(list[0]) || typeof start !== "number" || !same(item["index"], start + n)) {
      reject8("entries must be consecutive, with nothing left out");
    }
    const it = item;
    const r = verifyInclusionBundle({
      format: INCLUSION_FORMAT,
      origin: b["origin"],
      index: it["index"],
      tree_size: b["tree_size"],
      entry: it["entry"],
      proof: it["proof"],
      checkpoint: b["checkpoint"],
      disclosures: own3(it, "disclosures") ? it["disclosures"] : []
    }, keys, options);
    if (r.entry["v"] !== 2)
      reject8("postmortems cover format v2 entries only");
    return { entry: r.entry, redacted: r.redacted };
  });
}
function verify4(b, keys, options) {
  if (b["format"] !== POSTMORTEM_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail postmortem");
  const envId = b["environment_id"];
  if (!(typeof envId === "string" || typeof envId === "number" && Number.isSafeInteger(envId))) {
    reject8("malformed postmortem header");
  }
  const window = readWindow2(b);
  const entries = open(b, keys, options);
  options.timeline?.push(...entries.map(({ entry: e }) => [e["seq"], e["at"], e["kind"]]));
  const head = entries[0].entry;
  const d0 = head["data"];
  if (head["kind"] !== SNAPSHOT || !isObj3(d0) || !same(get3(d0, "environment_id"), envId)) {
    reject8("a postmortem must start at a snapshot of its environment");
  }
  if (!(own3(d0, "environment") && own3(d0, "project"))) {
    reject8("the first snapshot does not disclose its environment's name and project");
  }
  const project = d0["project"];
  const tail = entries[entries.length - 1].entry;
  const first = head["seq"];
  const last = tail["seq"];
  const problems = [];
  const mine = /* @__PURE__ */ new Set();
  for (const { entry: e } of entries) {
    const d = isObj3(e["data"]) ? e["data"] : {};
    const seq = e["seq"];
    if (e["kind"] === SNAPSHOT) {
      if (!own3(d, "environment_id"))
        problems.push(`snapshot ${seq} does not disclose its environment`);
      else if (same(d["environment_id"], envId))
        mine.add(seq);
    } else if (REPORTS.includes(e["kind"]) || e["kind"] === EXPLAINED) {
      if (!own3(d, "environment_id"))
        problems.push(`entry ${seq} does not disclose which environment it is about`);
      else if (e["kind"] === EXPLAINED ? same(d["environment_id"], envId) : reportScope(d, envId, project) !== null)
        mine.add(seq);
    }
  }
  const concerns = (d) => alertConcerns(d, envId, mine, first, last);
  entries.forEach((o, n) => {
    if (n && o.entry["at"] < entries[n - 1].entry["at"]) {
      problems.push(`entry ${o.entry["seq"]} is dated before the entry preceding it`);
    }
    check(o, mine, concerns, problems);
  });
  const logEnd = last === b["tree_size"] - 1;
  const need = window.to !== null ? settle(window.to) : null;
  if (head["at"] > window.from)
    problems.push("the proof starts after the window does");
  if (need === null && !logEnd)
    problems.push("the proof stops before the end of the signed log");
  if (need !== null && tail["at"] <= need && !logEnd) {
    problems.push(`the proof stops before the window ends and ${SETTLE_SECONDS} seconds pass (alerts about the window arrive in that time)`);
  }
  const built = build(entries, (d) => reportScope(d, envId, project), window, need, mine, concerns, problems);
  const out = explain(b, keys, options, entries, built, envId, problems);
  return Object.freeze({
    origin: b["origin"],
    signedSize: b["tree_size"],
    environment: { id: envId, name: d0["environment"], project },
    window,
    covers: { from: head["at"], to: tail["at"], logEnd },
    ...out,
    complete: problems.length === 0,
    problems,
    entriesChecked: entries.length
  });
}

// ../js/dist/compliance.js
var COMPLIANCE_FORMAT = "flagtrail-compliance-v1";
var MAX_COMPLIANCE_PARTS = 400;
var MAX_GAP_US = 30 * 60 * 1e6;
var MAX_PROBLEMS2 = 100;
var reject9 = (message) => fail("COMPLIANCE_REJECTED", message);
function verifyCompliance(bundle, keys, options = {}) {
  let r;
  const { expect: _expect, maxGapUs, ...base } = options;
  try {
    r = verify5(asObject(bundle), keys, base, maxGapUs ?? MAX_GAP_US);
  } catch (err) {
    if (err instanceof FlagtrailError)
      throw err;
    throw new ProofError("COMPLIANCE_REJECTED", `malformed compliance report: ${String(err)}`, { cause: err });
  }
  const want = options.expect;
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== void 0 && !names.includes(want.environment.trim())) {
    reject9(`this report is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  for (const key of ["from", "to"]) {
    if (want?.[key] === void 0)
      continue;
    const asked = want[key] ? trailTime(want[key]) : null;
    if (asked !== r.period[key])
      reject9(`this report covers ${key} ${String(r.period[key])}, not ${String(asked)}`);
  }
  return r;
}
var isObj4 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
function readPeriod(b) {
  const p = b["period"];
  const keys = isObj4(p) ? Object.keys(p).sort() : [];
  const from = isObj4(p) ? p["from"] : void 0;
  const to = isObj4(p) ? p["to"] : void 0;
  if (!isObj4(p) || keys.join() !== "from,to" || typeof from !== "string" || !TIME4.test(from) || !(to === null || typeof to === "string" && TIME4.test(to) && to > from)) {
    reject9("a compliance report states its period: from, and to (or null)");
  }
  return { from, to };
}
function compareBytes(a, b) {
  for (let i = 0; i < Math.min(a.length, b.length); i++)
    if (a[i] !== b[i])
      return a[i] - b[i];
  return a.length - b.length;
}
function verify5(b, keys, options, maxGapUs) {
  if (b["format"] !== COMPLIANCE_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail compliance report");
  const period = readPeriod(b);
  const parts = b["parts"];
  if (!Array.isArray(parts) || parts.length < 1 || parts.length > MAX_COMPLIANCE_PARTS) {
    reject9(`a compliance report holds 1 to ${MAX_COMPLIANCE_PARTS} parts`);
  }
  const timeline = /* @__PURE__ */ new Map();
  const results = [];
  const problems = [];
  let top = -1;
  parts.forEach((part, n) => {
    const seen = [];
    const r = verifyPostmortem(part, keys, { ...options, timeline: seen });
    const first = results[0];
    if (first && (r.origin !== first.origin || canonicalize(r.environment.id) !== canonicalize(first.environment.id))) {
      reject9(`part ${n + 1} is about another log or environment`);
    }
    const want = n === 0 ? period.from : results[results.length - 1].window.to;
    if (r.window.from !== want) {
      reject9(`part ${n + 1} starts at ${r.window.from}, not ${want === null ? "None" : want}: the parts must join up`);
    }
    if (results.length && seen.reduce((m, [s2]) => Math.min(m, s2), Infinity) > top + 1) {
      reject9(`part ${n + 1} leaves entries out of the log before it`);
    }
    for (const [s2, at, kind] of seen) {
      timeline.set(s2, [at, kind]);
      top = Math.max(top, s2);
    }
    problems.push(...r.problems.map((p) => `part ${n + 1}: ${p}`));
    results.push(r);
  });
  const last = results[results.length - 1];
  if (last.window.to !== period.to)
    reject9("the last part ends before the period does");
  const merged = merge(results);
  const unique = [...new Set(problems)];
  const out = {
    origin: results[0].origin,
    signedSize: Math.max(...results.map((r) => r.signedSize)),
    environment: last.environment,
    period,
    parts: results.length,
    ...merged,
    gaps: gaps(timeline, period, last.covers.to, maxGapUs),
    maxGapUs,
    entriesChecked: timeline.size,
    complete: unique.length === 0,
    problems: [
      ...unique.slice(0, MAX_PROBLEMS2),
      ...unique.length > MAX_PROBLEMS2 ? [`and ${unique.length - MAX_PROBLEMS2} more`] : []
    ]
  };
  return Object.freeze({ ...out, ...assess(out) });
}
function merge(results) {
  const changes2 = /* @__PURE__ */ new Map();
  const reports = /* @__PURE__ */ new Map();
  const alerts = /* @__PURE__ */ new Map();
  let elsewhere = 0;
  for (const r of results) {
    for (const c of r.changes) {
      const key = canonicalize([c.seq, c.path]);
      if (!changes2.has(key))
        changes2.set(key, [canonicalizeBytes(c.path), c]);
    }
    for (const x of r.reports)
      reports.set(x.seq, x);
    for (const x of r.alerts)
      alerts.set(x.seq, x);
    elsewhere += r.alertsElsewhere;
  }
  const bySeq = (m) => [...m.keys()].sort((a, b) => a - b).map((s2) => m.get(s2));
  return {
    changes: [...changes2.values()].sort(([pa, a], [pb, b]) => a.seq - b.seq || compareBytes(pa, pb)).map(([, c]) => c),
    reports: bySeq(reports),
    alerts: bySeq(alerts),
    alertsElsewhere: elsewhere
  };
}
function gaps(timeline, period, coversTo, maxGapUs) {
  const end = period.to ?? coversTo;
  const times = [...new Set([...timeline.values()].map(([at]) => at).filter((at) => period.from <= at && at <= end))].sort();
  const points = [period.from, ...times, end];
  const out = [];
  for (let i = 0; i + 1 < points.length; i++) {
    const us = microseconds(points[i + 1]) - microseconds(points[i]);
    if (us > BigInt(maxGapUs))
      out.push({ from: points[i], to: points[i + 1], us: Number(us) });
  }
  return out;
}

// ../js/dist/compliance-cli.js
var RESULT = { passed: "\u2713 passed", exceptions: "\u2717 {n} exception(s)", not_assessed: "\u2013 not assessed" };
var WHO = { person: "", api_key: " (API key)", unknown: " (nobody named)" };
var HOW = {
  reported: "reported",
  silent: "**silent**",
  uncorroborated: "**uncorroborated**",
  unexplained: "**unexplained**"
};
var UNSAFE = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f​-‏‪-‮⁦-⁩﻿]/g;
var clip = (text, limit) => {
  const cps = Array.from(text);
  return cps.length <= limit ? text : `${cps.slice(0, Math.max(0, limit - 1)).join("")}\u2026`;
};
var hex = (c, n) => c.toString(16).padStart(n, "0");
var term = (text, limit) => clip(text.replace(UNSAFE, (m) => {
  const c = m.codePointAt(0);
  return c < 256 ? `\\x${hex(c, 2)}` : `\\u${hex(c, 4)}`;
}), limit);
var oneline = (text, limit) => clip(term(text, limit * 2).replace(/\r/g, "\\r").replace(/\n/g, "\\n"), limit);
var py = (v) => v === null || v === void 0 ? "None" : typeof v === "boolean" ? v ? "True" : "False" : typeof v === "string" ? v : canonicalize(v);
var md = (v, limit = 120) => "`" + oneline(typeof v === "string" ? v : canonicalize(v), limit).replace(/`/g, "'") + "`";
var when = (at) => at ? `${at.slice(0, 19).replace("T", " ")} UTC` : "now";
var explained = (x) => {
  const who = (x.explained_by ?? []).map((e) => md(e.by, 80) + (e.by_verified ? " (verified)" : " (stated)"));
  return who.length ? `; explained afterwards by ${who.join(", ")}` : "";
};
function dumps(v) {
  if (v === null || v === void 0)
    return "null";
  if (typeof v === "boolean")
    return v ? "true" : "false";
  if (typeof v === "number")
    return Number.isInteger(v) ? String(v) : pyFloatStr(v);
  if (typeof v === "string") {
    return `"${v.replace(/[\\"\u0000-\u001f]/g, (m) => {
      const map = { "\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "	": "\\t", "\b": "\\b", "\f": "\\f" };
      return map[m] ?? `\\u${hex(m.charCodeAt(0), 4)}`;
    })}"`;
  }
  if (Array.isArray(v))
    return `[${v.map(dumps).join(", ")}]`;
  return `{${Object.entries(v).map(([k, x]) => `${dumps(k)}: ${dumps(x)}`).join(", ")}}`;
}
function what(c) {
  const where2 = c.path.join(".");
  if (c.op === "added")
    return `${where2} added: ${dumps(c.after)}`;
  if (c.op === "removed")
    return `${where2} removed`;
  return `${where2}: ${dumps(c.before)} \u2192 ${dumps(c.after)}`;
}
function describeCompliance(r) {
  const s2 = r.summary;
  const p = r.period;
  const by = s2.by_attribution;
  const name = oneline(`${py(r.environment.project)} / ${py(r.environment.name)}`, 200);
  return [
    `# Change-management report: ${name}`,
    "",
    `${when(p.from)} to ${when(p.to)}. Every line below was checked against the signed log (${r.entriesChecked} entries in ${r.parts} part(s), log ${oneline(r.origin, 120)}, size ${r.signedSize}).`,
    "",
    "## Controls",
    "",
    "| Control | Evidence for | Result |",
    "|---|---|---|",
    ...r.controls.map((c) => `| ${c.title} | ${c.clauses.join(" \xB7 ")} | ${RESULT[c.status].replace("{n}", String(c.exceptions))} |`),
    "",
    "## Summary",
    "",
    `- ${s2.changes} change(s) to what users were served: ${by.person} by named people, ${by.api_key} with an API key, ${by.unknown} by nobody named, ${s2.changes - by.person - by.api_key - by.unknown} never properly reported`,
    `- made by: ${s2.people.map((a) => md(a, 80)).join(", ") || "nobody named"}`,
    `- ${r.reports.length} report(s) from Flagsmith, ${r.alerts.length} alert(s)`,
    `- ${s2.exceptions} exception(s); ${s2.controls_passed} of ${s2.controls_assessed} controls passed`,
    "",
    "## Exceptions",
    "",
    ...r.exceptions.length ? r.exceptions.map((x) => `- ${when(x.at)}` + (x.seq !== null ? `, #${x.seq}` : "") + `: **${x.kind}**` + (x.path?.length ? ` ${md(x.path.join("."), 100)}` : "") + `: ${md(x.detail, 300)}` + explained(x)) : ["- none"],
    "",
    "## Every change",
    "",
    "| When (UTC) | Change | Made by | How |",
    "|---|---|---|---|",
    ...r.changes.length ? r.changes.map((c) => `| ${when(c.at)} | ${md(what(c), 160)} | ${c.actors.map((a) => md(a, 60)).join(", ") || "\u2013"}${WHO[c.attribution ?? ""] ?? ""} | ${HOW[c.verdict]} |`) : ["| \u2013 | no change | | |"],
    "",
    "## Verdict",
    "",
    ...r.complete ? ["- \u2713 complete: every entry of the log in the period was checked; nothing about this environment was left out"] : r.problems.map((x) => `- \u2717 incomplete: ${md(x, 300)}`)
  ];
}

// ../js/dist/experiment.js
var EXPERIMENT_FORMAT = "flagtrail-experiment-v1";
var COUNTED4 = ["identity_overrides"];
var PLAN = ["flag", "hypothesis", "metrics"];
var LOCAL_EVAL = "use_identity_overrides_in_local_eval";
var reject10 = (message) => fail("EXPERIMENT_REJECTED", message);
var isObj5 = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
var own4 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var get4 = (o, k) => isObj5(o) && own4(o, k) ? o[k] : void 0;
var eq2 = (a, b) => canonicalize(a ?? null) === canonicalize(b ?? null);
var s = (v) => typeof v === "string" ? v : canonicalize(v ?? null);
var q5 = (v) => JSON.stringify(v ?? null);
function verifyExperiment(bundle, keys, options = {}) {
  const r = verify6(asObject(bundle), keys, options);
  const want = options.expect;
  if (want?.experiment !== void 0 && ![r.experiment.id, r.experiment.name].includes(want.experiment.trim())) {
    reject10(`this proof is about experiment ${r.experiment.id} (${q5(r.experiment.name)}), not ${want.experiment}`);
  }
  const env = r.environment;
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (want?.environment !== void 0 && !names.includes(want.environment.trim())) {
    reject10(`this proof is about ${String(env.project)}/${String(env.name)}, not ${want.environment}`);
  }
  return r;
}
function short(v) {
  const text = Array.from(canonicalize(v ?? null));
  return text.length <= 60 ? text.join("") : `${text.slice(0, 57).join("")}...`;
}
function walk3(a, b, path, out) {
  if (isObj5(a) && isObj5(b)) {
    for (const key of [.../* @__PURE__ */ new Set([...Object.keys(a), ...Object.keys(b)])].sort()) {
      const sub = path ? `${path}.${key}` : key;
      if (!own4(a, key))
        out.push(`${sub} added (${short(b[key])})`);
      else if (!own4(b, key))
        out.push(`${sub} removed (was ${short(a[key])})`);
      else
        walk3(a[key], b[key], sub, out);
    }
  } else if (!eq2(a, b)) {
    out.push(`${path || "everything"}: ${short(a)} \u2192 ${short(b)}`);
  }
}
function changes(before, after) {
  const out = [];
  walk3(before, after, "", out);
  return out.join("; ");
}
function verify6(b, keys, options) {
  if (b["format"] !== EXPERIMENT_FORMAT)
    fail("UNSUPPORTED_FORMAT", "not a flagtrail experiment proof");
  const xid = b["experiment_id"];
  if (typeof xid !== "string" || !/^[0-9]+$/.test(xid))
    reject10("malformed experiment id");
  const id = xid;
  const { result: att, entries } = openAttestation(b["attestation"], keys, options, COUNTED4);
  const flag = att.flag;
  const envId = att.environment.id;
  const problems = [...att.problems];
  const deviations = [];
  const events = [];
  const points = new Map(att.timeline.map((p) => [p.seq, p]));
  const seg = `experiment-${id}-rollout`;
  let first = null;
  let plan = null;
  let served3 = null;
  let atStart = null;
  let status;
  let started = null;
  let ended = null;
  let name = null;
  let point2;
  let blind = null;
  for (const { entry: e, redacted } of entries) {
    point2 = points.get(e["seq"]) ?? point2;
    const d = e["data"];
    const did = get4(d, "environment_id");
    if (e["kind"] !== SNAPSHOT_KIND || !isObj5(d) || typeof did !== typeof envId || did !== envId)
      continue;
    const seq = e["seq"];
    const at = e["at"];
    const state = get4(d, "state");
    if (blind === null && get4(get4(state, "settings"), LOCAL_EVAL) !== true)
      blind = seq;
    const x = get4(get4(state, "experiments"), id);
    const rollout = get4(get4(state, "segments"), seg);
    for (const r of redacted) {
      const p = r.path;
      if (p.length >= 3 && p[0] === "state" && (p[1] === "experiments" && p[2] === id || p[1] === "segments" && p[2] === seg)) {
        problems.push(`snapshot ${seq} withholds part of ${p[1]}.${p[2]}`);
      }
    }
    if (!isObj5(x)) {
      if (first !== null && ended === null) {
        deviations.push(`snapshot ${seq}: the experiment is missing (deleted, or whoever made this proof withheld it)`);
      }
      continue;
    }
    name = get4(x, "name") ?? null;
    if (first === null) {
      first = { seq, at, status: get4(x, "status") ?? null };
      events.push({ seq, at, what: `registered (${s(get4(x, "status"))})`, deviation: false });
    }
    const now = Object.fromEntries(PLAN.map((k) => [k, get4(x, k) ?? null]));
    if (plan !== null && !eq2(now, plan)) {
      const what2 = `plan changed: ${changes(plan, now)}`;
      if (started !== null)
        deviations.push(`snapshot ${seq}: ${what2}, after the experiment started`);
      events.push({ seq, at, what: what2, deviation: started !== null });
    }
    plan = now;
    if (!eq2(get4(x, "status"), status)) {
      if (status !== void 0 && status !== null)
        events.push({ seq, at, what: `status: ${s(get4(x, "status"))}`, deviation: false });
      status = get4(x, "status") ?? null;
      if (status === "running" && started === null)
        started = at;
      if (status === "completed" && ended === null)
        ended = at;
    }
    const live = {
      flag: point2 && point2.disclosed ? point2.state : null,
      rollout: rollout !== void 0 && rollout !== null ? canonicalize(rollout) : null,
      hand_placed: point2?.counts?.["identity_overrides"] ?? 0
    };
    if (atStart === null && started !== null) {
      atStart = live;
    } else if (started !== null && (ended === null || ended === at) && !eq2(live, served3)) {
      const what2 = `served changed while ${s(status)}: ${changes(served3, live)}`;
      deviations.push(`snapshot ${seq}: ${what2}`);
      events.push({ seq, at, what: what2, deviation: true });
    }
    served3 = live;
  }
  if (first === null)
    reject10(`no snapshot in this proof shows experiment ${id}`);
  const tested = plan ? plan["flag"] : null;
  if (tested !== null && tested !== void 0 && tested !== flag) {
    reject10(`experiment ${id} tests ${q5(tested)}, but this proof attests ${q5(flag)}`);
  }
  if (blind !== null) {
    problems.push(`snapshot ${blind} doesn't show Flagsmith including identity overrides in what flagtrail records, so users placed by hand can't be counted`);
  }
  if (ended === null && att.window.to !== null)
    problems.push("the proof stops before the experiment ended");
  const reg = first;
  const pre = reg.status === "created";
  return Object.freeze({
    origin: att.origin,
    signedSize: att.signedSize,
    experiment: { id, name, flag },
    environment: att.environment,
    window: att.window,
    covers: att.covers,
    registered: reg,
    preRegistered: pre,
    started,
    ended,
    plan,
    servedAtStart: atStart,
    served: served3,
    events,
    deviations,
    complete: problems.length === 0,
    problems,
    clean: problems.length === 0 && pre && started !== null && deviations.length === 0,
    entriesChecked: att.entriesChecked,
    alertsInPeriod: att.alertsInPeriod
  });
}

// ../js/dist/witness.js
var fail2 = (code, message, size) => Object.freeze(size === void 0 ? { ok: false, code, message } : { ok: false, code, message, size });
function trusted2(note, keys) {
  try {
    return verifyCheckpoint(note, keys);
  } catch (err) {
    if (err instanceof FlagtrailError)
      return err.message;
    throw err;
  }
}
function witnessCheckpoint(input) {
  const { latest, held, keys, origin } = input;
  if (!origin)
    throw new TypeError("witnessCheckpoint needs the pinned origin");
  const now = trusted2(latest, keys);
  if (typeof now === "string")
    return fail2("CHECKPOINT_FORGED", `the latest checkpoint is not validly signed: ${now}`);
  if (now.origin !== origin)
    return fail2("ORIGIN_MISMATCH", `the log serves ${JSON.stringify(now.origin)}, not ${JSON.stringify(origin)}`);
  const ok = (code, message) => Object.freeze({ ok: true, code, message, size: now.size, accept: latest });
  if (held === null)
    return ok("FIRST_SEEN", `now witnessing ${origin} at size ${now.size}`);
  const was = trusted2(held, keys);
  if (typeof was === "string")
    return fail2("WITNESS_UNREADABLE", `the held checkpoint no longer verifies: ${was}`);
  if (was.origin !== origin)
    return fail2("WITNESS_UNREADABLE", "the held checkpoint is for another log");
  if (now.size < was.size) {
    return fail2("LOG_ROLLED_BACK", `the log shrank from ${was.size} to ${now.size} entries`, now.size);
  }
  if (now.size === was.size) {
    const same2 = now.root.every((b, i) => b === was.root[i]);
    return same2 ? ok("UNCHANGED", `size ${now.size}, unchanged since the last check`) : fail2("HISTORY_REWRITTEN", `two different signed logs of size ${now.size} (a fork)`, now.size);
  }
  if (was.size === 0)
    return ok("EXTENDED", `size 0 -> ${now.size}`);
  if (input.proof === void 0) {
    return Object.freeze({
      ok: false,
      code: "PROOF_REQUIRED",
      message: "fetch the consistency proof and call again",
      proofRange: Object.freeze({ from: was.size, to: now.size })
    });
  }
  try {
    verifyConsistencyBundle({ format: CONSISTENCY_FORMAT, old: held, new: latest, proof: input.proof }, keys, { origin });
  } catch (err) {
    if (!(err instanceof FlagtrailError))
      throw err;
    return fail2("HISTORY_REWRITTEN", `the log at size ${now.size} does not extend the one seen at size ${was.size}: ${err.message}`, now.size);
  }
  return ok("EXTENDED", `size ${was.size} -> ${now.size}, append-only`);
}
export {
  ALG_ED25519,
  ATTESTATION_FORMAT,
  BLAST_FORMAT,
  COMPLIANCE_FORMAT,
  CONSISTENCY_FORMAT,
  CanonicalizationError,
  EMPTY_ROOT,
  EXPERIMENT_FORMAT,
  EXPLANATION,
  FlagtrailError,
  HASH_SIZE,
  INCLUSION_FORMAT,
  MAX_ATTESTED_ENTRIES,
  MAX_BLAST_IDENTITIES,
  MAX_COMPLIANCE_PARTS,
  MAX_GAP_US,
  NoteError,
  POSTMORTEM_FORMAT,
  ProofError,
  RECEIPT_FORMAT,
  SALT_BYTES,
  SETTLE_SECONDS,
  canonicalize,
  canonicalizeBytes,
  decodeBase64,
  decodeHex,
  describeCompliance,
  disclosureDigest,
  encodeBase64,
  encodeCheckpoint,
  encodeHex,
  encodeVerifierKey,
  evaluate as evaluateFlag,
  hashedPercentage,
  keyId,
  leafHash,
  microseconds,
  nodeHash,
  openNote,
  openView,
  parseCheckpoint,
  parseVerifierKey,
  rootFromLeaves,
  toVerifierKeys,
  trailTime,
  verifyAttestation,
  verifyBlast,
  verifyBundle,
  verifyCheckpoint,
  verifyCompliance,
  verifyConsistency,
  verifyConsistencyBundle,
  verifyExperiment,
  verifyInclusion,
  verifyInclusionBundle,
  verifyNote,
  verifyPostmortem,
  verifyReceipt,
  vrfVerify,
  witnessCheckpoint
};
/*! Bundled license information:

@noble/hashes/esm/utils.js:
  (*! noble-hashes - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/curves/esm/utils.js:
@noble/curves/esm/abstract/modular.js:
@noble/curves/esm/abstract/curve.js:
@noble/curves/esm/abstract/edwards.js:
@noble/curves/esm/ed25519.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/
