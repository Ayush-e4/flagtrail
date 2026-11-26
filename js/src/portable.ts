/**
 * What both receipt verifiers can evaluate exactly alike, checked before
 * evaluating. Mirrors src/flagtrail/receipt_portable.py, word for word.
 */

import { pyFloat } from "./pyval.js";

export class Unsupported extends Error {}

const MAX_INT = 2n ** 53n - 1n;
const INT = /^-?[0-9]+$/;
const QUANT = /^\{[0-9]{1,3}(,[0-9]{0,3})?\}/;
const ESCAPES = new Set("dDwWsSbB.^$*+?()[]{}|\\/-");
const WORDY = /\\[wWbB]/;
const SPACES = new Set(["\x85", "\xa0", " ", " ", " ", " ", " ", "　"]);
for (let c = 0x2000; c < 0x200b; c++) SPACES.add(String.fromCharCode(c));
const DECIMAL = /\p{Nd}/u;

/** No control characters, nothing outside the BMP, no non-ASCII digits or spaces,
 * and no number too big for a double. */
export function textOk(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const o = s.charCodeAt(i);
    if (o < 0x20 || (o >= 0x7f && o <= 0x9f) || (o >= 0xd800 && o <= 0xdfff)) return false;
    const ch = s[i] as string;
    if (o > 0x7f && (SPACES.has(ch) || DECIMAL.test(ch))) return false;
  }
  if (INT.test(s)) {
    const n = BigInt(s);
    if ((n < 0n ? -n : n) > MAX_INT) return false;
  }
  return true;
}

export const isAscii = (s: string): boolean => /^[\x00-\x7f]*$/.test(s);

/** A pattern that means the same to Python's re and JavaScript's RegExp. */
export function regexOk(p: string): boolean {
  if (!/^[\x20-\x7e]*$/.test(p)) return false;
  let i = 0;
  let inClass = false;
  let prev = "";
  while (i < p.length) {
    const c = p[i] as string;
    if (c === "\\") {
      if (i + 1 >= p.length || !ESCAPES.has(p[i + 1] as string)) return false;
      i += 2;
      prev = "atom";
      continue;
    }
    if (inClass) {
      if (c === "[" || ["&&", "--", "||", "~~"].includes(p.slice(i, i + 2))) return false;
      inClass = c !== "]";
      i += 1;
      continue;
    }
    if (c === "[") {
      const start = p.slice(i + 1, i + 2) === "^" ? i + 2 : i + 1;
      if (p.slice(start, start + 1) === "]") return false;
      inClass = true;
      i = start;
      prev = "atom";
      continue;
    }
    if (c === "(" && p.slice(i + 1, i + 2) === "?" && ![":", "=", "!"].includes(p.slice(i + 2, i + 3))) return false;
    if (c === "{") {
      const m = QUANT.exec(p.slice(i));
      if (!m || !["atom", ")"].includes(prev)) return false;
      i += m[0].length;
      prev = "q";
      continue;
    }
    if ("*+?".includes(c)) {
      if (prev === "q" && c !== "?") return false;
      prev = prev === "q" ? "lazy" : ["atom", ")"].includes(prev) ? "q" : c;
      i += 1;
      continue;
    }
    prev = c === ")" ? ")" : "(|".includes(c) ? "open" : "atom";
    i += 1;
  }
  return !inClass;
}

/** Raise Unsupported for a condition value one verifier would read differently. */
export function checkCondition(op: string, value: unknown, identityAscii: boolean): void {
  if ((op === "PERCENTAGE_SPLIT" || op === "IN") && value === null) throw new Unsupported("a condition with no value");
  let items: unknown[] = Array.isArray(value) ? value : [value];
  if (op === "IN" && typeof value === "string" && value.startsWith("[")) {
    if (value.includes("NaN") || value.includes("Infinity")) {
      throw new Unsupported("an IN list a receipt can't read the same way everywhere");
    }
    let parsed: unknown = null;
    try {
      parsed = JSON.parse(value);
    } catch { /* read as a comma-separated list, as Flagsmith does */ }
    if (Array.isArray(parsed)) items = [value, ...parsed];
  }
  for (const v of items) {
    if (op === "IN" && typeof v !== "string") throw new Unsupported("an IN list with items that aren't strings");
    if (typeof v === "string" && !textOk(v)) throw new Unsupported("a condition value with characters a receipt can't evaluate");
  }
  if (op === "MODULO" && typeof value === "string" && value.split("|").length === 2) {
    const [d, r] = value.split("|") as [string, string];
    if (pyFloat(d) === 0 && pyFloat(r) !== null) throw new Unsupported("a MODULO condition divides by zero");
  }
  if (op === "REGEX") {
    const pattern = value === null ? "None" : String(value);
    if (!regexOk(pattern) || (WORDY.test(pattern) && !identityAscii)) {
      throw new Unsupported("a regular expression a receipt can't evaluate the same way everywhere");
    }
    try {
      new RegExp(pattern, "y");
    } catch {
      throw new Unsupported("an invalid regular expression");
    }
  }
}
