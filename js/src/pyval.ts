/**
 * Values as Flagsmith's Python engine sees them, so the receipt verifier gets the
 * same answer: integers and floats are different types, str() and int()/float()
 * follow Python's rules, and % takes the divisor's sign.
 */

export type CV =
  | { readonly t: "none" }
  | { readonly t: "str"; readonly v: string }
  | { readonly t: "int"; readonly v: bigint }
  | { readonly t: "float"; readonly v: number }
  | { readonly t: "bool"; readonly v: boolean };

export const NONE: CV = { t: "none" };
const INT = /^-?[0-9]+$/;
const FLOAT = /^-?[0-9]+\.[0-9]+$/;
const DIGITS = "[0-9]+(?:_[0-9]+)*";
const PY_INT = new RegExp(`^ *[+-]?${DIGITS} *$`);
const PY_FLOAT = new RegExp(`^ *[+-]?(?:(?:${DIGITS})?\\.?(?:${DIGITS})?(?:[eE][+-]?${DIGITS})?) *$`);
const PY_SPECIAL = /^ *([+-]?)(inf|infinity|nan) *$/i;

/** A JSON value (a trait, an identifier) as the engine's context value. */
export function contextValue(v: unknown): CV {
  if (v === null || v === undefined) return NONE;
  if (typeof v === "boolean") return { t: "bool", v };
  if (typeof v === "number") return Number.isInteger(v) ? { t: "int", v: BigInt(v) } : { t: "float", v };
  if (typeof v === "string") {
    if (INT.test(v)) return { t: "int", v: BigInt(v) };
    if (FLOAT.test(v)) return { t: "float", v: Number(v) };
    return { t: "str", v };
  }
  return { t: "str", v: String(v) };
}

/** Python's repr() of a float. */
export function pyFloatStr(x: number): string {
  if (Number.isNaN(x)) return "nan";
  if (!Number.isFinite(x)) return x > 0 ? "inf" : "-inf";
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const [m, e] = x.toExponential().split("e") as [string, string];
  const digits = m.replace("-", "").replace(".", "");
  const exp = Number(e);
  const sign = x < 0 ? "-" : "";
  if (exp >= -4 && exp < 16) {
    if (exp < 0) return `${sign}0.${"0".repeat(-exp - 1)}${digits}`;
    const whole = digits.slice(0, exp + 1).padEnd(exp + 1, "0");
    return `${sign}${whole}.${digits.slice(exp + 1) || "0"}`;
  }
  const mant = digits.length > 1 ? `${digits[0]}.${digits.slice(1)}` : digits;
  return `${sign}${mant}e${exp < 0 ? "-" : "+"}${String(Math.abs(exp)).padStart(2, "0")}`;
}

/** Python's str() of a context value. */
export function pyStr(c: CV): string {
  switch (c.t) {
    case "none": return "None";
    case "bool": return c.v ? "True" : "False";
    case "int": return c.v.toString();
    case "float": return pyFloatStr(c.v);
    case "str": return c.v;
  }
}

/** Python's int(s) for a string, or null where it raises. */
export function pyInt(s: string | null): bigint | null {
  return s !== null && PY_INT.test(s) ? BigInt(s.replace(/[ _]/g, "")) : null;
}

/** Python's float(s) for a string, or null where it raises. */
export function pyFloat(s: string | null): number | null {
  if (s === null) return null;
  const special = PY_SPECIAL.exec(s);
  if (special) {
    if ((special[2] as string).toLowerCase() === "nan") return NaN;
    return special[1] === "-" ? -Infinity : Infinity;
  }
  if (!PY_FLOAT.test(s) || !/[0-9]/.test(s.split(/[eE]/)[0] as string)) return null;
  return Number(s.replace(/[ _]/g, ""));
}

/** Python's a % b for floats: the result takes the sign of b. */
export function pyMod(a: number, b: number): number {
  let mod = a % b;
  if (mod) {
    if ((b < 0) !== (mod < 0)) mod += b;
  } else {
    mod = b < 0 ? -0 : 0;
  }
  return mod;
}

const SEMVER = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+(?:[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;

export interface Semver { readonly core: readonly bigint[]; readonly pre: string | null }

/** python-semver's Version.parse, or null where it raises. */
export function parseSemver(s: string): Semver | null {
  const m = SEMVER.exec(s);
  if (!m) return null;
  return { core: [BigInt(m[1] as string), BigInt(m[2] as string), BigInt(m[3] as string)], pre: m[4] ?? null };
}

const cmp = <T>(a: T, b: T): number => (a > b ? 1 : 0) - (a < b ? 1 : 0);

function preKey(id: string): [number, number, string] {
  if (!/^[0-9]+$/.test(id)) return [1, 0, id];
  const n = id.replace(/^0+/, "") || "0";
  return [0, n.length, n];
}

/** python-semver's Version.compare. */
export function compareSemver(a: Semver, b: Semver): number {
  for (let i = 0; i < 3; i++) {
    const x = cmp(a.core[i], b.core[i]);
    if (x) return x;
  }
  if (a.pre === b.pre) return 0;
  if (!a.pre) return b.pre ? 1 : 0;
  if (!b.pre) return -1;
  const pa = a.pre.split(".").map(preKey);
  const pb = b.pre.split(".").map(preKey);
  for (let i = 0; i < Math.min(pa.length, pb.length); i++) {
    const [x, y] = [pa[i] as [number, number, string], pb[i] as [number, number, string]];
    const r = cmp(x[0], y[0]) || cmp(x[1], y[1]) || cmp(x[2], y[2]);
    if (r) return r;
  }
  return cmp(pa.length, pb.length);
}
