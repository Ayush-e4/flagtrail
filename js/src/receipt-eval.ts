/**
 * The engine context for one flag, from one snapshot as a receipt discloses it.
 * Mirrors src/flagtrail/receipt_eval.py, word for word.
 */

import { canonicalize, type JsonValue } from "./canonical.js";
import type { Context, Feature, Rule, Segment } from "./engine.js";
import { fail } from "./fields.js";
import { checkCondition, isAscii, textOk, Unsupported } from "./portable.js";

type Json = { readonly [key: string]: JsonValue };
const READABLE = ["$.identity.identifier", "$.identity.key", "$.environment.name", "$.environment.key"];
const OPERATORS = new Set(["EQUAL", "GREATER_THAN", "LESS_THAN", "LESS_THAN_INCLUSIVE", "CONTAINS",
  "GREATER_THAN_INCLUSIVE", "NOT_CONTAINS", "NOT_EQUAL", "REGEX", "PERCENTAGE_SPLIT", "MODULO",
  "IS_SET", "IS_NOT_SET", "IN"]);
const MAX_INT = 2 ** 53 - 1;

export const isObj = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
export const q = (v: unknown): string => JSON.stringify(v ?? null);
const get = (o: unknown, k: string): JsonValue | undefined =>
  isObj(o) && Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined;
/** Python's ``v or d``. */
export const or = <T>(v: JsonValue | undefined, d: T): JsonValue | T =>
  v === undefined || v === null || v === false || v === 0 || v === ""
    || (Array.isArray(v) && v.length === 0) || (isObj(v) && Object.keys(v).length === 0) ? d : v;
const utf8 = new TextEncoder();
/** Python's order for byte strings: UTF-8, byte by byte. */
function byBytes(a: string, b: string): number {
  const x = utf8.encode(a);
  const y = utf8.encode(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    if (x[i] !== y[i]) return (x[i] as number) - (y[i] as number);
  }
  return x.length - y.length;
}

/** The stated traits, with whole numbers as integers. Throws ProofError. */
export function checkTraits(traits: unknown): Record<string, JsonValue> {
  if (!isObj(traits)) fail("RECEIPT_REJECTED", "traits must be an object");
  const out: Record<string, JsonValue> = {};
  for (const [k, v] of Object.entries(traits as Json)) {
    if (!k || k.startsWith("$.") || !textOk(k)) fail("RECEIPT_REJECTED", `unusable trait name ${q(k)}`);
    if (!(v === null || ["string", "boolean", "number"].includes(typeof v))) {
      fail("RECEIPT_REJECTED", `trait ${q(k)} must be a string, number, boolean or null`);
    }
    if (typeof v === "number" && (!Number.isFinite(v) || (Number.isInteger(v) && Math.abs(v) > MAX_INT))) {
      fail("RECEIPT_REJECTED", `trait ${q(k)} is out of range`);
    }
    if (typeof v === "string" && !textOk(v)) fail("RECEIPT_REJECTED", `trait ${q(k)} has characters a receipt can't evaluate`);
    out[k] = typeof v === "number" && Object.is(v, -0) ? 0 : v;
  }
  return out;
}

function rule(r: unknown, read: Set<string>, ascii: boolean): Rule {
  const type = get(r, "type");
  if (!isObj(r) || (type !== "ALL" && type !== "ANY" && type !== "NONE")) throw new Unsupported("a segment rule of unknown type");
  const conds = or(get(r, "conditions"), []);
  const subs = or(get(r, "rules"), []);
  if (!Array.isArray(conds) || !Array.isArray(subs)) throw new Unsupported("a malformed segment rule");
  const out: { type: Rule["type"]; conditions?: NonNullable<Rule["conditions"]>; rules?: NonNullable<Rule["rules"]> } = { type };
  if (conds.length) out.conditions = conds.map((c) => condition(c, read, ascii));
  if (subs.length) out.rules = subs.map((s) => rule(s, read, ascii));
  return out;
}

function condition(c: unknown, read: Set<string>, ascii: boolean): NonNullable<Rule["conditions"]>[number] {
  const op = get(c, "operator");
  if (!isObj(c) || typeof op !== "string" || !OPERATORS.has(op)) throw new Unsupported("a condition with an unknown operator");
  const prop = or(get(c, "property_"), "");
  const value = get(c, "value") ?? null;
  if (typeof prop !== "string" || !(value === null || typeof value === "string" || (op === "IN" && Array.isArray(value)))) {
    throw new Unsupported("a malformed condition");
  }
  if (prop.startsWith("$.") && !READABLE.includes(prop)) throw new Unsupported(`a condition reads ${prop}, which a receipt can't evaluate`);
  checkCondition(op, value, ascii);
  if (prop && !prop.startsWith("$.")) read.add(prop);
  return { property: prop, operator: op, value: value as string | readonly string[] | null };
}

const weightOk = (w: unknown): boolean => typeof w === "number" && w >= 0 && w <= 100;

function feature(name: string, f: Json, keys: unknown, priority?: unknown): Feature {
  const key = get(keys, "key");
  if (!isObj(keys) || typeof key !== "string") throw new Unsupported(`no hashing key for ${q(name)}`);
  const ordered = or(get(keys, "variants"), []);
  if (!Array.isArray(ordered) || !ordered.every((v) => isObj(v) && Object.keys(v).length === 2
      && Object.prototype.hasOwnProperty.call(v, "value") && weightOk(v["weight"]))) {
    throw new Unsupported(`malformed variants for ${q(name)}`);
  }
  const sorted = [...ordered].map((v) => canonicalize(v)).sort(byBytes);
  if (`[${sorted.join(",")}]` !== canonicalize(or(get(f, "variants"), []))) {
    throw new Unsupported(`the variant order recorded for ${q(name)} doesn't match its variants`);
  }
  const out: { -readonly [K in keyof Feature]: Feature[K] } = { key, name, enabled: get(f, "enabled") === true, value: get(f, "value") ?? null };
  if (ordered.length) out.variants = ordered.map((v, i) => ({ value: (v as Json)["value"] ?? null, weight: (v as Json)["weight"] as number, priority: i }));
  if (typeof priority === "number") out.priority = priority;
  return out;
}

/** The engine's context for one flag, and the traits its segments read. */
export function buildContext(state: Json, flag: string, envName: unknown,
  identity: Context["identity"]): { ctx: Context; read: Set<string> } {
  const ev = get(state, "eval");
  const f = get(get(state, "flags"), flag);
  if (!isObj(ev) || !isObj(f)) throw new Unsupported("the snapshot does not disclose the flag's evaluation keys");
  const envKey = get(ev, "env_key");
  if (typeof envKey !== "string" || typeof envName !== "string" || !textOk(envKey) || !textOk(envName)) {
    throw new Unsupported("the environment's name or key has characters a receipt can't evaluate");
  }
  const texts = [envKey, envName, identity.identifier, identity.key,
    ...Object.values(identity.traits).filter((v): v is string => typeof v === "string")];
  const ascii = texts.every(isAscii);
  const read = new Set<string>();
  const segments: Array<[bigint, Segment]> = [];
  const overrides = or(get(f, "segment_overrides"), {});
  if (!isObj(overrides)) throw new Unsupported("malformed segment overrides");
  for (const name of Object.keys(overrides).sort()) {
    const o = overrides[name];
    const seg = get(get(state, "segments"), name);
    const segKeys = get(get(ev, "segments"), name);
    const sk = get(segKeys, "key");
    if (!isObj(seg) || typeof sk !== "string" || !/^[0-9]{1,15}$/.test(sk)) {
      throw new Unsupported(`the snapshot withholds segment ${q(name)}`);
    }
    const rules = get(seg, "rules");
    if (!Array.isArray(rules) || !isObj(o)) throw new Unsupported(`segment ${q(name)} has malformed rules`);
    const override = feature(flag, o, get(get(segKeys, "overrides"), flag), get(o, "priority"));
    segments.push([BigInt(sk), { key: sk, name, rules: rules.map((r) => rule(r, read, ascii)), overrides: [override] }]);
  }
  segments.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const byKey = new Map<string, Segment>();
  for (const [, s] of segments) byKey.set(s.key, s); // a repeated key keeps its first place, last value
  const ctx: Context = {
    environment: { key: envKey, name: envName }, identity,
    features: { [flag]: feature(flag, f, get(get(ev, "flags"), flag)) }, segments: [...byKey.values()],
  };
  return { ctx, read };
}
