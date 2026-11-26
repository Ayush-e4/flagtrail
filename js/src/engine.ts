/**
 * Flagsmith's flag evaluation (flagsmith-flag-engine 11), for the contexts a
 * receipt builds: one flag, the segments that override it, and an identity.
 * Ported line by line from flag_engine/segments/evaluator.py; values follow
 * Python's rules (pyval.ts). The receipt checks portability first (portable.ts),
 * so nothing here can fail.
 */

import { md5 } from "@noble/hashes/legacy.js";

import { compareSemver, contextValue, NONE, parseSemver, pyFloat, pyInt, pyMod, pyStr, type CV } from "./pyval.js";

export interface Condition { readonly property: string; readonly operator: string; readonly value: string | readonly string[] | null }
export interface Rule { readonly type: "ALL" | "ANY" | "NONE"; readonly conditions?: readonly Condition[]; readonly rules?: readonly Rule[] }
export interface Variant { readonly value: unknown; readonly weight: number; readonly priority: number }
export interface Feature {
  readonly key: string; readonly name: string; readonly enabled: boolean; readonly value: unknown;
  readonly variants?: readonly Variant[]; readonly priority?: number;
}
export interface Segment { readonly key: string; readonly name: string; readonly rules: readonly Rule[]; readonly overrides: readonly Feature[] }
export interface Context {
  readonly environment: { readonly key: string; readonly name: string };
  readonly identity: { readonly identifier: string; readonly key: string; readonly traits: Readonly<Record<string, unknown>> };
  readonly features: Readonly<Record<string, Feature>>;
  readonly segments: readonly Segment[]; // in context order
}
export interface FlagResult { readonly enabled: boolean; readonly value: unknown; readonly reason: string }

/** get_hashed_percentage_for_object_ids */
export function hashedPercentage(ids: readonly string[], iterations = 1): number {
  const parts: string[] = [];
  for (let i = 0; i < iterations; i++) parts.push(...ids);
  const digest = md5(new TextEncoder().encode(parts.join(",")));
  let n = 0n;
  for (const b of digest) n = (n << 8n) | BigInt(b);
  const value = (Number(n % 9999n) / 9998) * 100;
  return value === 100 ? hashedPercentage(ids, iterations + 1) : value;
}

function property(ctx: Context, prop: string): CV {
  const paths: Record<string, string> = {
    "$.identity.identifier": ctx.identity.identifier, "$.identity.key": ctx.identity.key,
    "$.environment.name": ctx.environment.name, "$.environment.key": ctx.environment.key,
  };
  if (Object.prototype.hasOwnProperty.call(paths, prop)) return contextValue(paths[prop]);
  const traits = ctx.identity.traits;
  return Object.prototype.hasOwnProperty.call(traits, prop) ? contextValue(traits[prop]) : NONE;
}

type Cmp = "eq" | "ne" | "gt" | "ge" | "lt" | "le" | "in";
const OPS: Record<string, Cmp> = {
  EQUAL: "eq", NOT_EQUAL: "ne", GREATER_THAN: "gt", GREATER_THAN_INCLUSIVE: "ge",
  LESS_THAN: "lt", LESS_THAN_INCLUSIVE: "le", CONTAINS: "in",
};

function compare(op: Cmp, a: number | bigint | string | boolean, b: typeof a): boolean {
  switch (op) {
    case "eq": return a === b;
    case "ne": return a !== b;
    case "gt": return a > b;
    case "ge": return a >= b;
    case "lt": return a < b;
    case "le": return a <= b;
    case "in": return typeof a === "string" && typeof b === "string" && a.includes(b);
  }
}

/** _context_value_typed: cast the condition's value to the context value's type. */
function typed(op: Cmp, seg: string | null, c: CV): boolean {
  if (c.t === "str" && seg !== null && seg.endsWith(":semver")) {
    const a = parseSemver(c.v);
    const b = parseSemver(seg.slice(0, -7));
    if (a === null || b === null || op === "in") return false;
    const r = compareSemver(a, b);
    return { eq: r === 0, ne: r !== 0, gt: r > 0, ge: r >= 0, lt: r < 0, le: r <= 0 }[op];
  }
  switch (c.t) {
    case "bool": return op !== "in" && compare(op, c.v, !(seg === "False" || seg === "false"));
    case "int": {
      const m = pyInt(seg);
      return m !== null && op !== "in" && compare(op, c.v, m);
    }
    case "float": {
      const m = pyFloat(seg);
      return m !== null && op !== "in" && compare(op, c.v, m);
    }
    case "str": return compare(op, c.v, seg === null ? "None" : seg);
    case "none": return false;
  }
}

function inValues(value: string | readonly string[]): Set<string> {
  if (Array.isArray(value)) return new Set(value);
  const text = value as string;
  if (text.startsWith("[")) {
    try {
      const parsed: unknown = JSON.parse(text);
      if (Array.isArray(parsed)) return new Set(parsed as string[]);
    } catch { /* falls back to a comma-separated list, as Python does */ }
  }
  return new Set(text.split(","));
}

function condition(ctx: Context, cond: Condition, segmentKey: string): boolean {
  const op = cond.operator;
  // a blank property reads the identity key as it is, not mapped to a number
  const c: CV = op === "PERCENTAGE_SPLIT" && !cond.property ? { t: "str", v: ctx.identity.key } : property(ctx, cond.property);
  if (op === "IN") return (c.t === "str" || c.t === "int") && inValues(cond.value as string).has(pyStr(c));
  const seg = cond.value as string | null;
  if (op === "PERCENTAGE_SPLIT") {
    if (c.t === "none") return false;
    const limit = pyFloat(seg);
    return limit !== null && hashedPercentage([segmentKey, pyStr(c)]) <= limit;
  }
  if (op === "IS_NOT_SET") return c.t === "none";
  if (op === "IS_SET") return c.t !== "none";
  if (c.t === "none") return false;
  if (op === "NOT_CONTAINS") return c.t === "str" && !c.v.includes(seg === null ? "None" : seg);
  if (op === "REGEX") return new RegExp(seg === null ? "None" : seg, "y").test(pyStr(c));
  if (op === "MODULO") {
    if (c.t !== "int" && c.t !== "float" && c.t !== "bool") return false;
    if (!seg) return false;
    const parts = seg.split("|");
    const d = parts.length === 2 ? pyFloat(parts[0] as string) : null;
    const r = parts.length === 2 ? pyFloat(parts[1] as string) : null;
    if (d === null || r === null) return false;
    const x = c.t === "bool" ? (c.v ? 1 : 0) : Number(c.v);
    return pyMod(x, d) === r;
  }
  const cmp = OPS[op];
  return cmp !== undefined && typed(cmp, seg, c);
}

const match = (type: Rule["type"], items: Array<() => boolean>): boolean => {
  if (type === "ALL") return items.every((f) => f());
  const any = items.some((f) => f());
  return type === "ANY" ? any : !any;
};

function matchesRule(ctx: Context, rule: Rule, segmentKey: string): boolean {
  const conds = rule.conditions ?? [];
  const subs = rule.rules ?? [];
  const a = conds.length ? match(rule.type, conds.map((c) => () => condition(ctx, c, segmentKey))) : true;
  const b = subs.length ? match(rule.type, subs.map((r) => () => matchesRule(ctx, r, segmentKey))) : true;
  return a && b;
}

const inSegment = (ctx: Context, s: Segment): boolean => s.rules.length > 0 && s.rules.every((r) => matchesRule(ctx, r, s.key));

function result(ctx: Context, f: Feature, reason: string): FlagResult {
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

/** What the context's identity is served for ``flag``. */
export function evaluate(ctx: Context, flag: string): FlagResult {
  let best: { f: Feature; segment: string } | null = null;
  for (const s of ctx.segments) {
    if (!inSegment(ctx, s)) continue;
    for (const o of s.overrides) {
      if (o.name !== flag) continue;
      if (best === null || (o.priority ?? Infinity) < (best.f.priority ?? Infinity)) best = { f: o, segment: s.name };
    }
  }
  if (best) return result(ctx, best.f, `TARGETING_MATCH; segment=${best.segment}`);
  const targeted = ctx.segments.some((s) => s.overrides.some((o) => o.name === flag));
  return result(ctx, ctx.features[flag] as Feature, targeted ? "DEFAULT" : "STATIC");
}
