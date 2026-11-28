/**
 * Explanations in postmortems: a person's signed account of a change nobody
 * reported, proven like everything else and never trusted.
 *
 * One inside the postmortem's run of entries is disclosed in full when it is about
 * the environment. One written later travels in the bundle's `explanations` list,
 * each entry with its own inclusion proof against the same checkpoint.
 * Withholding one only makes the report look worse: an explanation adds words, not
 * a verdict. Mirrors src/flagtrail/explain_proof.py.
 */

import { INCLUSION_FORMAT, type VerifyOptions, verifyInclusionBundle } from "./bundles.js";
import type { JsonValue } from "./canonical.js";
import { fail } from "./fields.js";
import type { VerifierInput } from "./note.js";
import { type Built, get, isInt, isObj, type Json, type Opened, own, type PostmortemChange } from "./postmortem-report.js";
import { same } from "./postmortem-rules.js";

export const EXPLANATION = "flagtrail.explanation";
export const MAX_LATER_EXPLANATIONS = 200;

export interface Explanation {
  readonly seq: number;
  readonly at: string;
  readonly by: string | null;
  readonly by_verified: boolean;
  readonly text: string;
}

export interface ExplainedChange extends PostmortemChange {
  /** What people said about it afterwards. The verdict stays what the trail saw. */
  readonly explanations: readonly Explanation[];
}

interface Found extends Explanation { readonly about: number; readonly paths: JsonValue }

const reject = (message: string): never => fail("POSTMORTEM_REJECTED", message);

function openLater(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions,
                   last: number): Opened[] {
  const items = own(b, "explanations") ? b["explanations"] : [];
  if (!Array.isArray(items) || items.length > MAX_LATER_EXPLANATIONS) {
    reject(`a postmortem carries at most ${MAX_LATER_EXPLANATIONS} later explanations`);
  }
  let prev = last;
  return (items as JsonValue[]).map((item) => {
    const index = get(item, "index");
    if (!isInt(index) || index <= prev) reject("later explanations must follow the entries, in order");
    const it = item as Json;
    const r = verifyInclusionBundle({
      format: INCLUSION_FORMAT, origin: b["origin"], index, tree_size: b["tree_size"],
      entry: it["entry"], proof: it["proof"], checkpoint: b["checkpoint"],
      disclosures: own(it, "disclosures") ? it["disclosures"] : [],
    }, keys, options);
    if (r.entry["v"] !== 2 || r.entry["kind"] !== EXPLANATION) reject(`entry ${String(index)} is no explanation`);
    prev = index as number;
    return { entry: r.entry, redacted: r.redacted };
  });
}

function collect(entries: readonly Opened[], problems: string[], envId: JsonValue): Found[] {
  const out: Found[] = [];
  for (const { entry: e, redacted } of entries) {
    if (e["kind"] !== EXPLANATION) continue;
    const d: Json = isObj(e["data"]) ? e["data"] : {};
    const seq = e["seq"] as number;
    if (!own(d, "environment_id")) {
      problems.push(`entry ${seq} does not disclose which environment it is about`);
      continue;
    }
    if (!same(d["environment_id"] as JsonValue, envId)) continue;
    if (redacted.length) {
      problems.push(`explanation ${seq} withholds part of itself`);
      continue;
    }
    const about = get(d, "about");
    if (!isInt(about)) continue;
    const by = get(d, "by");
    const text = get(d, "text");
    out.push({ seq, at: e["at"] as string, about, paths: get(d, "paths"),
      by: typeof by === "string" ? by : null, by_verified: get(d, "by_verified") === true,
      text: typeof text === "string" ? text : "" });
  }
  return out;
}

function overlaps(path: readonly string[], other: unknown): boolean {
  if (typeof other !== "string") return false;
  const p = path.join(".");
  return other === p || other.startsWith(p + ".") || p.startsWith(other + ".");
}

const covers = (path: readonly string[], paths: JsonValue): boolean =>
  paths === null || (Array.isArray(paths) && paths.some((p) => overlaps(path, p)));

/** The built postmortem with each change's explanations and the summary's count. */
export function explain(b: Json, keys: VerifierInput | readonly VerifierInput[], options: VerifyOptions,
                        entries: readonly Opened[], out: Built, envId: JsonValue, problems: string[]
): Built & { changes: ExplainedChange[]; summary: Built["summary"] & { explained: number } } {
  const last = entries[entries.length - 1]?.entry["seq"] as number;
  const found = collect([...entries, ...openLater(b, keys, options, last)], problems, envId);
  const changes: ExplainedChange[] = out.changes.map((c) => ({
    ...c,
    explanations: found.filter((x) => x.about === c.seq && covers(c.path, x.paths))
      .map(({ seq, at, by, by_verified, text }) => ({ seq, at, by, by_verified, text })),
  }));
  return { ...out, changes, summary: { ...out.summary, explained: changes.filter((c) => c.explanations.length).length } };
}
