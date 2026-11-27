#!/usr/bin/env node
/// <reference types="node" />
/**
 * flagtrail-verify: check a flagtrail proof bundle offline.
 *
 *     flagtrail-verify <bundle.json> --key <verifier key> [--key ...] --origin <origin> [--json]
 *
 *     flagtrail-verify witness --url <flagtrail URL> --state <file> --key <key> --origin <origin>
 *
 * Exit codes: 0 valid, 1 invalid proof, 2 usage or I/O error.
 */

import { readFileSync } from "node:fs";

import { ATTESTATION_FORMAT, type AttestationResult, verifyAttestation } from "./attest.js";
import { type ConsistencyResult, type InclusionResult, verifyBundle } from "./bundles.js";
import { canonicalize, type JsonValue } from "./canonical.js";
import { describeBlast } from "./blast-cli.js";
import { BLAST_FORMAT, verifyBlast } from "./blast.js";
import { encodeHex } from "./encoding.js";
import { FlagtrailError } from "./errors.js";
import type { VerifierKey } from "./note.js";
import { describeExperiment } from "./experiment-cli.js";
import { EXPERIMENT_FORMAT, verifyExperiment } from "./experiment.js";
import { describePostmortem } from "./postmortem-cli.js";
import { POSTMORTEM_FORMAT, verifyPostmortem } from "./postmortem.js";
import { describeReceipt } from "./receipt-cli.js";
import { RECEIPT_FORMAT, verifyReceipt } from "./receipt.js";
import { runWitness } from "./witness-cli.js";

const USAGE = `Usage: flagtrail-verify <bundle.json | -> --key <verifier key> [--key <key> ...]
                        --origin <log origin> [--json]
                        [--flag F --env E --from T [--to T]]   (attestations: the question asked)
                        [--experiment X --env E]               (experiment proofs: the question asked)
                        [--identity I --flag F --env E]        (receipts: the question asked)
                        [--env E --from T [--to T]]            (postmortems: the question asked)
                        [--flag F --env E --from T [--to T]]   (blast radius: the question asked)

Verifies a flagtrail inclusion proof, consistency proof, attestation,
experiment proof, receipt, postmortem or blast radius against one or more trusted verifier keys (name+keyid+base64key).
Use "-" to read stdin. An attestation that verifies but is incomplete, or an
experiment proof that verifies but is not clean, or an incomplete receipt,
postmortem or blast radius, exits 1.`;

interface Args {
  file: string;
  keys: string[];
  origin: string;
  json: boolean;
  /** Attestations: the question asked (--flag, --env, --from, --to). */
  expect: { flag?: string; environment?: string; from?: string; to?: string };
  /** Experiment proofs: the experiment asked about (--experiment). */
  experiment?: string;
  /** Receipts: the identity asked about (--identity). */
  identity?: string;
}

class UsageError extends Error {}

function parseArgs(argv: readonly string[]): Args | "help" {
  const keys: string[] = [];
  const files: string[] = [];
  let origin: string | undefined;
  let json = false;
  const expect: Args["expect"] = {};
  let experiment: string | undefined;
  let identity: string | undefined;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const flag = eq < 0 ? arg : arg.slice(0, eq);
    const inline = eq < 0 ? undefined : arg.slice(eq + 1);
    const value = (): string => {
      if (inline !== undefined) return inline;
      const next = argv[++i];
      if (next === undefined) throw new UsageError(`${flag} needs a value`);
      return next;
    };
    if (flag === "-h" || flag === "--help") return "help";
    else if (flag === "--key" || flag === "-k") keys.push(value());
    else if (flag === "--origin") origin = value();
    else if (flag === "--json") json = true;
    else if (flag === "--flag") expect.flag = value();
    else if (flag === "--env") expect.environment = value();
    else if (flag === "--from") expect.from = value();
    else if (flag === "--to") expect.to = value();
    else if (flag === "--experiment") experiment = value();
    else if (flag === "--identity") identity = value();
    else if (flag.startsWith("-") && flag !== "-") throw new UsageError(`unknown option ${flag}`);
    else files.push(arg);
  }
  if (files.length !== 1) throw new UsageError("expected exactly one bundle file");
  if (keys.length === 0) throw new UsageError("at least one --key is required");
  origin ??= process.env["FLAGTRAIL_ORIGIN"] || undefined;
  if (!origin) throw new UsageError("--origin (or FLAGTRAIL_ORIGIN) is required: name the log you expect");
  return { file: files[0] as string, keys, json, origin, expect, ...(experiment === undefined ? {} : { experiment }),
    ...(identity === undefined ? {} : { identity }) };
}

const signers = (keys: readonly VerifierKey[]): string =>
  keys.map((k) => `${k.name} (${encodeHex(k.keyId)})`).join(", ");

function describe(result: InclusionResult | ConsistencyResult): string[] {
  if (result.kind === "inclusion") {
    const { entry, checkpoint: cp } = result;
    const kind = typeof entry["kind"] === "string" ? entry["kind"] : "?";
    const at = typeof entry["at"] === "string" ? entry["at"] : "?";
    return [
      "✓ inclusion proof is valid",
      `  log:        ${cp.origin}`,
      `  entry:      #${result.index} of ${result.treeSize} (${kind} at ${at})`,
      `  entry hash: ${encodeHex(result.leafHash)}`,
      `  root:       ${encodeHex(cp.root)}`,
      `  signed by:  ${signers(cp.verifiedBy)}`,
      `  data:       ${JSON.stringify(entry["data"] ?? null)}`,
      ...result.redacted.map((r) => `  withheld:   ${r.hidden} field(s) of ${r.path.join(".") || "(top level)"}`),
    ];
  }
  return [
    "✓ consistency proof is valid",
    `  log:        ${result.origin}`,
    `  sizes:      ${result.oldSize} -> ${result.newSize} (the older log is an untouched prefix)`,
    `  old root:   ${encodeHex(result.old.root)}`,
    `  new root:   ${encodeHex(result.new.root)}`,
    `  signed by:  ${signers(result.new.verifiedBy)}`,
  ];
}

function describeAttestation(r: AttestationResult): string[] {
  const env = `${JSON.stringify(r.environment.project)} / ${JSON.stringify(r.environment.name)} (id ${JSON.stringify(r.environment.id)})`;
  return [
    `✓ signed history of ${JSON.stringify(r.flag)} in ${env}`,
    `  from ${r.window.from} until ${r.window.to ?? "the end of the signed log"}, `
      + `${r.entriesChecked} consecutive entries checked`,
    ...r.timeline.map((p) => {
      if (!p.disclosed) return `  #${p.seq} ${p.at.slice(0, 19)}  (not disclosed)`;
      const held = p.withheld?.length ? `  [withheld: ${p.withheld.join(", ")}]` : "";
      return `  #${p.seq} ${p.at.slice(0, 19)}  ${canonicalize(p.state as JsonValue)}${held}`;
    }),
    ...(r.alertsInPeriod ? [`  ! ${r.alertsInPeriod} alert(s) were raised in this period (contents withheld; ask the operator)`] : []),
    ...r.problems.map((p) => `✗ ${JSON.stringify(p).slice(1, -1)}`),
    r.complete ? "✓ complete: no change to this flag in that period was left out" : "✗ INCOMPLETE",
  ];
}

function formatOf(text: string): unknown {
  try {
    const v: unknown = JSON.parse(text);
    return typeof v === "object" && v !== null ? (v as Record<string, unknown>)["format"] : undefined;
  } catch {
    return undefined;
  }
}

function main(argv: readonly string[]): number {
  let args: Args | "help";
  let text: string;
  try {
    args = parseArgs(argv);
    if (args === "help") {
      console.log(USAGE);
      return 0;
    }
    text = readFileSync(args.file === "-" ? 0 : args.file, "utf8");
  } catch (err) {
    console.error(`flagtrail-verify: ${err instanceof Error ? err.message : String(err)}`);
    if (err instanceof UsageError) console.error(USAGE);
    return 2;
  }
  try {
    if (formatOf(text) === EXPERIMENT_FORMAT) {
      const env = args.expect.environment;
      const expect = { ...(args.experiment === undefined ? {} : { experiment: args.experiment }), ...(env === undefined ? {} : { environment: env }) };
      const r = verifyExperiment(text, args.keys, { origin: args.origin, expect });
      console.log(args.json ? JSON.stringify({ ok: r.clean, kind: "experiment", ...r }) : describeExperiment(r).join("\n"));
      return r.clean ? 0 : 1;
    }
    if (formatOf(text) === RECEIPT_FORMAT) {
      const { flag, environment } = args.expect;
      const expect = { ...(args.identity === undefined ? {} : { identity: args.identity }),
        ...(flag === undefined ? {} : { flag }), ...(environment === undefined ? {} : { environment }) };
      const r = verifyReceipt(text, args.keys, { origin: args.origin, expect });
      console.log(args.json ? JSON.stringify({ ok: r.complete, kind: "receipt", ...r }) : describeReceipt(r).join("\n"));
      return r.complete ? 0 : 1;
    }
    if (formatOf(text) === POSTMORTEM_FORMAT) {
      const { environment, from, to } = args.expect;
      const expect = { ...(environment === undefined ? {} : { environment }), ...(from === undefined ? {} : { from }),
        ...(to === undefined ? {} : { to }) };
      const r = verifyPostmortem(text, args.keys, { origin: args.origin, expect });
      console.log(args.json ? JSON.stringify({ ok: r.complete, kind: "postmortem", ...r }) : describePostmortem(r).join("\n"));
      return r.complete ? 0 : 1;
    }
    if (formatOf(text) === BLAST_FORMAT) {
      const r = verifyBlast(text, args.keys, { origin: args.origin, expect: args.expect });
      console.log(args.json ? JSON.stringify({ ok: r.complete, kind: "blast", ...r }) : describeBlast(r).join("\n"));
      return r.complete ? 0 : 1;
    }
    if (formatOf(text) === ATTESTATION_FORMAT) {
      const r = verifyAttestation(text, args.keys, { origin: args.origin, expect: args.expect });
      console.log(args.json ? JSON.stringify({ ok: r.complete, kind: "attestation", ...r }) : describeAttestation(r).join("\n"));
      return r.complete ? 0 : 1;
    }
    const result = verifyBundle(text, args.keys, { origin: args.origin });
    if (args.json) {
      const summary = result.kind === "inclusion"
        ? { ok: true, kind: result.kind, origin: result.checkpoint.origin, index: result.index, tree_size: result.treeSize, entry: result.entry, redacted: result.redacted }
        : { ok: true, kind: result.kind, origin: result.origin, old_size: result.oldSize, new_size: result.newSize };
      console.log(JSON.stringify(summary));
    } else {
      console.log(describe(result).join("\n"));
    }
    return 0;
  } catch (err) {
    if (!(err instanceof FlagtrailError)) throw err;
    if (args.json) console.log(JSON.stringify({ ok: false, code: err.code, error: err.message }));
    else console.error(`✗ proof is NOT valid: ${err.message} [${err.code}]`);
    return 1;
  }
}

const argv = process.argv.slice(2);
if (argv[0] === "witness") {
  void runWitness(argv.slice(1)).then((code) => { process.exitCode = code; });
} else {
  process.exitCode = main(argv);
}
