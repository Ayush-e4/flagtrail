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

import { type ConsistencyResult, type InclusionResult, verifyBundle } from "./bundles.js";
import { encodeHex } from "./encoding.js";
import { FlagtrailError } from "./errors.js";
import type { VerifierKey } from "./note.js";
import { runWitness } from "./witness-cli.js";

const USAGE = `Usage: flagtrail-verify <bundle.json | -> --key <verifier key> [--key <key> ...]
                        --origin <log origin> [--json]

Verifies a flagtrail inclusion or consistency proof bundle against one or
more trusted verifier keys (name+keyid+base64key). Use "-" to read stdin.`;

interface Args {
  file: string;
  keys: string[];
  origin: string;
  json: boolean;
}

class UsageError extends Error {}

function parseArgs(argv: readonly string[]): Args | "help" {
  const keys: string[] = [];
  const files: string[] = [];
  let origin: string | undefined;
  let json = false;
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
    else if (flag.startsWith("-") && flag !== "-") throw new UsageError(`unknown option ${flag}`);
    else files.push(arg);
  }
  if (files.length !== 1) throw new UsageError("expected exactly one bundle file");
  if (keys.length === 0) throw new UsageError("at least one --key is required");
  origin ??= process.env["FLAGTRAIL_ORIGIN"] || undefined;
  if (!origin) throw new UsageError("--origin (or FLAGTRAIL_ORIGIN) is required: name the log you expect");
  return { file: files[0] as string, keys, json, origin };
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
    const result = verifyBundle(text, args.keys, { origin: args.origin });
    if (args.json) {
      const summary = result.kind === "inclusion"
        ? { ok: true, kind: result.kind, origin: result.checkpoint.origin, index: result.index, tree_size: result.treeSize, entry: result.entry }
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
