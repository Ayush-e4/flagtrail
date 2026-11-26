/// <reference types="node" />
/**
 * flagtrail-verify witness: the network half of witnessing (the check itself is
 * pure, in witness.ts). Never follows redirects and caps response sizes.
 *
 *     flagtrail-verify witness --url <flagtrail URL> --state <file> --key <key> --origin <origin> [--json]
 */

import { closeSync, existsSync, fsyncSync, openSync, readFileSync, renameSync, unlinkSync, writeSync } from "node:fs";

import { witnessCheckpoint, type WitnessResult } from "./witness.js";

const MAX_BYTES = 1024 * 1024;
export const WITNESS_USAGE = `Usage: flagtrail-verify witness --url <flagtrail URL> --state <file>
                                --key <verifier key> [--key ...] --origin <log origin> [--json]

Checks that a running flagtrail only ever appended to the log this witness saw
last time (stored in --state). Exit 0 ok, 1 rollback or rewrite, 2 usage or I/O error.`;

async function get(base: string, path: string): Promise<string> {
  const res = await fetch(base + path, { redirect: "error", signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`GET ${path}: HTTP ${res.status}`);
  const text = await res.text();
  if (text.length > MAX_BYTES) throw new Error(`GET ${path}: response too large`);
  return text;
}

interface WitnessArgs { url: string; state: string; keys: string[]; origin: string; json: boolean }

function parse(argv: readonly string[]): WitnessArgs | "help" {
  const out: Partial<WitnessArgs> & { keys: string[] } = { keys: [], json: false };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i] as string;
    const value = (): string => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${flag} needs a value`);
      return v;
    };
    if (flag === "-h" || flag === "--help") return "help";
    else if (flag === "--url") out.url = value();
    else if (flag === "--state") out.state = value();
    else if (flag === "--key" || flag === "-k") out.keys.push(value());
    else if (flag === "--origin") out.origin = value();
    else if (flag === "--json") out.json = true;
    else throw new Error(`unknown option ${flag}`);
  }
  const origin = out.origin ?? (process.env["FLAGTRAIL_ORIGIN"] || undefined);
  if (!out.url || !/^https?:\/\//.test(out.url)) throw new Error("--url must be an http(s) URL");
  if (!out.state) throw new Error("--state is required");
  if (out.keys.length === 0) throw new Error("at least one --key is required");
  if (!origin) throw new Error("--origin (or FLAGTRAIL_ORIGIN) is required");
  return { url: out.url.replace(/\/+$/, ""), state: out.state, keys: out.keys, origin, json: !!out.json };
}

/** Atomic and durable: a crash leaves the old or the new checkpoint, never half. */
function save(state: string, text: string): void {
  const tmp = `${state}.${process.pid}.${Date.now()}.tmp`;
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(tmp, state);
}

/** One run per state file: a slow run must never save an older checkpoint over a newer one. */
function lock(state: string): () => void {
  const path = `${state}.jslock`; // not ".lock": the Python witness keeps that file for flock
  let fd: number;
  try {
    fd = openSync(path, "wx", 0o600);
  } catch (err) {
    if ((err as { code?: string }).code !== "EEXIST") throw err;
    throw new Error(`another witness is using ${state} (if none is running, delete ${path})`);
  }
  closeSync(fd);
  return () => unlinkSync(path);
}

export async function runWitness(argv: readonly string[]): Promise<number> {
  let args: WitnessArgs | "help";
  let result: WitnessResult;
  try {
    args = parse(argv);
    if (args === "help") {
      console.log(WITNESS_USAGE);
      return 0;
    }
    const unlock = lock(args.state);
    try {
      result = await check(args);
    } finally {
      unlock();
    }
  } catch (err) {
    console.error(`flagtrail-verify witness: ${err instanceof Error ? err.message : String(err)}`);
    return 2;
  }
  const { ok, code, message, size } = result;
  if (args.json) console.log(JSON.stringify({ ok, code, message, size: size ?? null }));
  else console.log(`${ok ? "✓" : "✗"} ${code}: ${message}`);
  return ok ? 0 : 1;
}

async function check(args: WitnessArgs): Promise<WitnessResult> {
  const held = existsSync(args.state) ? readFileSync(args.state, "utf8") : null;
  const latest = await get(args.url, "/api/checkpoint");
  const input = { latest, held, keys: args.keys, origin: args.origin };
  let result = witnessCheckpoint(input);
  if (result.code === "PROOF_REQUIRED" && result.proofRange) {
    const { from, to } = result.proofRange;
    const reply = JSON.parse(await get(args.url, `/api/consistency?from=${from}&to=${to}`)) as { proof?: unknown };
    const proof = Array.isArray(reply.proof) ? reply.proof.map(String) : [];
    result = witnessCheckpoint({ ...input, proof });
  }
  if (result.ok && result.accept !== undefined && result.code !== "UNCHANGED") save(args.state, result.accept);
  return result;
}
