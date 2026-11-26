/** Binding an attestation to the question asked (see attest.ts). */

import type { AttestationExpectation, AttestationResult } from "./attest.js";
import { fail } from "./fields.js";

const TIME = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/;
const reject = (message: string): never => fail("ATTESTATION_REJECTED", message);
const q = (s: unknown): string => JSON.stringify(s);

/** Any ISO 8601 time -> the trail's own format (microseconds, UTC). */
export function trailTime(value: string): string {
  if (TIME.test(value)) return value;
  const ms = Date.parse(value);
  if (Number.isNaN(ms)) throw new TypeError(`not a usable ISO 8601 time: ${q(value.slice(0, 40))}`);
  return new Date(ms).toISOString().replace("Z", "000Z");
}

export function bind(r: AttestationResult, expect: AttestationExpectation): void {
  const env = r.environment;
  if (expect.flag !== undefined && expect.flag !== r.flag) {
    reject(`this attestation is about flag ${q(r.flag)}, not ${q(expect.flag)}`);
  }
  const names = [String(env.id), String(env.name), `${String(env.project)}/${String(env.name)}`];
  if (expect.environment !== undefined && !names.includes(expect.environment.trim())) {
    reject(`this attestation is about ${String(env.project)}/${String(env.name)}, not ${expect.environment}`);
  }
  for (const key of ["from", "to"] as const) {
    if (expect[key] === undefined) continue;
    const want = expect[key] ? trailTime(expect[key] as string) : null;
    if (want !== r.window[key]) reject(`this attestation covers ${key} ${String(r.window[key])}, not ${String(want)}`);
  }
}
