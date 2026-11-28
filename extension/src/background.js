/**
 * The extension's only network code. It fetches proofs from flagtrail and checks
 * every one here, with the key you pinned, before the page sees a word of it: a
 * compromised flagtrail server cannot make a badge say "proven".
 *
 * It is also a witness: it keeps the last signed checkpoint it accepted and makes
 * flagtrail prove that today's log extends it, so a rewritten or rolled-back
 * history shows up as a red banner inside Flagsmith.
 */

import { verifyAttestation, verifyPostmortem, witnessCheckpoint } from "../vendor/flagtrail.js";
import { banner, badge, flags, windowStart } from "./trail.js";

const FRESH_MS = 15_000;
const cache = new Map(); // environment id -> { at, value }
let envList = { at: 0, value: null };

export async function settings() {
  const s = await chrome.storage.local.get(["flagsmith", "flagtrail", "token", "keys", "origin"]);
  return s.flagtrail && s.keys?.length && s.origin ? s : null;
}

async function get(cfg, path, { auth = true, json = true } = {}) {
  const headers = auth && cfg.token ? { Authorization: `Bearer ${cfg.token}` } : {};
  const res = await fetch(new URL(path, cfg.flagtrail), { headers, cache: "no-store", credentials: "omit" });
  if (!res.ok) {
    let detail = "";
    try { detail = (await res.json()).detail ?? ""; } catch { /* not JSON */ }
    throw new Error(`flagtrail answered ${res.status}${detail ? `: ${String(detail).slice(0, 200)}` : ""}`);
  }
  return json ? res.json() : res.text();
}

/** Attach a signed explanation to a change nobody reported. The Flagsmith session goes to
 * flagtrail only, which asks Flagsmith once who it is and never stores it. */
async function explain(cfg, msg) {
  const headers = { "Content-Type": "application/json", ...(cfg.token ? { Authorization: `Bearer ${cfg.token}` } : {}) };
  if (typeof msg.session === "string" && /^[A-Za-z0-9]{20,128}$/.test(msg.session)) headers["X-Flagsmith-Session"] = msg.session;
  const body = { about: Number(msg.about), text: String(msg.text ?? "").slice(0, 2000),
    paths: Array.isArray(msg.paths) ? msg.paths.slice(0, 50).map(String) : null };
  const res = await fetch(new URL("/api/explanations", cfg.flagtrail), { method: "POST", headers,
    body: JSON.stringify(body), cache: "no-store", credentials: "omit" });
  const answer = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`flagtrail answered ${res.status}: ${String(answer.detail ?? "").slice(0, 200)}`);
  cache.clear();
  return { state: "explained", ...answer };
}

/** Hold flagtrail to the history this browser already accepted. */
export async function witness(cfg) {
  const slot = `held:${cfg.origin}`;
  const held = (await chrome.storage.local.get(slot))[slot] ?? null;
  const latest = await get(cfg, "/api/checkpoint", { auth: false, json: false });
  let r = witnessCheckpoint({ latest, held, keys: cfg.keys, origin: cfg.origin });
  if (r.code === "PROOF_REQUIRED" && r.proofRange) {
    const { from, to } = r.proofRange;
    const { proof } = await get(cfg, `/api/consistency?from=${from}&to=${to}`, { auth: false });
    r = witnessCheckpoint({ latest, held, keys: cfg.keys, origin: cfg.origin, proof });
  }
  if (r.ok && r.accept) await chrome.storage.local.set({ [slot]: r.accept });
  return { ok: r.ok, code: r.code, message: r.message, size: r.size ?? null };
}

async function environment(cfg, clientKey) {
  if (!envList.value || Date.now() - envList.at > 60_000) {
    envList = { at: Date.now(), value: (await get(cfg, "/api/environments")).environments };
  }
  return envList.value.find((e) => e.client_key === clientKey) ?? null;
}

async function overview(cfg, clientKey) {
  const env = await environment(cfg, clientKey);
  if (!env) return { state: "unknown" };
  const hit = cache.get(env.id);
  if (hit && Date.now() - hit.at < FRESH_MS) return hit.value;
  if (!env.since) return { state: "waiting", env };
  const seen = await witness(cfg);
  const from = windowStart(env.since);
  const bundle = await get(cfg, `/api/postmortem?environment=${env.id}&from=${encodeURIComponent(from)}`);
  const result = verifyPostmortem(bundle, cfg.keys, { origin: cfg.origin, expect: { environment: String(env.id), from } });
  const perFlag = flags(result);
  const value = {
    state: "verified", env, witness: seen, banner: banner(result, seen),
    badges: Object.fromEntries([...perFlag].map(([name, f]) => [name, badge(f)])),
    fallback: badge(undefined),
    history: Object.fromEntries([...perFlag].map(([name, f]) => [name, f.changes.slice(0, 20)])),
    from,
  };
  cache.set(env.id, { at: Date.now(), value });
  return value;
}

async function attestation(cfg, clientKey, flag) {
  const env = await environment(cfg, clientKey);
  if (!env?.since) throw new Error("flagtrail has no history of this environment yet");
  const from = windowStart(env.since, Date.now(), 30);
  const q = `environment=${env.id}&flag=${encodeURIComponent(flag)}&from=${encodeURIComponent(from)}`;
  const bundle = await get(cfg, `/api/attest?${q}`);
  const r = verifyAttestation(bundle, cfg.keys, { origin: cfg.origin, expect: { flag, environment: String(env.id), from } });
  return {
    complete: r.complete, problems: r.problems, entriesChecked: r.entriesChecked, signedSize: r.signedSize,
    from, alertsInPeriod: r.alertsInPeriod,
    timeline: r.timeline.slice(-30).map((p) => ({ seq: p.seq, at: p.at, disclosed: p.disclosed, state: p.state ?? null })),
    proof: JSON.stringify(bundle, null, 2),
  };
}

/** Only our own content script, on the Flagsmith you configured, may ask. */
function trusted(sender, cfg) {
  if (sender.id !== chrome.runtime.id) return false;
  if (!sender.tab) return true; // the options page
  try {
    return Boolean(cfg.flagsmith) && new URL(sender.url).origin === new URL(cfg.flagsmith).origin;
  } catch {
    return false;
  }
}

async function handle(msg, sender) {
  const cfg = await settings();
  if (!cfg) return { state: "unconfigured" };
  if (!trusted(sender, cfg)) return { state: "elsewhere" };
  const key = typeof msg.key === "string" ? msg.key.slice(0, 200) : "";
  if (msg.type === "overview") return overview(cfg, key);
  if (msg.type === "explain") return explain(cfg, msg);
  if (msg.type === "attest") return { state: "verified", ...(await attestation(cfg, key, String(msg.flag).slice(0, 500))) };
  if (msg.type === "test") {
    const seen = await witness(cfg);
    const { environments } = await get(cfg, "/api/environments");
    cache.clear();
    envList = { at: 0, value: null };
    return { state: "verified", witness: seen, environments: environments.map((e) => `${e.project} / ${e.name}`) };
  }
  return { state: "error", error: "unknown request" };
}

if (globalThis.chrome?.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    handle(msg ?? {}, sender).then(reply, (err) => reply({ state: "error", error: String(err?.message ?? err) }));
    return true; // answers asynchronously
  });
  chrome.storage.onChanged.addListener(() => { cache.clear(); envList = { at: 0, value: null }; });
}
