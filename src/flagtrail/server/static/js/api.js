// Talking to flagtrail, and what this browser holds on its own: the pinned key, and the largest
// checkpoint it has accepted. The server is never trusted for either: that is the point.
import { witnessCheckpoint } from "../vendor/flagtrail.js";

const TOKEN = "flagtrail.token";      // sessionStorage: gone when the tab closes
const PIN = "flagtrail.pin";          // localStorage: { origin, keys: [...] }
const held = (origin) => `flagtrail.held:${origin}`;

/** Read-only replay (GitHub Pages): answers come from recorded files beside the page. */
const replayMeta = document.querySelector('meta[name="flagtrail-replay"]');
export const REPLAY = replayMeta ? replayMeta.content : null;

/** "Now", in UTC without milliseconds. A replay (and a recording of one) pins it, so questions repeat exactly. */
export function now() {
  const pinned = new URLSearchParams(location.search).get("now")
    ?? document.querySelector('meta[name="flagtrail-now"]')?.content;
  return pinned || new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
}

function store(kind) {
  try { return kind === "session" ? window.sessionStorage : window.localStorage; } catch { return null; }
}
// A replay keeps its pin and held checkpoint in memory: a re-recorded replay starts a new log.
const memory = new Map();
function read(kind, key) {
  if (REPLAY && kind === "local") return memory.get(key) ?? null;
  try { return store(kind)?.getItem(key) ?? null; } catch { return null; }
}
function write(kind, key, v) {
  if (REPLAY && kind === "local") { if (v === null) memory.delete(key); else memory.set(key, v); return; }
  try { if (v === null) store(kind)?.removeItem(key); else store(kind)?.setItem(key, v); } catch { /* private window */ }
}

let memoryToken = read("session", TOKEN);
export const token = () => memoryToken;
export function setToken(t) { memoryToken = t || null; write("session", TOKEN, memoryToken); }

export function pin() {
  try { return JSON.parse(read("local", PIN) ?? "null"); } catch { return null; }
}
export function setPin(p) { write("local", PIN, p ? JSON.stringify(p) : null); }

export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

/** Recorded answers are named after the request: "/api/blast?environment=1&..." -> "blast_environment_1_....json". */
export function replayName(path) {
  return `${path.replace(/^\/api\//, "").replace(/[^A-Za-z0-9.-]+/g, "_").replace(/_+$/, "").slice(0, 180)}.json`;
}

export async function get(path, { json = true, auth = true } = {}) {
  if (REPLAY) {
    const res = await fetch(`${REPLAY}${replayName(path)}`, { cache: "no-store" });
    if (!res.ok) throw new ApiError(404, "this replay recorded no answer for that question");
    const body = await res.json();
    return json ? body : String(body);
  }
  const headers = auth && memoryToken ? { Authorization: `Bearer ${memoryToken}` } : {};
  const res = await fetch(path, { headers, cache: "no-store", credentials: "omit" });
  if (!res.ok) throw new ApiError(res.status, await detail(res));
  return json ? res.json() : res.text();
}

export async function post(path, body) {
  if (REPLAY) {  // only what was recorded: the tamper lab's attacks, run on the real demo
    const res = await fetch(`${REPLAY}post_${replayName(path)}`, { cache: "no-store" });
    if (!res.ok) throw new ApiError(405, "this is a read-only replay: run flagtrail to try this");
    return res.json();
  }
  const res = await fetch(path, {
    method: "POST", cache: "no-store", credentials: "omit",
    headers: { "Content-Type": "application/json", ...(memoryToken ? { Authorization: `Bearer ${memoryToken}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body) });
  if (!res.ok) throw new ApiError(res.status, await detail(res));
  return res.json();
}

async function detail(res) {
  const text = await res.text().catch(() => "");
  try { return String(JSON.parse(text).detail ?? text).slice(0, 300); } catch { return text.slice(0, 300) || res.statusText; }
}

/** The pinned key and origin, in the shape every verify* function takes. */
export function trust() {
  const p = pin();
  if (!p) throw new Error("no key pinned yet");
  return { keys: p.keys, opts: { origin: p.origin } };
}

/**
 * Hold flagtrail to the history this browser already accepted: the new checkpoint must be signed
 * by the pinned key and extend the last one seen here, or the log was rewritten.
 */
export async function witness() {
  const p = pin();
  if (!p) return { ok: false, code: "NO_PIN", message: "no key pinned" };
  const before = read("local", held(p.origin));
  const latest = await get("/api/checkpoint", { json: false, auth: false });
  let r = witnessCheckpoint({ latest, held: before, keys: p.keys, origin: p.origin });
  if (r.code === "PROOF_REQUIRED" && r.proofRange) {
    const { from, to } = r.proofRange;
    const { proof } = await get(`/api/consistency?from=${from}&to=${to}`, { auth: false });
    r = witnessCheckpoint({ latest, held: before, keys: p.keys, origin: p.origin, proof });
  }
  if (r.ok && r.accept) write("local", held(p.origin), r.accept);
  return { ok: r.ok, code: r.code, message: r.message, size: r.size ?? null, note: latest };
}

export function forgetHistory() {
  const p = pin();
  if (p) write("local", held(p.origin), null);
}

/** "?a=1&b=2" from an object, skipping empty values. */
export function query(params) {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined && v !== "") q.set(k, String(v));
  const text = q.toString();
  return text ? `?${text}` : "";
}
