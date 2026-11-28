// Settings live in chrome.storage.local, on this device only. Saving asks Chrome for
// access to the two sites, and runs the badges on a Flagsmith that is not built in.
const FIELDS = ["flagsmith", "flagtrail", "token", "origin", "keys"];
const BUILT_IN = ["http://localhost", "http://127.0.0.1", "https://app.flagsmith.com"];
const $ = (id) => document.getElementById(id);
const out = (text, tone = "") => { $("out").textContent = text; $("out").className = tone; };

const site = (url) => { const u = new URL(url); return `${u.protocol}//${u.hostname}`; };
const pattern = (url) => `${site(url)}/*`;

async function load() {
  const s = await chrome.storage.local.get(FIELDS);
  for (const f of FIELDS) if (s[f]) $(f).value = f === "keys" ? s.keys.join("\n") : s[f];
}

async function save(event) {
  event.preventDefault();
  const v = Object.fromEntries(FIELDS.map((f) => [f, $(f).value.trim()]));
  v.keys = v.keys.split(/\s+/).filter(Boolean);
  const origins = [...new Set([v.flagsmith, v.flagtrail].filter((u) => !BUILT_IN.includes(site(u))).map(pattern))];
  if (origins.length && !(await chrome.permissions.request({ origins }))) {
    return out("Chrome did not grant access to those sites; nothing saved.", "bad");
  }
  await chrome.storage.local.set(v);
  await chrome.scripting.unregisterContentScripts({ ids: ["flagsmith"] }).catch(() => {});
  if (!BUILT_IN.includes(site(v.flagsmith))) {
    await chrome.scripting.registerContentScripts([{ id: "flagsmith", matches: [pattern(v.flagsmith)],
      js: ["src/content.js"], css: ["src/content.css"], runAt: "document_idle" }]);
  }
  out("Saved. Open your Flagsmith features page.", "ok");
}

async function tofu() {
  const base = $("flagtrail").value.trim();
  const token = $("token").value.trim();
  try {
    const res = await fetch(new URL("/api/status", base), { headers: token ? { Authorization: `Bearer ${token}` } : {} });
    if (!res.ok) throw new Error(`flagtrail answered ${res.status}`);
    const s = await res.json();
    $("origin").value = s.origin;
    $("keys").value = s.verifier_keys.join("\n");
    out("Filled in from the server (trust on first use). Compare the key with `flagtrail keys` before you rely on it.", "");
  } catch (e) {
    out(`Could not reach flagtrail: ${e.message}`, "bad");
  }
}

async function test() {
  const r = await chrome.runtime.sendMessage({ type: "test" });
  if (r.state !== "verified") return out(`✗ ${r.error ?? r.state}`, "bad");
  out(`✓ Witness: ${r.witness.code}: ${r.witness.message}\n✓ Environments: ${r.environments.join(", ") || "none yet"}`,
    r.witness.ok ? "ok" : "bad");
}

$("form").addEventListener("submit", save);
$("tofu").addEventListener("click", tofu);
$("test").addEventListener("click", test);
load();
