// The Console's shell: sign in, pin the key, then one view per page of the sidebar.
import * as api from "./api.js";
import { h, clear, check, pill, ICON } from "./ui.js";
import { signIn, pinKey, wrongKey } from "./views/start.js";

const VIEWS = {
  log: { title: "Live log", load: () => import("./views/log.js") },
  alerts: { title: "Alerts", load: () => import("./views/log.js") },
  flags: { title: "Flags", load: () => import("./views/flags.js") },
  incident: { title: "Incidents", load: () => import("./views/incident.js") },
  experiments: { title: "Experiments", load: () => import("./views/experiments.js") },
  compliance: { title: "Compliance", load: () => import("./views/compliance.js") },
  integrity: { title: "Integrity", load: () => import("./views/integrity.js") },
};

const app = document.getElementById("app");
const ctx = { status: null, envs: [], alerts: 0, seen: null, go, refresh: () => boot() };
let cleanup = null;
let renders = 0;
let ticker = null;

/** "#/incident?environment=1&flag=x" -> ["incident", {environment: "1", flag: "x"}] */
function route() {
  const [path, q] = location.hash.replace(/^#\/?/, "").split("?");
  const name = VIEWS[path] ? path : "log";
  return [name, Object.fromEntries(new URLSearchParams(q ?? ""))];
}

export function go(name, params = {}) {
  location.hash = `#/${name}${api.query(params)}`;
}

async function boot() {
  app.className = "";
  try {
    ctx.status = await api.get("/api/status");
    ctx.envs = (await api.get("/api/environments")).environments;
  } catch (err) {
    if (err.status === 401) {
      const tried = api.token();
      api.setToken(null);
      return clear(app, signIn(() => boot(), tried ? "That token was refused." : null));
    }
    return clear(app, h("div", { class: "signin" }, h("p", { class: "error" }, `flagtrail did not answer: ${err.message}`)));
  }
  if (api.REPLAY && !api.pin()) api.setPin(await api.get("/api/replay-pin"));  // recorded with the replay
  const pinned = api.pin();
  if (!pinned) return clear(app, pinKey(ctx.status, () => boot()));
  const keys = ctx.status.verifier_keys ?? [];
  if (pinned.origin !== ctx.status.origin || !pinned.keys.some((k) => keys.includes(k))) {
    return clear(app, wrongKey(pinned, ctx.status, () => boot()));
  }
  shell();
  await render();
  clearInterval(ticker);
  ticker = setInterval(updateStatus, 15_000);
}

let parts = null;

function shell() {
  const nav = h("div", { class: "nav" });
  const status = h("div", { class: "tools" });
  const top = h("header", { class: "top" }, h("div", {}, h("h1", {}, ""), h("div", { class: "sub mono" }, ctx.status.origin)), status);
  const body = h("div", { class: "page" });
  const watching = h("div", { class: "watching" }, h("span", { class: "eyebrow" }, api.REPLAY ? "Replay" : "Watching"),
    h("span", {}, api.REPLAY ? "Recorded from the demo" : "Flagsmith"),
    h("span", { class: "mono" }, api.REPLAY ? "read-only" : String(ctx.status.flagsmith ?? "").replace(/^https?:\/\//, "")));
  const side = h("nav", { class: "side", "aria-label": "Console" },
    h("div", { class: "mark" }, h("img", { src: ICON, alt: "", width: 26, height: 26 }), "flagtrail"),
    nav, watching);
  clear(app, h("div", { class: "shell" }, side, h("main", {}, top, body)));
  parts = { nav, status, top, body };
  drawNav();
  updateStatus();
}

function drawNav() {
  const [name] = route();
  clear(parts.nav, Object.entries(VIEWS).map(([key, v]) => h("a", {
    href: `#/${key}`, "aria-current": key === name ? "page" : null },
  v.title, key === "alerts" && ctx.alerts ? h("span", { class: "count" }, ctx.alerts) : null)));
}

async function updateStatus() {
  if (!parts) return;
  try {
    const [seen, alerts] = await Promise.all([api.witness(), api.get("/api/entries?limit=500&kind=flagtrail.alert")]);
    ctx.seen = seen;
    ctx.alerts = alerts.entries.length;
  } catch (err) {
    ctx.seen = { ok: false, code: "UNREACHABLE", message: err.message };
  }
  const s = ctx.seen;
  const verdict = s.ok
    ? h("span", { class: "status ok", title: s.message }, check(), "Verified in this browser")
    : h("span", { class: "status bad", title: s.message }, "History check failed: ", s.code);
  clear(parts.status, verdict, h("span", { class: "sub" }, `${(s.size ?? ctx.status.size).toLocaleString("en-US")} entries`),
    api.REPLAY ? pill("warn", "Read-only replay") : null);
  drawNav();
}

async function render() {
  const [name, params] = route();
  if (cleanup) { try { cleanup(); } catch { /* the old view is gone either way */ } cleanup = null; }
  if (!parts) return;
  parts.top.querySelector("h1").textContent = VIEWS[name].title;
  clear(parts.body, h("p", { class: "note" }, "Loading…"));
  drawNav();
  try {
    const view = await VIEWS[name].load();
    const id = ++renders;
    const page = h("div", { class: "view" });
    clear(parts.body, page);  // a newer render replaces this container: an older view then draws nowhere
    const done = (await view.render(ctx, page, { ...params, view: name })) ?? null;
    if (id === renders) cleanup = done; else if (done) done();
  } catch (err) {
    clear(parts.body, h("div", { class: "banner" }, h("div", {}, h("b", {}, "This page could not load"), h("span", {}, String(err.message ?? err)))));
  }
}

window.addEventListener("hashchange", () => render());
boot();
