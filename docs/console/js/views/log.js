// Live log: every entry as it is sealed, newest first, each one provable on click.
import * as api from "../api.js";
import { verifyInclusionBundle } from "../../vendor/flagtrail.js";
import { h, clear, pill, empty, clock, value, proofBox, verified, save } from "../ui.js";
import { describe, incidents, around } from "./entries.js";

const FILTERS = [
  ["all", "All", () => true], ["alerts", "Alerts", (e) => e.kind === "flagtrail.alert"],
  ["reported", "Reported", (e) => e.kind === "flagsmith.flag"], ["served", "Served", (e) => e.kind === "flagsmith.snapshot"],
  ["audit", "Audit", (e) => e.kind.startsWith("flagsmith.audit")],
];
const POLL_MS = 3000;

export async function render(ctx, root, params) {
  const state = { filter: params.view === "alerts" ? "alerts" : params.filter ?? "all", env: params.environment ?? "",
    beats: false, live: !api.REPLAY, picked: params.seq ? Number(params.seq) : null, entries: new Map(), oldest: null };
  const banner = h("div");
  const rows = h("div", { class: "scroll", role: "listbox", "aria-label": "Entries" });
  const detail = h("aside", { class: "card", "aria-label": "Selected entry" });
  const chips = h("div", { class: "chips" });
  const liveBtn = h("button", { class: "chip", type: "button", "aria-pressed": String(state.live), onclick: () => {
    state.live = !state.live; liveBtn.setAttribute("aria-pressed", String(state.live)); drawLive(); } });
  const liveDot = h("span", { class: "live" });
  const envSelect = h("select", { "aria-label": "Environment", onchange: () => { state.env = envSelect.value; draw(); } },
    h("option", { value: "" }, "All environments"),
    ctx.envs.map((e) => h("option", { value: e.id, selected: String(e.id) === state.env }, `${e.project} / ${e.name}`)));
  const beats = h("input", { type: "checkbox", onchange: () => { state.beats = beats.checked; draw(); } });
  const older = h("button", { class: "btn small", type: "button", onclick: () => loadOlder() }, "Load older");

  const drawLive = () => {
    liveDot.className = `live${state.live ? "" : " paused"}`;
    clear(liveDot, h("i"), state.live ? "Live" : api.REPLAY ? "Recorded" : "Paused");
    liveBtn.textContent = state.live ? "Pause" : "Resume";
  };

  const list = () => [...state.entries.values()].sort((a, b) => b.seq - a.seq);

  function draw() {
    const test = FILTERS.find(([k]) => k === state.filter)[2];
    clear(chips, FILTERS.map(([k, label]) => h("button", { class: "chip", type: "button", "aria-pressed": String(k === state.filter),
      onclick: () => { state.filter = k; draw(); } }, label)));
    const shown = list().filter((e) => test(e) && (state.beats || e.kind !== "flagtrail.heartbeat")
      && (!state.env || String(e.data?.environment_id ?? "") === state.env || e.kind === "flagtrail.alert" && alertEnv(e) === state.env));
    clear(rows, shown.length ? shown.slice(0, 400).map(row) : empty("Nothing here yet."));
    drawBanner();
    if (state.picked === null && shown.length) pick(shown.find((e) => e.kind !== "flagtrail.heartbeat")?.seq ?? shown[0].seq);
  }

  const alertEnv = (e) => String(incidents(ctx, [e])[0]?.env ?? "");

  function row(e) {
    const d = describe(ctx, e);
    return h("button", { class: "log-row", type: "button", role: "option", "aria-selected": String(e.seq === state.picked),
      onclick: () => pick(e.seq) },
    h("span", { class: "mono seq" }, `#${e.seq}`),
    h("span", { class: "mono" }, clock(e.at, true).slice(5)),
    pill(d.cls, d.source),
    h("span", { class: "what ellip" }, h("b", {}, d.what), d.detail ? h("span", {}, ` ${d.detail}`) : null),
    h("span", { class: "who ellip" }, d.who || d.env || ""));
  }

  function drawBanner() {
    const alerts = list().filter((e) => e.kind === "flagtrail.alert");
    const groups = incidents(ctx, alerts);
    if (!groups.length) return clear(banner);
    const g = groups[0];
    const times = g.list.map((x) => state.entries.get(x.about)?.at ?? x.at);
    const first = g.list[0];
    const win = around(times);
    clear(banner, h("div", { class: "banner", role: "alert" },
      h("div", {}, h("b", {}, `${g.list.length} ${g.list.length === 1 ? "change" : "changes"} in ${g.name} that Flagsmith never reported`),
        first.change ? h("span", {}, `${first.flag ?? first.change.path} went ${value(first.change.before)} → ${value(first.change.after)} at ${clock(times[0])} UTC. No webhook, no audit record.`) : null),
      h("a", { class: "btn danger", href: `#/incident${api.query({ environment: g.env, flag: first.flag, from: win.from, to: win.to })}` }, "Open incident")));
  }

  async function pick(seq) {
    state.picked = seq;
    for (const r of rows.children) if (r.getAttribute) r.setAttribute("aria-selected", String(r.firstChild?.textContent === `#${seq}`));
    const e = state.entries.get(seq) ?? await api.get(`/api/entries/${seq}`);
    const d = describe(ctx, e);
    const box = proofBox("wait", "Checking the proof in this browser…");
    const tools = h("div", { class: "chips" });
    clear(detail,
      h("div", { class: "head" }, h("span", { class: "mono sub" }, `Entry #${e.seq} · ${e.kind}`), pill(d.cls, d.source)),
      h("h2", {}, d.title || (d.detail ? `${d.what}: ${d.detail}` : d.what)),
      d.body ? h("p", {}, d.body) : null,
      h("dl", { class: "kv" },
        d.env ? [h("dt", {}, "Environment"), h("dd", {}, d.env)] : null,
        d.who ? [h("dt", {}, "By"), h("dd", {}, d.who)] : null,
        h("dt", {}, "Recorded"), h("dd", { class: "mono" }, `${clock(e.at, true)} UTC`),
        h("dt", {}, "Leaf hash"), h("dd", { class: "mono" }, e.leaf_hash ?? "")),
      box, tools,
      h("details", {}, h("summary", {}, "The entry as recorded"), h("pre", { class: "code light" }, JSON.stringify(e.data, null, 2))));
    if (d.flag && e.data?.environment_id !== undefined) {
      const win = around([e.at]);
      tools.append(h("a", { class: "btn primary", href: `#/incident${api.query({ environment: e.data.environment_id, flag: d.flag, ...win })}` }, "Blast radius"));
    }
    try {
      const bundle = await api.get(`/api/entries/${seq}/proof`);
      const { keys, opts } = api.trust();
      const v = verified(() => verifyInclusionBundle(bundle, keys, opts));
      box.replaceWith(v.ok
        ? proofBox("ok", `Proven: included in the signed log of ${v.result.treeSize.toLocaleString("en-US")}`,
          `${bundle.proof?.length ?? "Its"} hashes up to the root, checked here against ${keys[0].split("+").slice(0, 2).join("+")}.`)
        : proofBox("bad", "This proof does not check out", v.message));
      tools.append(h("button", { class: "btn", type: "button", onclick: () => save(`flagtrail-entry-${seq}.json`, JSON.stringify(bundle, null, 2)) }, "Download proof"));
    } catch (err) {
      box.replaceWith(proofBox(err.status === 404 ? "wait" : "bad", err.status === 404 ? "Not sealed yet" : "No proof", err.message));
    }
  }

  function add(entries) {
    for (const e of entries) state.entries.set(e.seq, e);
    const seqs = [...state.entries.keys()];
    state.oldest = seqs.length ? Math.min(...seqs) : null;
    older.disabled = !state.oldest;
  }

  async function loadOlder() {
    if (!state.oldest) return;
    add((await api.get(`/api/entries${api.query({ limit: 200, before: state.oldest })}`)).entries);
    draw();
  }

  add((await api.get(`/api/entries${api.query({ limit: 200 })}`)).entries);
  const page = h("div", { class: "cols" },
    h("div", { class: "wide" }, h("section", { class: "card flush" },
      h("div", { class: "toolbar" }, chips, h("div", { class: "chips" }, envSelect,
        h("label", { class: "inline" }, beats, "Heartbeats"), api.REPLAY ? null : liveBtn, liveDot)),
      rows, h("div", { class: "more" }, older))),
    h("div", { class: "narrow" }, detail));
  root.append(banner, page);
  drawLive();
  draw();
  if (state.picked !== null) pick(state.picked);  // a link to one entry: #/log?seq=38

  const timer = setInterval(async () => {
    if (!state.live || document.hidden) return;
    try {
      const before = state.entries.size;
      add((await api.get(`/api/entries${api.query({ limit: 50 })}`)).entries);
      if (state.entries.size !== before) draw();
    } catch { /* the header shows when flagtrail stops answering */ }
  }, POLL_MS);
  return () => clearInterval(timer);
}
