// Flags: what each one serves now, every change it went through, the time machine, and receipts.
// Every value shown comes out of a proof this browser checked, not out of the server's word.
import * as api from "../api.js";
import { verifyInclusionBundle, verifyAttestation, verifyReceipt } from "../../vendor/flagtrail.js";
import { h, clear, card, pill, empty, clock, value, proofBox, verified, save, iso, toLocalInput } from "../ui.js";
import { changeText, flagOf } from "./entries.js";

/** The environment as a proven snapshot at a time: the state comes from the checked proof itself. */
async function provenState(environment, time) {
  const at = await api.get(`/api/at${api.query({ environment, time })}`);
  const { keys, opts } = api.trust();
  const v = verified(() => verifyInclusionBundle(at.proof, keys, opts));
  const state = v.ok ? v.result.entry.data?.state ?? null : null;
  return { at, v, state };
}

export async function render(ctx, root, params) {
  const envId = params.environment ?? String(ctx.envs[0]?.id ?? "");
  const env = ctx.envs.find((e) => String(e.id) === envId);
  const since = env?.since;
  const now = api.now();
  const select = h("select", { "aria-label": "Environment", onchange: () => ctx.go("flags", { environment: select.value }) },
    ctx.envs.map((e) => h("option", { value: e.id, selected: String(e.id) === envId }, `${e.project} / ${e.name}`)));
  const listBox = h("section", { class: "card flush list", "aria-label": "Flags" });
  const history = card(null, h("p", { class: "note" }, "Loading…"));
  const machine = timeMachine(envId);
  const receipt = card("Receipt for one customer");
  root.append(h("div", { class: "toolbar card" }, h("span", { class: "sub" }, since ? `Watched since ${clock(since, true)} UTC` : "Not watched yet"), select),
    h("div", { class: "cols" }, listBox, h("div", { class: "wide" }, history, h("div", { class: "grid" }, machine, receipt))));
  if (!since) return clear(listBox, empty("flagtrail hasn’t seen this environment yet."));

  const [{ v, state }, alerts] = await Promise.all([provenState(envId, now),
    api.get("/api/entries?limit=500&kind=flagtrail.alert").then((r) => r.entries)]);
  if (!v.ok) return clear(listBox, proofBox("bad", "The current state does not check out", v.message));
  const silent = new Map();
  for (const a of alerts) {
    for (const c of a.data?.code === "SILENT_CHANGE" ? a.data.context?.changes ?? [] : []) {
      const f = flagOf(c.path);
      if (f) silent.set(f, [...(silent.get(f) ?? []), a.data.about]);
    }
  }
  const flags = Object.entries(state?.flags ?? {}).sort(([a], [b]) => a.localeCompare(b));
  let picked = params.flag ?? flags.find(([f]) => silent.has(f))?.[0] ?? flags[0]?.[0];
  const draw = () => clear(listBox, flags.length ? flags.map(([name, f]) => h("button", { class: "flag-item", type: "button",
    "aria-selected": String(name === picked), onclick: () => { picked = name; draw(); showFlag(); } },
  h("span", { class: "name" }, name, silent.has(name) ? pill("silent", `${silent.get(name).length} silent`) : pill("ok", "Proven")),
  h("small", {}, `${f.enabled ? value(f.value ?? "on") : "off"}${Object.keys(f.segment_overrides ?? {}).length ? " · segment overrides" : ""}`)))
    : empty("This environment has no flags."));

  async function showFlag() {
    const flag = picked;
    clear(history, h("p", { class: "note" }, "Loading…"));
    const rows = (await api.get(`/api/flags/${encodeURIComponent(flag)}/history${api.query({ environment: envId, limit: 100 })}`)).history;
    const bad = new Set(silent.get(flag) ?? []);
    const items = rows.flatMap((e) => (e.data?.changes ?? []).filter((c) => c.op === "baseline" || flagOf(c.path) === flag)
      .map((c) => ({ e, c }))).reverse();
    const attest = h("div");
    clear(history,
      h("div", { class: "head" }, h("h2", { class: "mono" }, flag), h("div", { class: "chips" },
        h("button", { class: "btn", type: "button", onclick: () => proveFlag(flag, attest) }, "Prove this flag only"),
        h("a", { class: "btn primary", href: `#/incident${api.query({ environment: envId, flag, from: since })}` }, "Blast radius"))),
      attest,
      items.length ? h("div", { class: "timeline-changes" }, items.map(({ e, c }) => {
        const base = c.op === "baseline";
        const t = base ? null : changeText(c);
        return h("div", { class: `change${bad.has(e.seq) ? " silent" : ""}` },
          h("span", { class: "mono" }, `${clock(e.at, true).slice(5)} · #${e.seq}`),
          h("span", { class: "val" }, base ? `First seen: ${value(state.flags[flag]?.value ?? "")}` : t.text),
          bad.has(e.seq) ? pill("silent", "Silent change") : base ? pill("", "First seen") : pill("reported", "Changed"));
      })) : empty("No change to this flag since flagtrail started watching."));
    clear(receipt, ...receiptForm(envId, flag, since));
  }

  async function proveFlag(flag, box) {
    clear(box, proofBox("wait", "Checking every snapshot of this flag…"));
    try {
      const bundle = await api.get(`/api/attest${api.query({ environment: envId, flag, from: since })}`);
      const { keys, opts } = api.trust();
      const r = verified(() => verifyAttestation(bundle, keys, { ...opts, expect: { flag, environment: envId, from: since } }));
      clear(box, r.ok ? proofBox(r.result.complete ? "ok" : "bad",
        r.result.complete ? `Proven: ${r.result.entriesChecked} snapshots, this flag only` : "Incomplete",
        r.result.complete ? "Nothing else in the environment was revealed to check it." : r.result.problems.join(" "))
        : proofBox("bad", "This proof does not check out", r.message),
      h("button", { class: "btn small", type: "button", onclick: () => save(`flagtrail-${flag}.json`, JSON.stringify(bundle, null, 2)) }, "Download proof"));
    } catch (err) { clear(box, proofBox("bad", "No proof", err.message)); }
  }

  draw();
  if (picked) await showFlag();
}

function timeMachine(envId) {
  const input = h("input", { type: "datetime-local", step: 1, id: "tm-at", value: toLocalInput(api.now()) });
  const out = h("div");
  const form = h("form", { class: "row", onsubmit: async (e) => {
    e.preventDefault();
    clear(out, proofBox("wait", "Checking…"));
    try {
      const { at, v, state } = await provenState(envId, iso(input.value));
      if (!v.ok) return clear(out, proofBox("bad", "That snapshot does not check out", v.message));
      const lines = Object.entries(state?.flags ?? {}).sort(([a], [b]) => a.localeCompare(b))
        .map(([k, f]) => `${k} = ${f.enabled ? value(f.value ?? "on") : "off"}`);
      clear(out, h("pre", { class: "code light" }, lines.join("\n")),
        proofBox("ok", `Proven: snapshot #${at.snapshot_seq}`, `Served from ${clock(at.snapshot_at, true)} UTC.`));
    } catch (err) { clear(out, proofBox("bad", "Nothing at that time", err.message)); }
  } }, h("label", { class: "field" }, "At (UTC)", input), h("button", { class: "btn primary", type: "submit" }, "Show"));
  return card("Time machine", h("p", {}, "Every flag exactly as served at a moment, for reproducing a bug."), form, out);
}

function receiptForm(envId, flag, since) {
  const input = h("input", { type: "text", class: "mono", id: "rc-id", placeholder: "acct-whitfield", spellcheck: "false" });
  const out = h("div");
  const form = h("form", { class: "row", onsubmit: async (e) => {
    e.preventDefault();
    clear(out, proofBox("wait", "Checking…"));
    try {
      const identity = input.value.trim();
      const bundle = await api.get(`/api/receipts${api.query({ environment: envId, flag, identity, from: since })}`);
      const { keys, opts } = api.trust();
      const r = verified(() => verifyReceipt(bundle, keys, { ...opts, expect: { identity, flag, environment: envId } }));
      if (!r.ok) return clear(out, proofBox("bad", "This receipt does not check out", r.message));
      clear(out, h("ol", { class: "timeline" }, r.result.served.map((p) => h("li", {}, h("span", { class: "t" }, clock(p.at)), h("i"),
        h("span", {}, h("b", {}, p.served ? `${p.served.enabled ? value(p.served.value ?? "on") : "off"}` : "not evaluated"),
          h("span", {}, p.served?.reason ? String(p.served.reason) : ""))))),
      proofBox(r.result.complete ? "ok" : "bad", r.result.complete ? "Proven, revealing nobody else" : "Incomplete", r.result.problems.join(" ")),
      h("button", { class: "btn small", type: "button", onclick: () => save("flagtrail-receipt.json", JSON.stringify(bundle, null, 2)) }, "Download receipt"));
    } catch (err) { clear(out, proofBox("bad", "No receipt", err.message)); }
  } }, h("label", { class: "field" }, "Identity", input), h("button", { class: "btn primary", type: "submit" }, "Make receipt"));
  return [h("div", { class: "head" }, h("h2", {}, "Receipt for one customer")),
    h("p", {}, `What one identity was served by ${flag}, provable without revealing anyone else.`), form, out];
}
