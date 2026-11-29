// An incident: who was served what during a window (blast radius), and the postmortem of it,
// both checked in this browser. Plus the one thing a person adds afterwards: an explanation.
import * as api from "../api.js";
import { verifyBlast, verifyPostmortem } from "../../vendor/flagtrail.js";
import { h, clear, card, stat, pill, empty, clock, value, duration, proofBox, verified, save, iso, toLocalInput } from "../ui.js";
import { blastChart, legend, outcomeLabel } from "./chart.js";
import { changeText } from "./entries.js";

export async function render(ctx, root, params) {
  const p = { environment: params.environment ?? String(ctx.envs[0]?.id ?? ""), flag: params.flag ?? "",
    from: params.from ?? new Date(Date.parse(api.now()) - 3600_000).toISOString().replace(/\.\d{3}Z$/, "Z"), to: params.to ?? "" };
  // Nothing before flagtrail's first look at the environment is signed: start there at the earliest.
  const since = ctx.envs.find((e) => String(e.id) === p.environment)?.since;
  if (since && Date.parse(p.from) < Date.parse(since)) p.from = since;
  const env = h("select", { id: "i-env", "aria-label": "Environment" },
    ctx.envs.map((e) => h("option", { value: e.id, selected: String(e.id) === p.environment }, `${e.project} / ${e.name}`)));
  const flag = h("input", { type: "text", id: "i-flag", class: "mono", value: p.flag, placeholder: "daily_transfer_limit", spellcheck: "false" });
  const from = h("input", { type: "datetime-local", id: "i-from", step: 1, value: toLocalInput(p.from) });
  const to = h("input", { type: "datetime-local", id: "i-to", step: 1, value: toLocalInput(p.to) });
  const form = h("form", { class: "row", onsubmit: (e) => { e.preventDefault();
    ctx.go("incident", { environment: env.value, flag: flag.value.trim(), from: iso(from.value), to: iso(to.value) }); } },
  h("label", { class: "field" }, "Environment", env), h("label", { class: "field" }, "Flag", flag),
  h("label", { class: "field" }, "From (UTC)", from), h("label", { class: "field" }, "To (UTC, empty: now)", to),
  h("button", { class: "btn primary", type: "submit" }, "Show"));
  const stats = h("div", { class: "stats" });
  const blast = card("What each identity was served", h("p", { class: "note" }, p.flag ? "Checking…" : "Name a flag to see who it reached."));
  const post = card("Postmortem timeline", h("p", { class: "note" }, "Checking…"));
  root.append(h("section", { class: "card" }, form), stats, h("div", { class: "cols" },
    h("div", { class: "wide" }, blast), h("div", { class: "narrow" }, post)));
  const { keys, opts } = api.trust();
  const q = { environment: p.environment, from: p.from, to: p.to || null };

  const pm = await api.get(`/api/postmortem${api.query(q)}`).then((bundle) => ({ bundle }), (err) => ({ err }));
  const pv = pm.err ? { ok: false, message: pm.err.message } : verified(() =>
    verifyPostmortem(pm.bundle, keys, { ...opts, expect: { environment: p.environment, from: p.from, to: q.to } }));
  drawPostmortem(post, pv, pm.bundle, p);
  if (!p.flag) {
    if (pv.ok) clear(stats, summaryStats(pv.result));
    return;
  }
  try {
    const bundle = await api.get(`/api/blast${api.query({ ...q, flag: p.flag })}`);
    const bv = verified(() => verifyBlast(bundle, keys, { ...opts, expect: { flag: p.flag, environment: p.environment, from: p.from, to: q.to } }));
    if (!bv.ok) return clear(blast, h("h2", {}, "What each identity was served"), proofBox("bad", "The blast-radius proof does not check out", bv.message));
    const r = bv.result;
    const rare = [...r.outcomes].sort((a, b) => a.identity_us / Math.max(a.identities, 1) - b.identity_us / Math.max(b.identities, 1))[0];
    clear(stats,
      rare ? stat(`Identities served ${outcomeLabel(rare)}`, `${rare.identities} of ${r.population.identities}`,
        `longest: ${duration(rare.longest_us)}`, r.outcomes.length > 1) : null,
      stat("Served more than one thing", r.changed.toLocaleString("en-US"), `of ${r.population.identities} (${r.population.source})`),
      pv.ok ? stat("Changes nobody reported", pv.result.summary.silent, `${pv.result.summary.reported} reported`, pv.result.summary.silent > 0) : null,
      pv.ok ? stat("Alerts", pv.result.summary.alerts, `${pv.result.summary.critical} critical`) : null);
    clear(blast,
      h("div", { class: "head" }, h("h2", {}, `What each identity was served: ${r.flag}`), legend(r)),
      r.periods.length ? blastChart(r) : empty("The flag served the same thing all window."),
      h("div", { class: "scroll" }, h("table", { class: "t" },
        h("thead", {}, h("tr", {}, ["Served", "Identities", "Longest", "First at"].map((t) => h("th", {}, t)))),
        h("tbody", {}, r.outcomes.map((o) => h("tr", {}, h("td", { class: "mono" }, outcomeLabel(o)),
          h("td", {}, o.identities.toLocaleString("en-US")), h("td", {}, duration(o.longest_us)), h("td", { class: "mono" }, `${clock(o.first_at, true)} UTC`)))))),
      proofBox(r.complete ? "ok" : "bad", r.complete ? `Proven against the signed log of ${r.signedSize}` : "Not complete",
        r.complete ? `Every snapshot in the window, re-evaluated here for ${r.population.identities} identities.` : r.problems.join(" ")),
      h("div", { class: "chips" }, h("button", { class: "btn", type: "button",
        onclick: () => save("flagtrail-blast.json", JSON.stringify(bundle, null, 2)) }, "Download proof")));
  } catch (err) {
    const none = /population is empty/.test(err.message);
    clear(blast, h("h2", {}, "What each identity was served"), none
      ? proofBox("wait", "Flagsmith has no identities in this environment", "There is nobody to re-evaluate: the postmortem still shows every change.")
      : proofBox("bad", "No blast radius", err.message));
  }
}

function summaryStats(r) {
  return [stat("Changes", r.summary.changes, `${r.summary.reported} reported`),
    stat("Changes nobody reported", r.summary.silent, "silent", r.summary.silent > 0),
    stat("Alerts", r.summary.alerts, `${r.summary.critical} critical`)];
}

function drawPostmortem(box, pv, bundle, p) {
  if (!pv.ok) return clear(box, h("h2", {}, "Postmortem timeline"), proofBox("bad", "The postmortem does not check out", pv.message));
  const r = pv.result;
  const lines = [
    ...r.changes.map((c) => { const t = changeText(c); return { at: c.at, seq: c.seq, dot: c.verdict === "reported" ? "" : "bad",
      what: `${t.name}: ${t.text}`, how: c.verdict === "reported" ? `Reported (entries ${c.reported_by.join(", ")})` : `${c.verdict}: nobody reported this`,
      change: c }; }),
    ...r.reports.map((x) => ({ at: x.at, seq: x.seq, dot: "", what: String(x.log ?? `${x.feature ?? ""} ${x.event ?? ""}`).trim(),
      how: `by ${value(x.actor)}` })),
    ...r.alerts.map((a) => ({ at: a.at, seq: a.seq, dot: "info", what: `Alert: ${value(a.title)}`, how: value(a.detail) })),
  ].sort((a, b) => a.seq - b.seq);
  const md = [`# Postmortem: ${value(r.environment.project)} / ${value(r.environment.name)}`, "",
    `Window ${r.window.from} to ${r.window.to ?? "the end of the log"}, proven against the signed log of ${r.signedSize}.`, "",
    ...lines.map((l) => `- ${clock(l.at, true)} UTC (#${l.seq}) ${l.what}. ${l.how}.`)].join("\n");
  clear(box,
    h("div", { class: "head" }, h("h2", {}, "Postmortem timeline"), pill(r.complete ? "ok" : "warn", r.complete ? "Every line proven" : "Incomplete")),
    lines.length ? h("ol", { class: "timeline" }, lines.slice(-40).map((l) => h("li", {},
      h("span", { class: "t" }, clock(l.at)), h("i", { class: l.dot }),
      h("span", {}, h("b", {}, l.what), h("span", {}, l.how),
        l.change && l.change.verdict !== "reported" ? explainForm(l.change, p) : null,
        ...(l.change?.explanations ?? []).map((x) => h("span", { class: "pill explained" },
          `Explained by ${x.by ?? "someone"}${x.by_verified ? " (verified)" : " (unverified)"}: ${x.text}`)))))) : empty("Nothing happened in this window."),
    r.complete ? null : proofBox("bad", "Not complete", r.problems.join(" ")),
    h("div", { class: "chips" },
      h("button", { class: "btn primary", type: "button", onclick: () => save("postmortem.md", md, "text/markdown") }, "Download postmortem"),
      h("button", { class: "btn", type: "button", onclick: () => save("flagtrail-postmortem.json", JSON.stringify(bundle, null, 2)) }, "Download proof")));
}

function explainForm(change, p) {
  if (api.REPLAY) return null;
  const by = h("input", { type: "text", placeholder: "Your name", "aria-label": "Your name" });
  const text = h("input", { type: "text", placeholder: "What happened", "aria-label": "What happened" });
  const out = h("span", { class: "note" });
  const form = h("form", { class: "row", onsubmit: async (e) => {
    e.preventDefault();
    try {
      await api.post("/api/explanations", { about: change.seq, text: text.value.trim(), by: by.value.trim(),
        paths: [Array.isArray(change.path) ? change.path.join(".") : String(change.path)] });
      location.reload();
    } catch (err) { out.textContent = err.message; }
  } }, by, text, h("button", { class: "btn small", type: "submit" }, "Explain"), out);
  return h("details", {}, h("summary", {}, "Explain this change"), h("p", { class: "note" },
    "Signed into the log as unverified: it never turns a silent change into a reported one."), form);
}
