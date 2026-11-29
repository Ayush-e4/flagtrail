// Change-management evidence for an auditor (SOC 2 CC8.1, ISO 27001 A.8.32), checked here first.
import * as api from "../api.js";
import { verifyCompliance, describeCompliance } from "../../vendor/flagtrail.js";
import { h, clear, card, stat, pill, empty, clock, proofBox, verified, save, iso, toLocalInput } from "../ui.js";

const STATUS = { passed: ["ok", "Passed"], exceptions: ["silent", "Exceptions"], not_assessed: ["", "Not assessed"] };

export async function render(ctx, root, params) {
  const envId = params.environment ?? String(ctx.envs[0]?.id ?? "");
  const env = ctx.envs.find((e) => String(e.id) === envId);
  const from0 = params.from ?? env?.since ?? new Date(Date.parse(api.now()) - 86400_000).toISOString();
  const select = h("select", { "aria-label": "Environment" },
    ctx.envs.map((e) => h("option", { value: e.id, selected: String(e.id) === envId }, `${e.project} / ${e.name}`)));
  const from = h("input", { type: "datetime-local", step: 1, value: toLocalInput(from0) });
  const to = h("input", { type: "datetime-local", step: 1, value: toLocalInput(params.to ?? "") });
  const form = h("form", { class: "row", onsubmit: (e) => { e.preventDefault();
    ctx.go("compliance", { environment: select.value, from: iso(from.value), to: iso(to.value) }); } },
  h("label", { class: "field" }, "Environment", select), h("label", { class: "field" }, "From (UTC)", from),
  h("label", { class: "field" }, "To (UTC, empty: now)", to), h("button", { class: "btn primary", type: "submit" }, "Make report"));
  const body = h("div", { class: "page-part" }, h("p", { class: "note" }, "Building and checking the report…"));
  root.append(h("section", { class: "card" }, form), body);
  if (!env?.since) return clear(body, card(null, empty("flagtrail hasn’t seen this environment yet.")));

  const q = { environment: envId, from: params.from ?? env.since, to: params.to ?? null };
  try {
    const bundle = await api.get(`/api/compliance${api.query(q)}`);
    const { keys, opts } = api.trust();
    const v = verified(() => verifyCompliance(bundle, keys, { ...opts, expect: q }));
    if (!v.ok) return clear(body, proofBox("bad", "This report does not check out", v.message));
    const r = v.result, s = r.summary;
    clear(body,
      h("div", { class: "stats" },
        stat("Changes", s.changes, `${s.by_attribution.person} by people, ${s.by_attribution.api_key} by API keys, ${s.by_attribution.unknown} unknown`),
        stat("Exceptions", s.exceptions, "changes that went around the process", s.exceptions > 0),
        stat("Controls passed", `${s.controls_passed} of ${s.controls_assessed}`, "assessed from the trail"),
        stat("People", s.people.length, s.people.join(", ") || "none")),
      h("div", { class: "cols" },
        h("div", { class: "wide" },
          card("Controls", h("div", { class: "scroll" }, h("table", { class: "t" },
            h("thead", {}, h("tr", {}, ["Control", "Clauses", "Result"].map((t) => h("th", {}, t)))),
            h("tbody", {}, r.controls.map((c) => h("tr", {}, h("td", {}, h("b", {}, c.title), c.detail ? h("div", { class: "note" }, c.detail) : null),
              h("td", { class: "mono" }, c.clauses.join(", ")),
              h("td", {}, pill(STATUS[c.status][0], `${STATUS[c.status][1]}${c.exceptions ? ` (${c.exceptions})` : ""}`)))))))),
          card("Exceptions", r.exceptions.length ? h("ol", { class: "timeline" }, r.exceptions.map((x) => h("li", {},
            h("span", { class: "t" }, clock(x.at)), h("i", { class: "bad" }),
            h("span", {}, h("b", {}, `${x.kind}${x.flag ? `: ${x.flag}` : ""}`), h("span", {}, x.detail),
              ...(x.explained_by ?? []).map((e) => h("span", { class: "pill explained" },
                `explained afterwards by ${e.by}${e.by_verified ? " (verified)" : " (unverified)"}`))))))
            : empty("Every change went through the process."))),
        h("div", { class: "narrow" }, card("The report",
          h("p", {}, `${r.parts} ${r.parts === 1 ? "part" : "parts"}, ${r.entriesChecked.toLocaleString("en-US")} entries checked here against the signed log of ${r.signedSize}.`),
          r.gaps.length ? proofBox("bad", `${r.gaps.length} monitoring gaps`, "flagtrail wasn’t sealing for part of the period.") : null,
          proofBox(r.complete ? "ok" : "bad", r.complete ? "Proven and complete" : "Incomplete", r.complete
            ? "Nothing about this environment in the period could have been left out." : r.problems.join(" ")),
          h("div", { class: "chips" },
            h("button", { class: "btn primary", type: "button", onclick: () => save("change-management.md", describeCompliance(r).join("\n"), "text/markdown") }, "Download report"),
            h("button", { class: "btn", type: "button", onclick: () => save("flagtrail-compliance.json", JSON.stringify(bundle, null, 2)) }, "Download evidence"))))));
  } catch (err) {
    clear(body, proofBox("bad", "No report", err.message));
  }
}
