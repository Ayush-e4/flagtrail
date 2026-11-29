// Experiments: was each one pre-registered and run as planned? Checked here, CLEAN or NOT CLEAN.
import * as api from "../api.js";
import { verifyInclusionBundle, verifyExperiment } from "../../vendor/flagtrail.js";
import { h, clear, card, pill, empty, clock, value, proofBox, verified, save } from "../ui.js";

export async function render(ctx, root) {
  const now = api.now();
  const { keys, opts } = api.trust();
  const found = [];
  for (const env of ctx.envs.filter((e) => e.since)) {
    try {
      const at = await api.get(`/api/at${api.query({ environment: env.id, time: now })}`);
      const v = verified(() => verifyInclusionBundle(at.proof, keys, opts));
      const xs = v.ok ? v.result.entry.data?.state?.experiments ?? {} : {};
      for (const [id, x] of Object.entries(xs)) found.push({ env, id, x });
    } catch { /* an environment with no snapshot yet has no experiments either */ }
  }
  if (!found.length) {
    root.append(card(null, empty("No Flagsmith experiments in the environments flagtrail watches.")));
    return;
  }
  for (const f of found) {
    const box = h("div", {}, proofBox("wait", "Checking the whole run in this browser…"));
    const x = f.x;
    root.append(h("section", { class: "card" },
      h("div", { class: "head" }, h("h2", {}, value(x.name)), pill(x.status === "running" ? "reported" : "", String(x.status ?? ""))),
      h("p", {}, String(x.hypothesis ?? "")),
      h("dl", { class: "kv" },
        h("dt", {}, "Environment"), h("dd", {}, `${f.env.project} / ${f.env.name}`),
        h("dt", {}, "Flag"), h("dd", { class: "mono" }, String(x.flag ?? "")),
        h("dt", {}, "Metrics"), h("dd", {}, Object.values(x.metrics ?? {}).map((m) => `${m.name} (${m.expected_direction ?? m.direction ?? ""})`).join(", ") || "none"),
        h("dt", {}, "Registered"), h("dd", { class: "mono" }, `${clock(x.created_at, true)} UTC`),
        h("dt", {}, "Started"), h("dd", { class: "mono" }, x.started_at ? `${clock(x.started_at, true)} UTC` : "not yet")),
      box));
    check(f, box);
  }
}

async function check(f, box) {
  try {
    const bundle = await api.get(`/api/experiments/proof${api.query({ environment: f.env.id, experiment: f.id })}`);
    const { keys, opts } = api.trust();
    const v = verified(() => verifyExperiment(bundle, keys, { ...opts, expect: { experiment: f.id, environment: String(f.env.id) } }));
    if (!v.ok) return clear(box, proofBox("bad", "This proof does not check out", v.message));
    const r = v.result;
    const split = (s) => describeSplit(s, f.id);
    clear(box,
      r.clean ? h("div", { class: "banner ok" }, h("div", {}, h("b", {}, "CLEAN"),
        h("span", {}, "Registered before it started, and nothing that decides who sees what changed while it ran.")))
        : h("div", { class: "banner" }, h("div", {}, h("b", {}, "NOT CLEAN"),
          h("span", {}, [...r.deviations, ...r.problems, r.preRegistered ? null : "It wasn’t registered before it started."].filter(Boolean).join(" ")))),
      h("dl", { class: "kv" },
        h("dt", {}, "Pre-registered"), h("dd", {}, r.preRegistered ? `yes, entry #${r.registered.seq}` : "no"),
        h("dt", {}, "Split at start"), h("dd", {}, split(r.servedAtStart)),
        h("dt", {}, "Split now"), h("dd", {}, split(r.served))),
      r.events.length ? h("ol", { class: "timeline" }, r.events.slice(-20).map((e) => h("li", {},
        h("span", { class: "t" }, clock(e.at)), h("i", { class: e.deviation ? "bad" : "" }),
        h("span", {}, h("b", {}, String(e.what ?? e.kind ?? "change")), h("span", {}, e.detail ? String(e.detail) : ""))))) : null,
      h("div", { class: "chips" }, h("button", { class: "btn", type: "button",
        onclick: () => save(`flagtrail-experiment-${f.id}.json`, JSON.stringify(bundle, null, 2)) }, "Download proof")));
  } catch (err) {
    clear(box, proofBox("bad", "No proof", err.message));
  }
}

/** "1290 control, 1490 for 50% · 100% of identities enrolled · 2 placed by hand" from the served flag and rollout. */
function describeSplit(served, id) {
  if (!served) return "none";
  const flag = served.flag ?? {};
  const over = flag.segment_overrides?.[`experiment-${id}-rollout`] ?? flag;
  const variants = (over.variants ?? []).map((x) => `${value(x.value)} for ${x.weight}%`);
  const control = 100 - (over.variants ?? []).reduce((n, x) => n + Number(x.weight || 0), 0);
  const parts = [`${value(over.value ?? flag.value)} for ${control}%`, ...variants];
  const enrolled = /PERCENTAGE_SPLIT[^}]*?"value":"?([\d.]+)/.exec(served.rollout ?? "");
  return [parts.join(", "), enrolled ? `${Number(enrolled[1])}% of identities enrolled` : null,
    served.hand_placed ? `${served.hand_placed} placed by hand` : null].filter(Boolean).join(" · ");
}
