// Integrity: the latest signed checkpoint, who else holds the history, and (in the demo) a lab
// where you attack a copy of the log the way someone with database access would.
import * as api from "../api.js";
import { h, clear, pill, proofBox, check } from "../ui.js";

export async function render(ctx, root) {
  const st = await api.get("/api/status");
  const seen = ctx.seen ?? await api.witness();
  const rep = st.verified ?? {};
  const note = st.latest_checkpoint ?? "";
  const copy = h("button", { class: "btn small", type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(note); copy.textContent = "Copied"; } catch { copy.textContent = "Select and copy it"; }
  } }, "Copy for a witness");
  const lab = h("section", { class: "card", "aria-label": "Try to cheat" });
  root.append(h("div", { class: "cols" },
    h("div", { class: "wide" },
      h("section", { class: "card" },
        h("div", { class: "head" }, h("h2", {}, "Latest signed checkpoint"), copy),
        h("pre", { class: "code" }, note.trim() || "not sealed yet"),
        h("dl", { class: "kv" },
          h("dt", {}, "Entries"), h("dd", {}, Number(st.size).toLocaleString("en-US")),
          h("dt", {}, "Signed by"), h("dd", { class: "mono" }, (st.verifier_keys ?? []).map((k) => k.split("+").slice(0, 2).join("+")).join(", ")),
          h("dt", {}, "Root"), h("dd", { class: "mono" }, st.root ?? ""))),
      h("section", { class: "card" },
        h("div", { class: "head" }, h("h2", {}, "Who else holds the history")),
        h("p", {}, "Rewriting the log means fooling every one of these at once."),
        holder("This browser", seen.ok ? `Accepted checkpoint ${seen.size}: it only moves forward from here.` : seen.message, seen.ok),
        (st.anchors ?? []).map((a) => holder(a.name, a.error ? a.error : "A copy of every checkpoint outside the database.", !a.error)),
        holder("flagtrail’s own audit", rep.ok ? `${rep.checkpoints_checked} checkpoints re-checked against ${(rep.sources ?? []).join(", ")}.`
          : (rep.findings ?? []).map((f) => `${f.code}: ${f.message}`).join(" ") || "not run yet", Boolean(rep.ok)),
        h("p", { class: "note" }, "Publish checkpoints too, so anyone can monitor the log: see docs/transparency.md."))),
    h("div", { class: "narrow" }, lab)));
  await drawLab(lab);
}

function holder(name, what, ok) {
  return h("div", { class: "attack" }, h("span", {}, h("b", {}, name), h("div", { class: "note" }, what)),
    pill(ok ? "ok" : "silent", ok ? "Matches" : "Problem"));
}

async function drawLab(lab) {
  const head = h("div", { class: "head" }, h("h2", {}, "Try to cheat"), pill("warn", "Demo only"));
  let list;
  try { list = await api.get("/api/attacks"); } catch (err) { return clear(lab, head, proofBox("bad", "Unavailable", err.message)); }
  if (!list.enabled) {
    return clear(lab, head, h("p", {}, "Off outside demo mode. In the demo, each button attacks a copy of the log the way someone ",
      "with database access would, then checks it again."));
  }
  const out = h("div", { role: "status" });
  const buttons = [];
  const rows = list.attacks.map((a) => {
    const b = h("button", { class: "btn small", type: "button", onclick: () => run(a, b) }, "Try it");
    buttons.push(b);
    return h("div", { class: "attack" }, h("span", {}, a.title), b);
  });
  async function run(a, b) {
    buttons.forEach((x) => { x.disabled = true; });
    b.textContent = "Attacking…";
    try {
      const r = await api.post(`/api/attacks/${encodeURIComponent(a.id)}`);
      const f = r.report?.findings ?? [];
      clear(out, r.detected
        ? h("div", { class: "proof bad" }, h("b", {}, `Caught: ${[...new Set(f.map((x) => x.code))].join(", ")}`),
          h("span", {}, `${r.action}.`), ...f.slice(0, 3).map((x) => h("span", {}, x.message)))
        : proofBox("bad", "Not detected", "Report this: flagtrail should catch every attack in this list."));
    } catch (err) {
      clear(out, proofBox("bad", "The attack could not run", err.message));
    } finally {
      buttons.forEach((x) => { x.disabled = false; });
      b.textContent = "Try it";
    }
  }
  clear(lab, head,
    h("p", {}, "Each one attacks a copy of this demo’s log the way someone with database access would. Then the copy is checked again. The real log is untouched."),
    h("div", {}, rows), out,
    api.REPLAY ? h("p", { class: "note" }, "Replay: these are the results the demo gave. Run it to attack the log live.") : null,
    h("p", { class: "note" }, check(), " The checks are the same ones ", h("code", {}, "flagtrail verify"), " runs."));
}
