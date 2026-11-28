/**
 * Draws flagtrail into Flagsmith's own dashboard: a banner over the features list,
 * a badge on every flag row, and a proven history in the flag's edit panel.
 *
 * It never fetches or verifies anything itself: the background worker does, with
 * the key you pinned. Every string from the trail (flag names, actors, values) is
 * set as text, never as HTML. Anchors are Flagsmith's own test ids
 * (data-test="features-page", "feature-item-N"), which its UI tests rely on.
 */
(() => {
  const ROUTE = /^\/project\/\d+\/environment\/([^/]+)\/features\/?$/;
  const REFRESH_MS = 20_000;
  let key = null;
  let data = null;
  let loadedAt = 0;
  let loading = false;

  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  };
  const ask = (msg) => chrome.runtime.sendMessage(msg).catch((e) => ({ state: "error", error: String(e) }));
  const when = (iso) => new Date(iso).toLocaleString();
  const show = (v) => {
    if (!v || typeof v !== "object") return JSON.stringify(v);
    const { enabled, value, ...rest } = v;
    const parts = [enabled === true ? "ON" : enabled === false ? "OFF" : null];
    if (value !== null && value !== undefined) parts.push(`value ${JSON.stringify(value)}`);
    const extra = Object.keys(rest).filter((k) => k !== "type");
    if (extra.length) parts.push(`+ ${extra.join(", ")}`);
    return parts.filter(Boolean).join(" · ");
  };

  function clear() {
    document.querySelectorAll(".flagtrail-ui").forEach((n) => n.remove());
    document.querySelectorAll("[data-flagtrail-row]").forEach((n) => n.removeAttribute("data-flagtrail-row"));
  }

  async function load() {
    if (loading) return;
    loading = true;
    try {
      data = await ask({ type: "overview", key });
      loadedAt = Date.now();
    } finally {
      loading = false;
    }
    render();
  }

  function renderBanner(page) {
    let box = page.querySelector(":scope > .flagtrail-banner");
    if (!data || ["unconfigured", "elsewhere"].includes(data.state)) return box?.remove();
    const model = data.state === "verified" ? data.banner
      : data.state === "unknown" ? { tone: "warn", headline: "flagtrail does not record this environment", lines: [] }
      : data.state === "waiting" ? { tone: "warn", headline: "flagtrail has not snapshotted this environment yet", lines: [] }
      : { tone: "bad", headline: "🚨 flagtrail could not verify this environment's history", lines: [data.error ?? ""] };
    const sig = JSON.stringify(model);
    if (box?.dataset.sig === sig) return;
    box?.remove();
    box = el("div", `flagtrail-ui flagtrail-banner flagtrail-${model.tone}`);
    box.dataset.sig = sig;
    box.setAttribute("role", model.tone === "bad" ? "alert" : "status");
    const head = el("div", "flagtrail-headline");
    head.append(el("span", "flagtrail-logo", "flagtrail"), el("span", "", model.headline));
    box.append(head);
    for (const line of model.lines) box.append(el("div", "flagtrail-line", line));
    page.prepend(box);
  }

  function rowName(row) {
    const span = row.querySelector(".font-weight-medium span");
    return span ? span.textContent.trim() : null;
  }

  function renderBadges() {
    for (const row of document.querySelectorAll('[data-test^="feature-item-"]')) {
      const name = rowName(row);
      const anchor = row.querySelector(".font-weight-medium");
      if (!name || !anchor) continue;
      const b = data?.state === "verified" ? data.badges[name] ?? data.fallback : null;
      let pill = row.querySelector(".flagtrail-badge");
      if (!b) { pill?.remove(); continue; }
      const sig = `${name}|${b.text}`;
      if (pill?.dataset.sig === sig) continue;
      pill?.remove();
      pill = el("span", `flagtrail-ui flagtrail-badge flagtrail-${b.tone}`, b.text);
      pill.title = b.title;
      pill.dataset.sig = sig;
      pill.dataset.flag = name;
      row.setAttribute("data-flagtrail-row", b.tone);
      anchor.after(pill);
    }
  }

  function historyItem(c) {
    const li = el("li", `flagtrail-${c.verdict === "reported" ? "ok" : c.verdict === "unexplained" ? "warn" : "bad"}`);
    const who = c.who.length ? c.who.join(", ") : c.verdict === "silent" ? "nobody (no webhook, no audit log)" : "unknown";
    li.append(el("span", "flagtrail-when", when(c.at)), el("code", "", c.line),
      el("span", "flagtrail-who", `${c.verdict} · ${who} · entry #${c.seq}`));
    const form = globalThis.flagtrailExplain?.(c, { el, ask, key: () => key, done: () => { loadedAt = 0; load(); } });
    if (form) li.append(form);
    return li;
  }

  async function verifyFull(panel, flag, button) {
    button.disabled = true;
    button.textContent = "Verifying in your browser…";
    const r = await ask({ type: "attest", key, flag });
    const out = panel.querySelector(".flagtrail-attest");
    out.replaceChildren();
    if (r.state !== "verified") {
      out.className = "flagtrail-attest flagtrail-bad";
      out.textContent = `Could not verify: ${r.error ?? r.state}`;
    } else {
      out.className = `flagtrail-attest flagtrail-${r.complete ? "ok" : "warn"}`;
      out.append(el("div", "", r.complete
        ? `✓ Complete since ${when(r.from)}: ${r.timeline.length} signed snapshot(s) checked; nothing about this flag could have been left out.`
        : `⚠ Incomplete: ${r.problems.join("; ")}`));
      const states = el("ol", "flagtrail-timeline");
      for (const p of r.timeline.slice(-8).reverse()) {
        states.append(el("li", "", `${when(p.at)} — ${p.disclosed ? show(p.state) : "not present"} (entry #${p.seq})`));
      }
      const save = el("button", "flagtrail-button", "Download proof");
      save.addEventListener("click", () => {
        const a = el("a");
        a.href = URL.createObjectURL(new Blob([r.proof], { type: "application/json" }));
        a.download = `flagtrail-attestation-${flag}.json`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      });
      out.append(states, save, el("div", "flagtrail-line", "Anyone can re-check it offline: npx flagtrail-verify attestation <file> --key <key>"));
    }
    button.disabled = false;
    button.textContent = "Verify full history again";
  }

  function renderPanel() {
    const modal = document.querySelector(".create-feature-modal");
    const header = modal?.querySelector(".modal-header");
    const old = modal?.querySelector(".flagtrail-panel");
    if (!header || data?.state !== "verified") return old?.remove();
    const flag = header.textContent.replace(/^\s*Edit Feature:\s*/, "").trim();
    if (!flag || old?.dataset.flag === flag && old.dataset.at === String(loadedAt)) return;
    old?.remove();
    const panel = el("div", "flagtrail-ui flagtrail-panel");
    panel.dataset.flag = flag;
    panel.dataset.at = String(loadedAt);
    const b = data.badges[flag] ?? data.fallback;
    const top = el("div", "flagtrail-headline");
    top.append(el("span", "flagtrail-logo", "flagtrail"), el("span", `flagtrail-badge flagtrail-${b.tone}`, b.text));
    panel.append(top, el("div", "flagtrail-line", `Proven history since ${when(data.from)}, verified in this browser:`));
    const list = el("ul", "flagtrail-history");
    for (const c of data.history[flag] ?? []) list.append(historyItem(c));
    if (!list.children.length) list.append(el("li", "flagtrail-ok", "No change in this window."));
    const button = el("button", "flagtrail-button", "Verify full history (30 days)");
    button.addEventListener("click", () => verifyFull(panel, flag, button));
    panel.append(list, button, el("div", "flagtrail-attest"));
    header.after(panel);
  }

  function render() {
    const page = document.querySelector('[data-test="features-page"]');
    if (page) renderBanner(page);
    renderBadges();
    renderPanel();
  }

  function tick() {
    const m = ROUTE.exec(location.pathname);
    const now = m ? decodeURIComponent(m[1]) : null;
    if (now !== key) {
      key = now;
      data = null;
      clear();
      if (key) load();
      return;
    }
    if (key && !loading && Date.now() - loadedAt > REFRESH_MS) load();
  }

  let queued = false;
  new MutationObserver(() => {
    if (queued || !key) return;
    queued = true;
    requestAnimationFrame(() => { queued = false; render(); });
  }).observe(document.body, { childList: true, subtree: true });
  setInterval(tick, 1000);
  tick();
})();
