/**
 * "Explain this change": under a change nobody reported, say what happened. Loaded
 * before content.js, which calls flagtrailExplain(change, tools) for each history item.
 *
 * The explanation is signed into the trail as a new entry. The change stays silent;
 * it gains who explained it and why. Flagsmith's dashboard session (the `t` cookie)
 * goes to flagtrail, which asks Flagsmith who it belongs to, so the name is verified.
 */
globalThis.flagtrailExplain = (c, { el, ask, key, done }) => {
  const words = (c.explanations ?? []).map((x) =>
    `Explained by ${x.by}${x.by_verified ? " (verified by Flagsmith)" : " (stated)"}: ${x.text}`);
  const box = el("div", "flagtrail-explain");
  for (const w of words) box.append(el("div", "flagtrail-explained", w));
  if (c.verdict !== "silent" && c.verdict !== "unexplained") return words.length ? box : null;
  const open = el("button", "flagtrail-link", words.length ? "Add another explanation" : "Explain this change");
  open.type = "button";
  box.append(open);
  open.addEventListener("click", () => {
    open.remove();
    const text = el("textarea", "flagtrail-textarea");
    text.placeholder = "What happened, and why? e.g. Fixed checkout in SQL during the outage, ticket OPS-12";
    text.maxLength = 2000;
    const send = el("button", "flagtrail-button", "Sign explanation");
    send.type = "button";
    const note = el("div", "flagtrail-line", "Signed into the trail with your Flagsmith login. It stays a silent change.");
    send.addEventListener("click", async () => {
      if (!text.value.trim()) return text.focus();
      send.disabled = true;
      send.textContent = "Signing…";
      const session = document.cookie.split("; ").find((p) => p.startsWith("t="))?.slice(2) ?? "";
      const r = await ask({ type: "explain", key: key(), about: c.seq, text: text.value,
        paths: [c.path.join(".")], session: decodeURIComponent(session) });
      if (r.state === "explained") { // shown once the next checkpoint seals it, in seconds
        note.textContent = `✓ Signed as entry #${r.seq}${r.by_verified ? ` by ${r.by}` : ""}. Checking the proof…`;
        send.remove();
        text.disabled = true;
        return setTimeout(done, 4000);
      }
      send.disabled = false;
      send.textContent = "Sign explanation";
      note.textContent = `Could not sign it: ${r.error ?? r.state}`;
      note.className = "flagtrail-line flagtrail-bad-text";
    });
    box.append(text, send, note);
    text.focus();
  });
  return box;
};
