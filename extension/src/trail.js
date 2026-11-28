/**
 * What a verified postmortem says about each flag, in the words the dashboard shows.
 *
 * Pure: no chrome.*, no DOM, no network, so it runs under node --test too. The
 * input is a PostmortemResult the background worker already verified with the
 * pinned key; nothing here trusts the server.
 */

export const WINDOW_DAYS = 7;
const RANK = { reported: 0, unexplained: 1, uncorroborated: 2, silent: 3 };

/** The postmortem window: the last WINDOW_DAYS, or since flagtrail first saw the environment. */
export function windowStart(since, now = Date.now(), days = WINDOW_DAYS) {
  const back = new Date(now - days * 86400_000);
  // The trail's times carry microseconds, which Date drops: hand `since` back untouched.
  if (since && Date.parse(since) >= back.getTime()) return since;
  return back.toISOString().replace(/\.\d{3}Z$/, "Z");
}

export function ago(iso, now = Date.now()) {
  const s = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (s < 60) return "just now";
  const units = [["d", 86400], ["h", 3600], ["m", 60]];
  for (const [u, n] of units) if (s >= n) return `${Math.floor(s / n)}${u} ago`;
  return "just now";
}

const text = (v) => (v === null || v === undefined ? "" : typeof v === "string" ? v : JSON.stringify(v));
const clip = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);

export function changeLine(c) {
  const where = c.path.join(".");
  if (c.op === "added") return `${where} added: ${clip(text(c.after), 60)}`;
  if (c.op === "removed") return `${where} removed`;
  return `${where}: ${clip(text(c.before), 40)} → ${clip(text(c.after), 40)}`;
}

/** Who explained a change nobody reported, afterwards: "alice@shop.com" or "bob (stated)". */
export function explainedBy(c) {
  return (c.explanations ?? []).map((x) => (x.by_verified ? x.by : `${x.by} (stated)`));
}

/** Who made a change: the actors of the signed reports that explain it. */
export function actorsOf(change, reports) {
  const bySeq = new Map(reports.map((r) => [r.seq, r]));
  const out = [];
  for (const s of change.reported_by) {
    const a = bySeq.get(s)?.actor;
    if (typeof a === "string" && a && a !== "unknown" && !out.includes(a)) out.push(a);
  }
  return out;
}

/** flag name -> { verdict (the worst), changes (newest first), last, who } */
export function flags(result) {
  const out = new Map();
  for (const c of result.changes) {
    if (!c.flag) continue;
    const f = out.get(c.flag) ?? { verdict: "reported", changes: [] };
    f.changes.push({ ...c, who: actorsOf(c, result.reports), line: changeLine(c) });
    if (RANK[c.verdict] > RANK[f.verdict]) f.verdict = c.verdict;
    out.set(c.flag, f);
  }
  for (const f of out.values()) f.changes.sort((a, b) => b.seq - a.seq);
  return out;
}

/** The badge for one flag row. tone: ok | warn | bad. */
export function badge(f, now = Date.now()) {
  if (!f) return { tone: "ok", text: "✓ proven · no changes", title: "No change to this flag in the verified window." };
  const last = f.changes[0];
  const when = ago(last.at, now);
  const worst = f.changes.find((c) => c.verdict === f.verdict) ?? last;
  if (f.verdict === "silent") {
    const by = f.changes.filter((c) => c.verdict === "silent").every((c) => c.explanations?.length)
      ? explainedBy(worst) : [];
    if (by.length) { // still silent: an explanation adds words, never a verdict
      return { tone: "warn", text: `⚠ silent change ${ago(worst.at, now)} · explained by ${by.join(", ")}`,
        title: `Changed with no webhook or audit log entry: ${worst.line} (entry #${worst.seq}). `
          + `Explained afterwards: ${worst.explanations.map((x) => x.text).join(" / ")}` };
    }
    return { tone: "bad", text: `🚨 silent change ${ago(worst.at, now)}`,
      title: `Changed with no webhook or audit log entry: ${worst.line} (entry #${worst.seq})` };
  }
  if (f.verdict === "uncorroborated") {
    return { tone: "bad", text: `⚠ unconfirmed change ${ago(worst.at, now)}`,
      title: `A signed report says this changed, but Flagsmith's audit log does not: ${worst.line}` };
  }
  if (f.verdict === "unexplained") {
    return { tone: "warn", text: `⚠ unexplained change ${ago(worst.at, now)}`,
      title: `No report explains this yet: ${worst.line} (entry #${worst.seq})` };
  }
  const who = last.who.length ? ` by ${last.who.join(", ")}` : "";
  return { tone: "ok", text: `✓ proven · changed ${when}${who}`,
    title: `${f.changes.length} change(s) in the window, each matched to a signed report. Latest: ${last.line} (entry #${last.seq})` };
}

/** The banner across the top of the features page. */
export function banner(result, witness, now = Date.now()) {
  const s = result.summary;
  const env = `${text(result.environment.project)} / ${text(result.environment.name)}`;
  const bad = s.silent + s.uncorroborated;
  const lines = [];
  if (!witness.ok) {
    return { tone: "bad", headline: `🚨 flagtrail's log failed the witness check: ${witness.code}`,
      lines: [witness.message, "Someone rewrote or rolled back the history this browser saw before."] };
  }
  for (const c of result.changes.filter((x) => x.verdict === "silent" || x.verdict === "uncorroborated").slice(-3)) {
    const by = explainedBy(c);
    lines.push(`${c.verdict === "silent" ? "Silent" : "Unconfirmed"} change ${ago(c.at, now)}: ${changeLine(c)} (entry #${c.seq})`
      + (by.length ? `, explained afterwards by ${by.join(", ")}` : ""));
  }
  for (const p of result.problems.slice(0, 2)) lines.push(`Incomplete proof: ${p}`);
  const tone = bad || s.critical ? "bad" : result.complete && !s.unexplained ? "ok" : "warn";
  const headline = tone === "bad"
    ? `🚨 ${bad || s.critical} change(s) in ${env} nobody reported (${s.critical} critical alert(s))`
    : `✓ flagtrail: ${s.changes} change(s) in ${env} since ${result.window.from.slice(0, 10)}, `
      + `${s.reported} proven against signed reports`;
  const proof = `Verified in this browser: ${result.entriesChecked} entries, signed log of `
    + `${result.signedSize}; witness: ${witness.code === "FIRST_SEEN" ? "first look" : "log only grew"}.`;
  return { tone, headline, lines: [...lines, proof] };
}
