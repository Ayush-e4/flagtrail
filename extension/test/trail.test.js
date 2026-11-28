import assert from "node:assert/strict";
import { test } from "node:test";
import { ago, badge, banner, flags, windowStart } from "../src/trail.js";

const NOW = Date.parse("2026-11-27T12:00:00Z");
const change = (seq, flag, verdict, at, reported_by = []) => ({
  seq, at, op: "changed", path: ["flags", flag, "enabled"], before: false, after: true,
  flag, verdict, reported_by, alerts: [] });
const result = (changes, extra = {}) => ({
  changes, reports: [{ seq: 9, actor: "alice@example.com" }, { seq: 10, actor: "unknown" }],
  summary: { changes: changes.length, reported: changes.filter((c) => c.verdict === "reported").length,
    silent: changes.filter((c) => c.verdict === "silent").length, uncorroborated: 0, unexplained: 0, critical: 0 },
  environment: { id: 2, name: "Production", project: "Shop" }, window: { from: "2026-11-20T12:00:00Z" },
  complete: true, problems: [], entriesChecked: 40, signedSize: 40, ...extra });

test("the window starts at flagtrail's first snapshot, to the microsecond", () => {
  assert.equal(windowStart("2026-11-26T13:09:28.394533Z", NOW), "2026-11-26T13:09:28.394533Z");
  assert.equal(windowStart("2026-01-01T00:00:00Z", NOW), "2026-11-20T12:00:00Z");
  assert.equal(windowStart(null, NOW, 1), "2026-11-26T12:00:00Z");
  assert.equal(ago("2026-11-27T11:55:00Z", NOW), "5m ago");
  assert.equal(ago("2026-11-25T11:00:00Z", NOW), "2d ago");
});

test("a flag's badge is its worst change; reported ones name who", () => {
  const r = result([change(3, "a", "reported", "2026-11-27T09:00:00Z", [9, 10]),
    change(5, "b", "reported", "2026-11-27T10:00:00Z", [9]), change(7, "b", "silent", "2026-11-27T11:50:00Z")]);
  const f = flags(r);
  assert.deepEqual(badge(f.get("a"), NOW), { tone: "ok", text: "✓ proven · changed 3h ago by alice@example.com",
    title: "1 change(s) in the window, each matched to a signed report. Latest: flags.a.enabled: false → true (entry #3)" });
  assert.equal(badge(f.get("b"), NOW).text, "🚨 silent change 10m ago");
  assert.equal(badge(undefined).tone, "ok");
  const b = banner(r, { ok: true, code: "EXTENDED" }, NOW);
  assert.equal(b.tone, "bad");
  assert.match(b.headline, /1 change\(s\) in Shop \/ Production nobody reported/);
  assert.match(b.lines[0], /^Silent change 10m ago: flags\.b\.enabled/);
});

test("a failed witness check outranks everything", () => {
  const b = banner(result([]), { ok: false, code: "HISTORY_REWRITTEN", message: "two logs of size 9" }, NOW);
  assert.equal(b.tone, "bad");
  assert.match(b.headline, /HISTORY_REWRITTEN/);
  const fine = banner(result([]), { ok: true, code: "FIRST_SEEN" }, NOW);
  assert.equal(fine.tone, "ok");
  assert.match(fine.lines.at(-1), /witness: first look/);
  assert.equal(banner(result([], { complete: false, problems: ["x"] }), { ok: true, code: "UNCHANGED" }, NOW).tone, "warn");
});

test("hostile names stay text: nothing here builds HTML", () => {
  const r = result([change(3, "<img src=x onerror=alert(1)>", "silent", "2026-11-27T11:00:00Z")]);
  const [[name, f]] = flags(r);
  assert.equal(name, "<img src=x onerror=alert(1)>");
  assert.match(badge(f, NOW).title, /<img src=x/); // shown via textContent/title by content.js
});

test("the content script never writes HTML", async () => {
  const { readFile } = await import("node:fs/promises");
  for (const f of ["content.js", "options.js"]) {
    const src = await readFile(new URL(`../src/${f}`, import.meta.url), "utf8");
    assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(/, f);
  }
});

test("an explained silent change turns amber and names who, but stays silent", () => {
  const silent = { ...change(7, "b", "silent", "2026-11-27T11:50:00Z"),
    explanations: [{ seq: 9, at: "2026-11-27T11:55:00Z", by: "ops@example.com", by_verified: true, text: "Outage fix, OPS-12" }] };
  const f = flags(result([silent]));
  const b = badge(f.get("b"), NOW);
  assert.equal(b.tone, "warn");
  assert.equal(b.text, "⚠ silent change 10m ago · explained by ops@example.com");
  assert.match(b.title, /Explained afterwards: Outage fix, OPS-12/);
  assert.equal(f.get("b").verdict, "silent");
  const stated = { ...silent, explanations: [{ ...silent.explanations[0], by: "bob", by_verified: false }] };
  assert.match(badge(flags(result([stated])).get("b"), NOW).text, /explained by bob \(stated\)$/);
  const half = flags(result([silent, change(8, "b", "silent", "2026-11-27T11:52:00Z")]));
  assert.equal(badge(half.get("b"), NOW).tone, "bad"); // one silent change still unexplained
  assert.match(banner(result([silent]), { ok: true, code: "GREW" }, NOW).lines[0], /explained afterwards by ops@example\.com$/);
});
