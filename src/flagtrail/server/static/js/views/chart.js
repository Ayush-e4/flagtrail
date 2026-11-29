// The blast-radius chart: one column per period the flag served the same thing, stacked by outcome.
// Columns are equal width: periods range from seconds to days, and the short one is the story.
import { h, s, clock, value, duration } from "../ui.js";

const SHADES = ["#B42318", "#1849A9", "#0E6A7E", "#B54708", "#5F6B7A", "#6941C6"];

export function outcomeKey(o) { return JSON.stringify([o.enabled, o.value]); }
export function outcomeLabel(o) { return o.enabled === false ? "off" : value(o.value ?? "on"); }

/** Colours by outcome: the one most identities only got briefly is red; the usual one is blue. */
export function palette(outcomes) {
  const order = [...outcomes].sort((a, b) => a.identity_us / Math.max(a.identities, 1) - b.identity_us / Math.max(b.identities, 1));
  return new Map(order.map((o, i) => [outcomeKey(o), SHADES[i % SHADES.length]]));
}

export function blastChart(result) {
  const periods = result.periods.slice(-12);
  const colors = palette(result.outcomes);
  const total = Math.max(1, ...periods.map((p) => p.served.reduce((n, c) => n + c.identities, 0) + p.unevaluated));
  const W = 760, H = 250, left = 44, bottom = 52, top = 10;
  const col = (W - left) / Math.max(periods.length, 1);
  const y = (n) => top + (H - top - bottom) * (1 - n / total);
  const g = s("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": `Who was served what, in ${periods.length} periods: ${result.outcomes.map((o) => `${o.identities} got ${outcomeLabel(o)}`).join(", ")}` });
  for (const n of [0, Math.round(total / 2), total]) {
    g.append(s("line", { x1: left, x2: W, y1: y(n), y2: y(n), stroke: "#EEF0F3" }), s("text", { x: 0, y: y(n) + 4 }, String(n)));
  }
  periods.forEach((p, i) => {
    let base = 0;
    const x = left + i * col + 6;
    for (const c of p.served) {
      const top0 = y(base + c.identities);
      g.append(s("rect", { x, y: top0, width: Math.max(col - 12, 2), height: Math.max(y(base) - top0, 0), rx: 3,
        fill: colors.get(outcomeKey(c)) ?? "#98A2B3" }, s("title", {}, `${c.identities} served ${outcomeLabel(c)}`)));
      base += c.identities;
    }
    g.append(s("text", { x, y: H - 30 }, clock(p.from)), s("text", { x, y: H - 14 }, duration(p.us)));
  });
  return g;
}

export function legend(result) {
  const colors = palette(result.outcomes);
  return h("div", { class: "legend" }, result.outcomes.map((o) => h("span", {},
    s("svg", { width: 18, height: 4, "aria-hidden": "true" }, s("rect", { width: 18, height: 4, rx: 2, fill: colors.get(outcomeKey(o)) })),
    `${outcomeLabel(o)}: ${o.identities.toLocaleString("en-US")} ${o.identities === 1 ? "identity" : "identities"}`)));
}
