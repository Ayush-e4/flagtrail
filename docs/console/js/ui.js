// Small DOM helpers. Everything from the trail is untrusted text: it only ever becomes a text node,
// never markup, and the page's CSP forbids inline script and style anyway.

const SVG = "http://www.w3.org/2000/svg";
/** Works served by flagtrail (/static/) and from a replay folder alike. */
export const ICON = new URL("../icon.svg", import.meta.url).href;

/** h("button", { class: "btn", onclick: fn }, "Label", child...) */
export function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  return fill(el, attrs, children);
}

export function s(tag, attrs = {}, ...children) {
  return fill(document.createElementNS(SVG, tag), attrs, children);
}

function fill(el, attrs, children) {
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "style") throw new Error("inline styles are blocked by the CSP: use a class");
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el, ...children) {
  el.replaceChildren();
  for (const c of children.flat(Infinity)) if (c) el.append(c);
  return el;
}

export const pill = (cls, text) => h("span", { class: `pill ${cls}` }, text);
export const empty = (text) => h("div", { class: "empty" }, text);

export function check(path = "M3 7.5l2.5 2.5L11 4.5") {
  return s("svg", { width: 14, height: 14, viewBox: "0 0 14 14", "aria-hidden": "true" },
    s("path", { d: path, stroke: "currentColor", "stroke-width": 2, fill: "none", "stroke-linecap": "round", "stroke-linejoin": "round" }));
}

/** "2026-11-28T22:00:44.407291Z" -> "22:00:44" (UTC), or the date too when it isn't today. */
export function clock(iso, withDate = false) {
  if (!iso) return "";
  const [date, rest] = String(iso).split("T");
  const t = (rest ?? "").slice(0, 8);
  return withDate ? `${date} ${t}` : t;
}

export function ago(iso, now = Date.now()) {
  const sec = Math.max(0, Math.round((now - Date.parse(iso)) / 1000));
  if (sec < 60) return `${sec} s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)} h ago`;
  return `${Math.round(sec / 86400)} d ago`;
}

export function value(v) {
  if (v === null || v === undefined) return "none";
  if (typeof v === "number") return v.toLocaleString("en-US");
  if (typeof v === "boolean") return v ? "on" : "off";
  if (typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v) && v.length < 16) return Number(v).toLocaleString("en-US");
  const text = typeof v === "string" ? v : JSON.stringify(v);
  return text.length > 80 ? `${text.slice(0, 77)}…` : text;
}

export function duration(us) {
  const sec = us / 1e6;
  if (sec < 120) return `${Math.round(sec)} s`;
  if (sec < 7200) return `${Math.round(sec / 60)} min`;
  return `${(sec / 3600).toFixed(1)} h`;
}

/** Download text the browser already holds; nothing is sent anywhere. */
export function save(name, text, type = "application/json") {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function proofBox(state, title, detail) {
  return h("div", { class: `proof ${state}`, role: "status" }, h("b", {}, title), detail ? h("span", {}, detail) : null);
}

/** Run a verification and turn a thrown ProofError into a red box rather than a broken page. */
export function verified(fn) {
  try {
    return { ok: true, result: fn() };
  } catch (err) {
    return { ok: false, error: err, message: `${err.code ? `${err.code}: ` : ""}${err.message ?? err}` };
  }
}

export function card(title, ...children) {
  return h("section", { class: "card" }, title ? h("div", { class: "head" }, h("h2", {}, title)) : null, ...children);
}

export function stat(label, big, small, bad = false) {
  return h("div", { class: "stat" }, h("span", {}, label), h("b", { class: bad ? "bad" : null }, big), small ? h("small", {}, small) : null);
}

export function iso(local) {
  // <input type="datetime-local"> gives "2026-11-28T22:00" in no zone: the Console works in UTC throughout.
  if (!local) return null;
  return `${local.length === 16 ? `${local}:00` : local}Z`;
}

export const toLocalInput = (isoTime) => String(isoTime ?? "").slice(0, 19);
