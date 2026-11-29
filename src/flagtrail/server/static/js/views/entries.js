// What one trail entry means, in words. Shared by the log, flag history and incidents.
import { value } from "../ui.js";

const CODES = {
  SILENT_CHANGE: "Silent change", HIDDEN_WRITE: "Hidden write", UNCORROBORATED_CHANGE: "Unconfirmed report",
};

export function envName(ctx, data) {
  if (data?.project && data?.environment) return `${data.project} / ${data.environment}`;
  const env = ctx.envs.find((e) => String(e.id) === String(data?.environment_id));
  return env ? `${env.project} / ${env.name}` : null;
}

/** "flags.daily_transfer_limit.value" -> "daily_transfer_limit" */
const segments = (path) => (Array.isArray(path) ? path.map(String) : String(path ?? "").split("."));

export function flagOf(path) {
  const parts = segments(path);
  return parts[0] === "flags" && parts[1] ? parts[1] : null;
}

export function changeText(c) {
  const flag = flagOf(c.path);
  const field = segments(c.path).slice(2).join(".");
  const name = flag ? (field && field !== "value" && field !== "enabled" ? `${flag} ${field}` : flag) : segments(c.path).join(".") || "state";
  if (c.op === "added") return { name, text: `added: ${value(c.after)}` };
  if (c.op === "removed") return { name, text: "removed" };
  return { name, text: `${value(c.before)} → ${value(c.after)}` };
}

export function describe(ctx, e) {
  const d = e.data ?? {};
  const env = envName(ctx, d);
  const base = { seq: e.seq, at: e.at, kind: e.kind, env, who: "", detail: "", body: "", flag: null, cls: "", source: "" };
  switch (e.kind) {
    case "flagsmith.flag": {
      const on = d.after?.enabled, was = d.before?.enabled;
      const verb = d.before == null ? "created" : on !== was ? (on ? "turned on" : "turned off") : "changed";
      const detail = d.before && d.after && JSON.stringify(d.before.value) !== JSON.stringify(d.after.value)
        ? `${value(d.before.value)} → ${value(d.after.value)}` : "";
      return { ...base, cls: "reported", source: "Reported", what: `${d.feature} ${verb}`, detail, who: d.actor ?? "",
        flag: d.feature, body: `Flagsmith reported this change${d.source === "webhook" ? ", signed by its webhook" : ""}.` };
    }
    case "flagsmith.audit":
      return { ...base, cls: "", source: "Audit", what: String(d.log ?? "Audit record"), who: d.actor ?? "",
        body: "Flagsmith’s audit log recorded this, read through a read-only database role." };
    case "flagsmith.audit_baseline":
      return { ...base, cls: "", source: "Audit", what: "Audit log baseline", detail: `${d.count} records sealed`,
        body: "Every audit record that existed when flagtrail started, sealed so none can be edited later." };
    case "flagsmith.snapshot": {
      const changes = (d.changes ?? []).filter((c) => c.op !== "baseline");
      if (!changes.length) {
        return { ...base, cls: "served", source: "Served", what: `First look at ${env ?? "an environment"}`,
          detail: "baseline", body: "What this environment served when flagtrail started watching." };
      }
      const first = changeText(changes[0]);
      const more = changes.length > 1 ? ` and ${changes.length - 1} more` : "";
      return { ...base, cls: "served", source: "Served", what: first.name, detail: `${first.text}${more}`,
        who: "environment document", flag: flagOf(changes[0].path), changes,
        body: "What customers were actually served changed. flagtrail reads this itself, every few seconds." };
    }
    case "flagtrail.alert": {
      const flag = flagOf(d.context?.changes?.[0]?.path);
      return { ...base, cls: "alert", source: "Alert", what: CODES[d.code] ?? String(d.code ?? "Alert"),
        detail: String(d.detail ?? ""), who: "flagtrail", flag, body: String(d.detail ?? ""), title: String(d.title ?? ""),
        code: d.code, severity: d.severity, context: d.context ?? {} };
    }
    case "flagtrail.explained":
      return { ...base, cls: "explained", source: "Explained", what: "Late report linked",
        detail: `entries ${(d.explained_by ?? []).join(", ")} explain #${d.snapshot}`,
        body: "A report that arrived after the change was matched to it. That never turns a silent change into a reported one." };
    case "flagtrail.heartbeat":
      return { ...base, cls: "", source: "Sealed", what: "Heartbeat", detail: `log size ${d.size}`,
        body: "A regular signed checkpoint, so a gap in the log can’t go unnoticed." };
    default:
      return { ...base, cls: "", source: e.kind.split(".")[0], what: e.kind, body: "" };
  }
}

/** Unresolved silent changes, grouped by environment: what the red banner is about. */
export function incidents(ctx, alerts) {
  const by = new Map();
  for (const e of alerts) {
    const d = e.data ?? {};
    if (d.code !== "SILENT_CHANGE") continue;
    const env = String(d.environment_id ?? ctx.envs.find((x) => d.title?.includes(`${x.project} / ${x.name}`))?.id ?? "");
    const change = d.context?.changes?.[0];
    const list = by.get(env) ?? [];
    list.push({ seq: e.seq, at: e.at, about: d.about, change, flag: flagOf(change?.path) });
    by.set(env, list);
  }
  return [...by.entries()].map(([env, list]) => ({ env, name: envName(ctx, { environment_id: env }) ?? "an environment",
    list: list.sort((a, b) => a.seq - b.seq) }));
}

/** A window around a set of moments, with a minute either side: what blast radius and postmortems ask about. */
export function around(times, padMs = 60_000) {
  const ms = times.map((t) => Date.parse(t)).filter(Number.isFinite);
  const fmt = (n) => new Date(n).toISOString().replace(/\.\d{3}Z$/, "Z");
  return { from: fmt(Math.min(...ms) - padMs), to: fmt(Math.max(...ms) + padMs) };
}
