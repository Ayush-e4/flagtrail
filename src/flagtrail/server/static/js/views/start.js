// Before the Console: the API token, then the key this browser will hold flagtrail to.
import * as api from "../api.js";
import { h, ICON } from "../ui.js";

const mark = () => h("div", { class: "mark" }, h("img", { src: ICON, alt: "", width: 26, height: 26 }), "flagtrail Console");

export function signIn(done, problem = null) {
  const input = h("input", { type: "password", id: "token", class: "mono", autocomplete: "off", spellcheck: "false", required: true });
  const form = h("form", { class: "card", onsubmit: (e) => { e.preventDefault(); api.setToken(input.value.trim()); done(); } },
    h("h2", {}, "Sign in"),
    h("p", {}, "Paste flagtrail’s API token. It stays in this tab and is sent only to this flagtrail."),
    h("label", { class: "field", for: "token" }, "API token", input),
    problem ? h("p", { class: "error", role: "alert" }, problem) : null,
    h("p", { class: "note" }, "Demo: it is printed by ", h("code", {}, "docker compose logs flagtrail-setup"),
      " and kept in ", h("code", {}, "deploy/secrets/api-token"), "."),
    h("div", {}, h("button", { class: "btn primary", type: "submit" }, "Sign in")));
  queueMicrotask(() => input.focus());
  return h("div", { class: "signin" }, mark(), form);
}

export function pinKey(status, done) {
  const origin = h("input", { type: "text", id: "origin", class: "mono", value: status.origin ?? "", spellcheck: "false", required: true });
  const key = h("input", { type: "text", id: "key", class: "mono", value: (status.verifier_keys ?? [])[0] ?? "", spellcheck: "false", required: true });
  const err = h("p", { class: "error", role: "alert" });
  const form = h("form", { class: "card", onsubmit: (e) => {
    e.preventDefault();
    const k = key.value.trim();
    if (!/^[^+\s]+\+[0-9a-f]{8}\+[A-Za-z0-9+/=]+$/.test(k)) { err.textContent = "That isn't a verifier key (name+hash+key)."; return; }
    api.setPin({ origin: origin.value.trim(), keys: [k] });
    done();
  } },
  h("h2", {}, "Pin the key this browser will trust"),
  h("p", {}, "Every badge in the Console is a proof your browser checks against this key, not something the server says. ",
    "Copy it from where you set flagtrail up (", h("code", {}, "FLAGTRAIL_TRUSTED_KEYS"), " and ", h("code", {}, "FLAGTRAIL_ORIGIN"),
    "), not from the server you are about to check."),
  h("p", { class: "note" }, "The fields are filled in from this server to save typing: compare them before you pin."),
  h("label", { class: "field", for: "origin" }, "Log origin", origin),
  h("label", { class: "field", for: "key" }, "Verifier key", key),
  err,
  h("div", {}, h("button", { class: "btn primary", type: "submit" }, "Pin and continue")));
  return h("div", { class: "signin" }, mark(), form);
}

export function wrongKey(pinned, status, done) {
  return h("div", { class: "signin" }, mark(),
    h("section", { class: "card" },
      h("div", { class: "banner" }, h("div", {},
        h("b", {}, "This flagtrail doesn’t sign with the key you pinned"),
        h("span", {}, "Either its key was replaced, or this is a different log. Until you know which, trust nothing it shows."))),
      h("dl", { class: "kv" },
        h("dt", {}, "Pinned"), h("dd", { class: "mono" }, `${pinned.origin} · ${pinned.keys.join(", ")}`),
        h("dt", {}, "Now"), h("dd", { class: "mono" }, `${status.origin} · ${(status.verifier_keys ?? []).join(", ")}`)),
      h("div", { class: "chips" },
        h("button", { class: "btn", type: "button", onclick: () => { api.forgetHistory(); api.setPin(null); done(); } },
          "I changed the key on purpose: pin again"))));
}
