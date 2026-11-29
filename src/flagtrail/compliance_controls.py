"""What a change-management report concludes: exceptions, and the controls they test.

From the checked changes, reports, alerts and gaps (compliance_verify.py) this
lists every exception an auditor would sample (a change that went around the
process, one no named person made, an altered audit log, a stretch nobody was
watching) and, for each control, whether the period passed. The control names
are the clauses they give evidence for; the auditor decides whether a control
is met. Approval needs a policy (who must approve what) and is not assessed.
"""

from __future__ import annotations

import re
from typing import Any

EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+", re.ASCII)  # ASCII \s, as compliance.ts
USER = re.compile(r"user #[0-9]+")

PROCESS = {"silent": ("SILENT", "changed what users were served, and Flagsmith never reported it "
                      "(a direct database edit, or a change nothing logged)"),
           "uncorroborated": ("UNCORROBORATED", "reported, but Flagsmith's own audit log has no "
                              "such change (a forged or replayed report)"),
           "unexplained": ("UNEXPLAINED", "changed with no report linked to it")}
ALERT_KINDS = {
    "HIDDEN_WRITE": "HIDDEN_WRITE",
    "FLAGSMITH_AUDIT_HISTORY_CHANGED": "AUDIT_LOG_ALTERED", "FLAGSMITH_AUDIT_MISSED": "AUDIT_LOG_ALTERED",
    **{c: "LOG_INTEGRITY" for c in ("TRAIL_TAMPERED", "AUDIT_FAILED", "SEALING_BLOCKED", "BULK_REWRITE",
                                    "UNSEALED_AT_STARTUP", "ANCHOR_PUBLISH_FAILED")},
    "STALE_WEBHOOK": "REPLAYED_REPORT",
}
CONTROLS = [
    ("change_process", "Every change to what users were served went through Flagsmith's change "
     "process: it was reported, and Flagsmith's own audit log agrees",
     ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.32"], {"SILENT", "UNCORROBORATED", "UNEXPLAINED",
                                                    "HIDDEN_WRITE"}),
    ("attribution", "Every change is attributable to a named person",
     ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.15"], {"API_KEY", "UNATTRIBUTED"}),
    ("record_integrity", "The change record is complete and tamper-evident, and Flagsmith's "
     "audit log was not altered", ["SOC 2 CC7.2", "ISO/IEC 27001:2022 A.8.15"],
     {"LOG_INTEGRITY", "AUDIT_LOG_ALTERED", "INCOMPLETE_EVIDENCE"}),
    ("monitoring", "Changes were monitored without interruption",
     ["SOC 2 CC7.2", "ISO/IEC 27001:2022 A.8.16"], {"MONITORING_GAP"}),
]
APPROVAL = {"id": "approval", "title": "Changes were approved by someone other than their author",
            "clauses": ["SOC 2 CC8.1", "ISO/IEC 27001:2022 A.8.32"], "status": "not_assessed",
            "detail": "no approval policy is configured", "exceptions": 0}


def _actor(actor: Any) -> str:
    """Flagsmith names a person by email (or "user #id" in its audit log) and an API key by
    the key's free-text name, in the same field (webhooks/mappers.py)."""
    if not isinstance(actor, str) or actor in ("", "unknown"):
        return "unknown"
    if EMAIL.fullmatch(actor) or USER.fullmatch(actor):
        return "person"
    return "api_key"


def attribution(said: list[tuple[str, Any]]) -> str:
    """person, api_key or unknown, from (report kind, actor) of a change's reports. A name
    that looks like an email counts as a person only if Flagsmith's audit record of the
    change doesn't say nobody made it, as it does for an API key's change."""
    kinds = {_actor(a) for _, a in said}
    keyless = any(k == "flagsmith.audit" and (_actor(a) == "unknown" or str(a).startswith("API key "))
                  for k, a in said)
    if "person" in kinds and not keyless:
        return "person"
    return "api_key" if kinds & {"api_key", "person"} else "unknown"


def assess(r: dict[str, Any]) -> dict[str, Any]:
    reports = {x["seq"]: x for x in r["reports"]}
    changes, found = [], []
    for c in r["changes"]:
        mine = [reports[s] for s in c["reported_by"] if s in reports]
        actors = sorted({x["actor"] for x in mine if _actor(x["actor"]) != "unknown"})
        who = attribution([(x["kind"], x["actor"]) for x in mine]) \
            if c["verdict"] == "reported" else None
        changes.append({**c, "actors": actors, "attribution": who})
        where = {"seq": c["seq"], "at": c["at"], "flag": c["flag"], "path": c["path"]}
        if c["verdict"] in PROCESS:
            kind, why = PROCESS[c["verdict"]]
            found.append({"kind": kind, **where, "detail": why, "explained_by": [  # words, not a pass
                {"by": x["by"], "by_verified": x["by_verified"]} for x in c.get("explanations", [])]})
        elif who == "api_key":
            found.append({"kind": "API_KEY", **where, "detail": "made with an API key ("
                          + (", ".join(actors) or "unnamed") + "), not by a named person"})
        elif who == "unknown":
            found.append({"kind": "UNATTRIBUTED", **where, "detail": "no report names who made it"})
    for a in r["alerts"]:
        if a["code"] in ALERT_KINDS:
            found.append({"kind": ALERT_KINDS[a["code"]], "seq": a["seq"], "at": a["at"],
                          "flag": None, "path": None, "detail": f"{a['code']}: {a['title']}"})
    found += [{"kind": "MONITORING_GAP", "seq": None, "at": g["from"], "flag": None, "path": None,
               "detail": f"nothing was recorded from {g['from']} to {g['to']}"} for g in r["gaps"]]
    if not r["complete"]:
        found.append({"kind": "INCOMPLETE_EVIDENCE", "seq": None, "at": r["period"]["from"],
                      "flag": None, "path": None, "detail": f"{len(r['problems'])} problem(s) "
                      "with the proof: see problems"})
    found.sort(key=lambda x: (x["at"], x["seq"] if x["seq"] is not None else -1))
    controls = []
    for cid, title, clauses, kinds in CONTROLS:
        n = sum(x["kind"] in kinds for x in found)
        controls.append({"id": cid, "title": title, "clauses": clauses,
                         "status": "exceptions" if n else "passed", "exceptions": n})
    controls.append(APPROVAL)
    people = sorted({a for c in changes for a in c["actors"] if c["attribution"] == "person"
                     and _actor(a) == "person"})
    return {"changes": changes, "exceptions": found, "controls": controls, "summary": {
        "changes": len(changes), "people": people,
        "by_attribution": {k: sum(c["attribution"] == k for c in changes)
                           for k in ("person", "api_key", "unknown")},
        "exceptions": len(found),
        "controls_passed": sum(c["status"] == "passed" for c in controls),
        "controls_assessed": len(CONTROLS)}}
