"""Status and Prometheus metrics for the dashboard and monitoring."""

from __future__ import annotations

from typing import Any

from .. import __version__, posture
from ..http import redact
from ..runtime import Runtime


def status(rt: Runtime) -> dict[str, Any]:
    report = rt.watcher.report
    envs = [{"id": e.id, "name": e.name, "project": e.project_name,
             "snapshot_seq": rt.recorder.states[e.id].seq if e.id in rt.recorder.states else None}
            for e in rt.recorder.environments.values()]
    return {
        "version": __version__,
        "origin": rt.ledger.origin,
        "size": rt.ledger.size,
        "root": rt.ledger.root().hex(),
        "verified": report.to_dict() if report else None,
        "ok": report.ok if report else None,
        "verifier_keys": [v.encode() for v in rt.verifiers],
        "latest_checkpoint": rt.ledger.latest_checkpoint(),
        "anchors": [{"name": a.name, "error": rt.ledger.anchor_errors.get(a.name)}
                    for a in rt.anchors],
        "environments": envs,
        "flagsmith": redact(rt.recorder.client.base_url) if rt.recorder.client else None,
        "reconciliation": rt.watcher.audit_source is not None,
        "sealing_blocked": rt.watcher.sealing_blocked,
        "pending_suspects": len(rt.recorder.suspects),
        "pending_corroboration": len(rt.recorder.claims),
        "corroboration": rt.recorder.corroborator is not None,
        "row_watch": rt.watcher.row_watch is not None,
        "last_error": rt.watcher.last_error,
        "demo": rt.config.demo,
        "posture": posture.as_dicts(rt.posture),
    }


def metrics(rt: Runtime) -> str:
    report = rt.watcher.report
    critical = sum(1 for f in report.findings if f.severity == "critical") if report else 0
    lines = [
        "# HELP flagtrail_entries Entries in the trail.",
        "# TYPE flagtrail_entries gauge",
        f"flagtrail_entries {rt.ledger.size}",
        "# HELP flagtrail_sealed_entries Entries covered by a valid signed checkpoint.",
        "# TYPE flagtrail_sealed_entries gauge",
        f"flagtrail_sealed_entries {report.sealed_size if report else 0}",
        "# HELP flagtrail_verified 1 if the last self-audit found no tampering.",
        "# TYPE flagtrail_verified gauge",
        f"flagtrail_verified {1 if report is None or report.ok else 0}",
        "# HELP flagtrail_critical_findings Critical findings in the last self-audit.",
        "# TYPE flagtrail_critical_findings gauge",
        f"flagtrail_critical_findings {critical}",
        "# HELP flagtrail_anchor_errors Anchors whose last publish failed.",
        "# TYPE flagtrail_anchor_errors gauge",
        f"flagtrail_anchor_errors {len(rt.ledger.anchor_errors)}",
        f'flagtrail_info{{version="{__version__}"}} 1',
    ]
    return "\n".join(lines) + "\n"
