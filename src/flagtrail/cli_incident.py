"""The CLI's incident and audit commands: postmortem, blast radius, compliance, replay,
explain."""

from __future__ import annotations

from typing import Any

from . import cli_blast, cli_compliance, cli_postmortem, cli_timemachine
from .cli_explain import add_explain_command


def add_incident_commands(sub: Any) -> None:
    s = sub.add_parser("postmortem", help="what happened to an environment over a period, as "
                       "Markdown, every line checked against the signed log")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("--from", dest="start", help="ISO 8601 UTC")
    s.add_argument("--to", dest="end", help="ISO 8601 UTC (default: up to the latest checkpoint)")
    s.add_argument("--last", type=cli_postmortem.duration, help="instead of --from: 30m, 2h, 1d")
    s.add_argument("--key", action="append", default=[], help="trusted key (FLAGTRAIL_TRUSTED_KEYS)")
    s.add_argument("--json", action="store_true", help="print the checked result as JSON")
    s.add_argument("-o", "--output", help="also write the proof, for anyone to check")
    s.set_defaults(fn=cli_postmortem.postmortem)

    s = sub.add_parser("blast", help="blast radius: what a population was served for a flag over "
                       "a period and for how long, every identity evaluated from signed snapshots")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("flag")
    for opt, dest, what in (("--at", "at", "one moment"), ("--from", "start", "ISO 8601 UTC"),
                            ("--to", "end", "ISO 8601 UTC (default: the latest checkpoint)")):
        s.add_argument(opt, dest=dest, help=what)
    s.add_argument("--last", type=cli_postmortem.duration, help="instead of --from: 30m, 2h, 1d")
    s.add_argument("--population", metavar="FILE", help="JSON Lines of {identifier, traits, key} "
                   "(default: every identity Flagsmith holds, with its current traits)")
    s.add_argument("--key", action="append", default=[], help="trusted key (FLAGTRAIL_TRUSTED_KEYS)")
    s.add_argument("--json", action="store_true", help="print the checked result as JSON")
    s.add_argument("-o", "--output", help="also write the proof (it names the population)")
    s.set_defaults(fn=cli_blast.blast)

    s = sub.add_parser("compliance", help="change-management report for SOC 2 / ISO 27001: "
                       "every change in a period, who made it, every exception, checked controls")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("--from", dest="start", required=True, help="ISO 8601 UTC, e.g. 2026-07-01")
    s.add_argument("--to", dest="end", help="ISO 8601 UTC (default: up to the latest checkpoint)")
    s.add_argument("--key", action="append", default=[], help="trusted key (FLAGTRAIL_TRUSTED_KEYS)")
    s.add_argument("--json", action="store_true", help="print the checked result as JSON")
    s.add_argument("--csv", metavar="FILE", help="also write every change as CSV, for sampling")
    s.add_argument("-o", "--output", help="also write the proof, for the auditor to check")
    s.set_defaults(fn=cli_compliance.compliance)

    s = sub.add_parser("replay", help="time machine: serve an environment as it was at a moment "
                       "on Flagsmith's SDK API, from a signed snapshot, to reproduce a bug")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("--at", required=True, help="the moment, ISO 8601 UTC")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8090)
    s.add_argument("--key", action="append", default=[], help="trusted key (FLAGTRAIL_TRUSTED_KEYS)")
    s.add_argument("--json", action="store_true", help="print which snapshot it is, and exit")
    s.add_argument("-o", "--output", help="write the environment document (for an SDK's "
                   "offline mode) instead of serving it")
    s.set_defaults(fn=cli_timemachine.replay)

    add_explain_command(sub)
