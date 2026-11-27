"""flagtrail command line: `flagtrail <command> --help` for details."""

from __future__ import annotations

import argparse
import logging
import os
import sys

from . import __version__, cli_blast, cli_experiment, cli_postmortem, cli_receipt, cli_timemachine
from . import cli_commands as cmd
from . import cli_proofs as proofs
from .ledger import TamperDetected


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="flagtrail", description=(
        "Tamper-evident audit trail for self-hosted Flagsmith. Settings come from "
        "FLAGTRAIL_* environment variables; flags override them."))
    p.add_argument("--version", action="version", version=f"flagtrail {__version__}")
    p.add_argument("--data-dir", help="directory holding trail.db (FLAGTRAIL_DATA_DIR)")
    sub = p.add_subparsers(dest="command", required=True, metavar="<command>")

    s = sub.add_parser("serve", help="run the recorder, webhook receiver and dashboard")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(fn=cmd.serve)

    s = sub.add_parser("init", help="create a new trail and its signing key")
    s.add_argument("--origin", required=True,
                   help="unique name for this log, e.g. flagtrail.example.com/prod")
    s.set_defaults(fn=cmd.init)

    s = sub.add_parser("keygen", help="create a signing key pair")
    s.add_argument("--name", default="flagtrail")
    s.set_defaults(fn=cmd.keygen)

    s = sub.add_parser("connect", help="register flagtrail's webhooks in Flagsmith")
    s.add_argument("--url", help="public URL Flagsmith uses to reach flagtrail (FLAGTRAIL_PUBLIC_URL)")
    s.set_defaults(fn=cmd.connect)

    s = sub.add_parser("verify", help="audit the trail offline; exit 1 if tampered")
    s.add_argument("--key", action="append", default=[], help="trusted verifier key (repeatable)")
    s.add_argument("--origin", help="expected log origin (FLAGTRAIL_ORIGIN)")
    s.add_argument("--anchor", action="append", default=[],
                   help="anchor directory (repeatable; default: every configured anchor)")
    s.add_argument("--anchor-git", action="append", default=[], metavar="URL",
                   help="git anchor remote to clone and check (repeatable): what was pushed, "
                   "not what the audited host holds")
    s.add_argument("--witness", help="file remembering the last accepted checkpoint; "
                   "keep it on the auditor's side to catch rollbacks")
    s.add_argument("--json", action="store_true", help="print the report as JSON")
    s.set_defaults(fn=cmd.verify)

    s = sub.add_parser("log", help="list recent entries")
    s.add_argument("-n", "--limit", type=int, default=20)
    s.add_argument("--kind")
    s.set_defaults(fn=cmd.show_log)

    s = sub.add_parser("show", help="show one entry in full")
    s.add_argument("seq", type=int)
    s.set_defaults(fn=cmd.show)

    s = sub.add_parser("history", help="every recorded change to one flag")
    s.add_argument("flag")
    s.add_argument("--env")
    s.set_defaults(fn=cmd.history)

    s = sub.add_parser("at", help="what an environment served at a moment in time")
    s.add_argument("environment")
    s.add_argument("time", help="ISO 8601 UTC, e.g. 2026-11-26T02:14:00Z")
    s.set_defaults(fn=cmd.at)

    s = sub.add_parser("diff", help="what changed in what an environment served between two "
                       "times, and what was reported or alerted meanwhile")
    s.add_argument("environment")
    s.add_argument("start", help="ISO 8601 UTC")
    s.add_argument("end", nargs="?", help="ISO 8601 UTC (default: now)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd.diff)

    s = sub.add_parser("prove", help="write an inclusion proof for one entry")
    s.add_argument("seq", type=int)
    s.add_argument("--reveal", action="append", metavar="PATH",
                   help="disclose only this part of the entry's data, e.g. "
                   "state.flags.new_checkout.enabled ('*' matches any key; repeatable)")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=proofs.prove)

    s = sub.add_parser("attest", help="prove a flag's complete served history over a period, "
                       "without revealing other flags, environments or customers")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("flag")
    s.add_argument("--from", dest="start", required=True, help="ISO 8601 UTC")
    s.add_argument("--to", dest="end", help="ISO 8601 UTC (default: up to the latest checkpoint)")
    s.add_argument("--segments", action="store_true", help="also disclose segment overrides")
    s.add_argument("--identities", action="store_true",
                   help="also disclose identity overrides (these name your customers)")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=proofs.attest)

    s = sub.add_parser("experiment", help="prove a Flagsmith experiment ran as planned: "
                       "pre-registered, with its plan and what users were served unchanged")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("experiment", help="experiment id or name")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cli_experiment.experiment)

    s = sub.add_parser("receipt", help="prove what one identity was served for a flag, "
                       "revealing nothing about anyone else")
    s.add_argument("environment", help="name, Project/Name or numeric id")
    s.add_argument("flag")
    s.add_argument("identity", help="the identity's identifier, as your app sends it")
    s.add_argument("--at", help="one moment, ISO 8601 UTC")
    s.add_argument("--from", dest="start", help="ISO 8601 UTC")
    s.add_argument("--to", dest="end", help="ISO 8601 UTC (default: up to the latest checkpoint)")
    s.add_argument("--trait", action="append", type=cli_receipt._trait, metavar="NAME=VALUE",
                   help="a trait the identity had (repeatable; the trail doesn't hold traits). "
                   "VALUE is read as JSON if it parses, so quote text that looks like a "
                   "number: code='\"007\"'")
    s.add_argument("--identity-key", help="Flagsmith's internal identity id, where the "
                   "environment hashes identities by it")
    s.add_argument("-o", "--output")
    s.set_defaults(fn=cli_receipt.receipt)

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

    s = sub.add_parser("check", help="verify a proof file offline (no database needed)")
    s.add_argument("file")
    s.add_argument("--key", action="append", default=[], help="trusted key (FLAGTRAIL_TRUSTED_KEYS)")
    s.add_argument("--origin", help="expected log origin (FLAGTRAIL_ORIGIN)")
    for opt, dest, what in (("--flag", "flag", "flag"), ("--env", "env", "environment"),
                            ("--from", "start", "start time"), ("--to", "end", "end time")):
        s.add_argument(opt, dest=dest, help=f"attestations, postmortems: refuse one for any other {what}")
    s.add_argument("--experiment", help="experiment proofs: refuse one for any other experiment")
    s.add_argument("--identity", help="receipts: refuse one for any other identity")
    s.set_defaults(fn=proofs.check)

    s = sub.add_parser("export", help="write an evidence pack for auditors")
    s.add_argument("--from", dest="start")
    s.add_argument("--to", dest="end")
    s.add_argument("-o", "--output", default="flagtrail-evidence.json")
    s.add_argument("--origin", help="expected log origin (FLAGTRAIL_ORIGIN)")
    s.set_defaults(fn=cmd.export)

    s = sub.add_parser("witness", help="check a running flagtrail only ever appends to what this "
                       "witness saw before; exit 1 on a rollback or rewrite")
    s.add_argument("--url", required=True, help="flagtrail's base URL (no token needed)")
    s.add_argument("--state", required=True, help="file holding the last accepted checkpoint; "
                   "keep it on the auditor's side, e.g. committed by a scheduled CI job")
    s.add_argument("--key", action="append", default=[], help="trusted verifier key (repeatable)")
    s.add_argument("--origin", help="expected log origin (FLAGTRAIL_ORIGIN)")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd.witness)

    s = sub.add_parser("mcp", help="MCP server (stdio) for AI agents: read-only questions and "
                       "locally checked proofs about a running flagtrail (FLAGTRAIL_URL)")
    s.set_defaults(fn=cmd.mcp)

    s = sub.add_parser("attack", help="run a demo attack on a copy of the trail")
    s.add_argument("name", nargs="?", help="attack id; omit to list them")
    s.set_defaults(fn=cmd.attack)
    return p


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)  # anything flagtrail writes is private to this user
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args) or 0)
    except KeyboardInterrupt:
        return 130
    except TamperDetected as exc:
        print(f"flagtrail: TAMPERING DETECTED: {exc}", file=sys.stderr)
        return 1
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"flagtrail: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
