"""Implementations of the CLI commands."""

from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from . import incident, posture, queries
from .cli_output import print_entry, print_report
from .cli_support import _anchors, _config, _dump, _ledger, _origin, _trust, git_anchors
from .config import Config
from .ledger import (
    ProofError,
    Signer,
    SQLiteStore,
    WitnessFile,
    audit,
    inclusion_bundle,
    verify_consistency_bundle,
    verify_inclusion_bundle,
)
from .sanitize import oneline, term


def serve(args: argparse.Namespace) -> int:
    import uvicorn

    from .runtime import Runtime
    from .server.app import create_app

    cfg = _config(args)
    cfg.host = args.host or cfg.host
    cfg.port = args.port or cfg.port
    uvicorn.run(create_app(Runtime.build(cfg)), host=cfg.host, port=cfg.port,
                log_level="info", access_log=False)
    return 0


def witness(args: argparse.Namespace) -> int:
    from . import http
    from .witness import witness as run

    cfg = Config.from_env()
    base = http.check_url(args.url.rstrip("/"))
    Path(args.state).parent.mkdir(parents=True, exist_ok=True)
    result = run(lambda path: http.request(base + path, timeout=15, max_bytes=1024 * 1024),
                 WitnessFile(args.state), _trust(cfg, args.key), _origin(cfg, args))
    if args.json:
        print(json.dumps({"ok": result.ok, "code": result.code, "message": result.message,
                          "size": result.size}))
    else:
        print(("✓ " if result.ok else "✗ ") + f"{result.code}: {oneline(result.message)}")
    return 0 if result.ok else 1


def mcp(args: argparse.Namespace) -> int:
    from .mcp_server import main

    return main()


def init(args: argparse.Namespace) -> int:
    from .trail_init import init_trail

    cfg = _config(args)
    trail = init_trail(cfg, args.origin)
    print(f"created {cfg.db_path}" + (f" and signing key {trail.key_file}" if trail.key_file else ""))
    print("\nAdd to the recorder's environment, and give the key to every auditor:")
    print(f"  FLAGTRAIL_ORIGIN={trail.origin}")
    print(f"  FLAGTRAIL_TRUSTED_KEYS={trail.verifier.encode()}")
    if trail.key_file and posture.inside(Path(trail.key_file), cfg.data_dir):
        print("\nMove the signing key off this disk (a secret mount or KMS) and point "
              "FLAGTRAIL_KEY_FILE at it: whoever can read it can re-sign history.")
    return 0


def keygen(args: argparse.Namespace) -> int:
    s = Signer.generate(args.name)
    print("# keep secret (FLAGTRAIL_SIGNING_KEY):", s.encode(), sep="\n")
    print("# share with auditors (FLAGTRAIL_TRUSTED_KEYS):", s.verifier().encode(), sep="\n")
    return 0


def connect(args: argparse.Namespace) -> int:
    from .flagsmith.client import FlagsmithClient

    cfg = _config(args)
    url = (args.url or cfg.public_url or "").rstrip("/")
    if not (cfg.flagsmith_url and cfg.flagsmith_token and cfg.webhook_secret and url):
        raise ValueError("set FLAGTRAIL_FLAGSMITH_URL, _FLAGSMITH_TOKEN, _WEBHOOK_SECRET "
                         "and --url / FLAGTRAIL_PUBLIC_URL")
    client = FlagsmithClient(cfg.flagsmith_url, cfg.flagsmith_token)
    hook = f"{url}/webhooks/flagsmith"
    secret = cfg.webhook_secret
    for org in client.organisations():
        result = client.ensure_org_webhook(org["id"], hook, secret)
        print(f"organisation {oneline(org.get('name'))}: audit webhook {result}")
    for env in client.environments():
        result = client.ensure_env_webhook(env.api_key, hook, secret)
        print(f"{oneline(env.project_name)} / {oneline(env.name)}: flag webhook {result}")
    print(f"done; Flagsmith now reports every change to {hook}")
    return 0


def verify(args: argparse.Namespace) -> int:
    cfg = _config(args)
    if not cfg.db_path.exists():
        raise FileNotFoundError(f"no trail at {cfg.db_path}")
    store = SQLiteStore(cfg.db_path)
    anchors = _anchors(cfg, args.anchor)
    witness = WitnessFile(args.witness) if args.witness else None
    if witness:
        anchors.append(witness)
    with tempfile.TemporaryDirectory(prefix="flagtrail-anchor-") as tmp:
        anchors += git_anchors(args.anchor_git, Path(tmp))
        report = audit(store, _trust(cfg, args.key), anchors, origin=_origin(cfg, args))
    if witness and report.ok and report.sealed_size:
        note = dict(store.checkpoints()).get(report.sealed_size)
        if note:
            witness.publish(note)  # the next run must extend what we accepted now
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print_report(report)
    return 0 if report.ok else 1


def show_log(args: argparse.Namespace) -> int:
    ledger = _ledger(_config(args))
    for e in reversed(list(ledger.store.rows(kind=args.kind, newest_first=True, limit=args.limit))):
        print_entry(ledger.get(e.seq).to_dict(), brief=True)  # type: ignore[union-attr]
    return 0


def show(args: argparse.Namespace) -> int:
    e = _ledger(_config(args)).get(args.seq)
    if e is None:
        raise ValueError(f"no entry {args.seq}")
    print_entry(e.to_dict(), brief=False)
    return 0


def history(args: argparse.Namespace) -> int:
    for item in queries.flag_history(_ledger(_config(args)), args.flag, args.env):
        print_entry(item, brief=True)
    return 0


def at(args: argparse.Namespace) -> int:
    result = queries.state_at(_ledger(_config(args)), args.environment, args.time)
    if result is None:
        raise ValueError("no snapshot of that environment before that time")
    _dump(result, None)
    return 0


def diff(args: argparse.Namespace) -> int:
    r = incident.state_diff(_ledger(_config(args)), args.environment, args.start, args.end)
    if r is None:
        raise ValueError("no snapshot of that environment at one of those times")
    if args.json:
        _dump(r, None)
        return 0
    print(f"{oneline(r['environment'])}: {r['from']['time']} (#{r['from']['snapshot_seq']}) → "
          f"{r['to']['time']} (#{r['to']['snapshot_seq']})")
    for line in r["summary"] or ["no change in what was served"]:
        print("  " + term(line, 500))
    for x in r["reported"]:
        print(f"  reported #{x['seq']} {x['at'][:19]} {oneline(x['actor'], 80)}: {oneline(x['feature'], 80)}")
    for x in r["alerts"]:
        print(f"  ALERT    #{x['seq']} {x['at'][:19]} {x['code']}: {oneline(x['title'], 120)}")
    return 0


def prove(args: argparse.Namespace) -> int:
    _dump(inclusion_bundle(_ledger(_config(args)), args.seq), args.output)
    return 0


def check(args: argparse.Namespace) -> int:
    bundle = json.loads(Path(args.file).read_text())
    keys = _trust(Config.from_env(), args.key)
    origin = _origin(Config.from_env(), args)
    try:
        if not isinstance(bundle, dict) or bundle.get("origin") != origin:
            raise ProofError(f"the proof is for log {bundle.get('origin')!r}, expected {origin!r}"
                             if isinstance(bundle, dict) else "not a proof bundle")
        if bundle.get("format") == "flagtrail-consistency-v1":
            old, new = verify_consistency_bundle(bundle, *keys)
            print(f"✓ the log at size {new} is an untouched extension of the log at size {old}")
        else:
            entry = verify_inclusion_bundle(bundle, *keys)
            what = oneline(f"{entry['seq']} ({entry['kind']}, {entry['at']})", 200)
            print(f"✓ entry {what} is in the signed log")
            print(term(json.dumps(entry["data"], indent=2, ensure_ascii=False), 200_000))
    except ProofError as exc:
        print(f"✗ proof rejected: {oneline(exc)}")
        return 1
    return 0


def export(args: argparse.Namespace) -> int:
    cfg = _config(args)
    ledger = _ledger(cfg)
    verifiers = _trust(cfg, [])
    report = audit(ledger.store, verifiers, _anchors(cfg, []), origin=_origin(cfg, args))
    pack = queries.evidence_pack(ledger, report, [v.encode() for v in verifiers], args.start, args.end)
    _dump(pack, args.output)
    return 0 if report.ok else 1


def attack(args: argparse.Namespace) -> int:
    from .attacks import ATTACKS, run_attack

    if not args.name:
        for key, (title, _) in ATTACKS.items():
            print(f"{key:10} {title}")
        return 0
    cfg = _config(args)
    result = run_attack(_ledger(cfg), args.name, _trust(cfg, []), _anchors(cfg, []))
    print(f"attack: {result['action']}")
    from .ledger.audit import Finding, Report
    r = result["report"]
    print_report(Report(r["origin"], r["size"], r["root"], r["sealed_size"], r["checkpoints_checked"],
                        r["sources"], [Finding(**f) for f in r["findings"]]))
    return 0 if result["detected"] else 1
