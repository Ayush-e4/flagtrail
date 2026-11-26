"""Implementations of the CLI commands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import queries
from .cli_output import print_entry, print_report
from .config import Config, load_or_create_signer
from .ledger import (
    DirectoryAnchor,
    Ledger,
    ProofError,
    Signer,
    SQLiteStore,
    Verifier,
    audit,
    inclusion_bundle,
    verify_consistency_bundle,
    verify_inclusion_bundle,
)


def _config(args: argparse.Namespace) -> Config:
    cfg = Config.from_env()
    if getattr(args, "data_dir", None):
        cfg.data_dir = Path(args.data_dir)
        cfg.key_file = cfg.data_dir / "signing.key"
        cfg.anchor_dirs = [str(cfg.data_dir / "anchor")]
    return cfg


def _ledger(cfg: Config) -> Ledger:
    if not cfg.db_path.exists():
        raise FileNotFoundError(f"no trail at {cfg.db_path}")
    return Ledger(SQLiteStore(cfg.db_path))


def _verifiers(cfg: Config, keys: list[str]) -> list[Verifier]:
    keys = keys or cfg.trusted_keys
    if keys:
        return [Verifier.parse(k) for k in keys]
    if cfg.signing_key or (cfg.key_file and cfg.key_file.exists()):
        return [load_or_create_signer(cfg)[0].verifier()]
    raise ValueError("no trusted key: pass --key or set FLAGTRAIL_TRUSTED_KEYS")


def _dump(obj: Any, output: str | None) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False)
    if output:
        Path(output).write_text(text + "\n")
        print(f"wrote {output}", file=sys.stderr)
    else:
        print(text)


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
        print(f"organisation {org['name']}: audit webhook {result}")
    for env in client.environments():
        result = client.ensure_env_webhook(env.api_key, hook, secret)
        print(f"{env.project_name} / {env.name}: flag webhook {result}")
    print(f"done; Flagsmith now reports every change to {hook}")
    return 0


def verify(args: argparse.Namespace) -> int:
    cfg = _config(args)
    if not cfg.db_path.exists():
        raise FileNotFoundError(f"no trail at {cfg.db_path}")
    anchors = [DirectoryAnchor(d) for d in (args.anchor or cfg.anchor_dirs) if Path(d).exists()]
    report = audit(SQLiteStore(cfg.db_path), _verifiers(cfg, args.key), anchors)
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


def prove(args: argparse.Namespace) -> int:
    _dump(inclusion_bundle(_ledger(_config(args)), args.seq), args.output)
    return 0


def check(args: argparse.Namespace) -> int:
    bundle = json.loads(Path(args.file).read_text())
    keys = [Verifier.parse(k) for k in args.key]
    try:
        if bundle.get("format") == "flagtrail-consistency-v1":
            old, new = verify_consistency_bundle(bundle, *keys)
            print(f"✓ the log at size {new} is an untouched extension of the log at size {old}")
        else:
            entry = verify_inclusion_bundle(bundle, *keys)
            print(f"✓ entry {entry['seq']} ({entry['kind']}, {entry['at']}) is in the signed log")
            print(json.dumps(entry["data"], indent=2, ensure_ascii=False))
    except ProofError as exc:
        print(f"✗ proof rejected: {exc}")
        return 1
    return 0


def export(args: argparse.Namespace) -> int:
    cfg = _config(args)
    ledger = _ledger(cfg)
    verifiers = _verifiers(cfg, [])
    anchors = [DirectoryAnchor(d) for d in cfg.anchor_dirs if Path(d).exists()]
    report = audit(ledger.store, verifiers, anchors)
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
    anchors = [DirectoryAnchor(d) for d in cfg.anchor_dirs if Path(d).exists()]
    result = run_attack(_ledger(cfg), args.name, _verifiers(cfg, []), list(anchors))
    print(f"attack: {result['action']}")
    from .ledger.audit import Finding, Report
    r = result["report"]
    print_report(Report(r["origin"], r["size"], r["root"], r["sealed_size"], r["checkpoints_checked"],
                        r["sources"], [Finding(**f) for f in r["findings"]]))
    return 0 if result["detected"] else 1
