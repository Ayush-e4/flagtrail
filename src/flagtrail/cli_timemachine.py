"""CLI for the time machine: serve (or write) an environment as it was at a moment."""

from __future__ import annotations

import argparse
import json
import threading
from typing import Any

from .cli_support import _config, _dump, _ledger, _trust
from .queries import parse_time
from .sanitize import oneline
from .timemachine import past
from .timemachine_serve import serve

__all__ = ["banner", "replay"]


def _when(at: str | None) -> str:
    return at[:19].replace("T", " ") if at else "now"


def banner(p: dict[str, Any]) -> list[str]:
    env, doc = p["environment"], p["document"]
    people = len(doc["identity_overrides"])
    lines = [
        f"✓ {oneline(env.get('project'), 100)} / {oneline(env.get('name'), 100)} "
        f"as it was at {_when(p['at'])} UTC",
        f"  snapshot {p['snapshot']}, taken {_when(p['snapshot_at'])}, served until "
        f"{_when(p['until'])}; in the signed log (checkpoint of {p['checkpoint']} entries)",
        f"  {len(doc['feature_states'])} flags, {len(doc['project']['segments'])} segments, "
        f"{people} {'identity' if people == 1 else 'identities'} with overrides",
    ]
    return lines + [f"  ! {oneline(n, 300)}" for n in p["notes"]]


def replay(args: argparse.Namespace) -> int:
    cfg = _config(args)
    trusted = _trust(cfg, args.key)
    ledger = _ledger(cfg)
    ledger.verifiers = trusted  # find the checkpoint signed by a key the caller trusts
    p = past(ledger, args.environment, parse_time(args.at), *trusted)
    if args.json:
        print(json.dumps({k: v for k, v in p.items() if k != "document"}, indent=2,
                         ensure_ascii=False))
        return 0
    for line in banner(p):
        print(line)
    if args.output:
        _dump(p["document"], args.output)
        print("  for an SDK in offline mode, e.g. Python: Flagsmith(offline_mode=True, "
              f"offline_handler=LocalFileHandler({args.output!r}))")
        return 0
    server = serve(p, args.host, args.port)
    host, port = str(server.server_address[0]), int(server.server_address[1])
    print(f"  serving Flagsmith's SDK API on http://{host}:{port}/api/v1/ (read-only)")
    print(f"  point your app at it: api_url=\"http://{host}:{port}/api/v1/\" (any environment "
          "key); Ctrl-C to stop")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0
