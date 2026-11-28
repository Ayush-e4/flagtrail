"""CLI: explain a change nobody reported, through the running flagtrail server.

The server is the only process that writes the trail, so the CLI posts to its
API (``FLAGTRAIL_URL``, default ``http://127.0.0.1:8080``) with
``FLAGTRAIL_API_TOKEN``. The name given with ``--by`` is recorded as stated, not
verified: only a Flagsmith session (the extension's form) verifies who it is.
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any

from .cli_support import _config
from .mcp_tools import TrailClient

DEFAULT_URL = "http://127.0.0.1:8080"


def add_explain_command(sub: Any) -> None:
    s = sub.add_parser("explain", help="attach a signed explanation to a change nobody reported "
                       "(the verdict stays silent; the change gains who explained it and why)")
    s.add_argument("seq", type=int, help="the snapshot that saw the change, or the alert about it")
    s.add_argument("text", help="what happened and why")
    s.add_argument("--by", default=os.environ.get("USER"), help="who explains it (default: $USER); "
                   "recorded as stated, not verified")
    s.add_argument("--path", action="append", dest="paths", metavar="PATH",
                   help="only these changes, e.g. flags.new_checkout.enabled (repeatable)")
    s.add_argument("--url", default=os.environ.get("FLAGTRAIL_URL", DEFAULT_URL),
                   help=f"the flagtrail server (FLAGTRAIL_URL, default {DEFAULT_URL})")
    s.add_argument("--json", action="store_true", help="print the server's answer as JSON")
    s.set_defaults(fn=explain)


def explain(args: argparse.Namespace) -> int:
    if not args.by:
        raise ValueError("say who explains it with --by")
    client = TrailClient(args.url, _config(args).api_token)
    payload = {"about": args.seq, "text": args.text, "by": args.by, "paths": args.paths}
    answer = json.loads(client.raw("/api/explanations", payload))
    if args.json:
        print(json.dumps(answer, indent=2))
    else:
        who = answer["by"] + ("" if answer["by_verified"] else " (stated, not verified)")
        print(f"✓ #{answer['seq']}: {who} explained the change seen in snapshot #{answer['about']}")
    return 0
