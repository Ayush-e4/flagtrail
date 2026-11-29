"""End to end over the real MCP protocol: `flagtrail mcp` on stdio, driven by the official MCP
client, as Claude Code or Cursor would run it, against the demo stack.

It must offer only read-only tools, report the trail intact, and hand back proofs it checked
itself: an entry, and a postmortem asked from long before flagtrail started watching (the
answer starts at the first snapshot, with a note saying so). It writes nothing, so the tests
around it are undisturbed.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from test_stack import FLAGTRAIL, Stack, in_flagtrail
from test_stack import stack as stack  # the shared fixture

pytestmark = pytest.mark.skipif(os.environ.get("E2E_STACK") != "1",
                                reason="needs the demo stack: E2E_STACK=1")
mcp = pytest.importorskip("mcp")
ORIGIN = "demo.flagtrail.local/flagsmith"


def _ask(stack: Stack, calls: list[tuple[str, dict[str, Any]]], witness: Path | None = None) -> Any:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = {**os.environ, "FLAGTRAIL_URL": FLAGTRAIL, "FLAGTRAIL_API_TOKEN": stack.ft_token,
           "FLAGTRAIL_ORIGIN": ORIGIN,
           "FLAGTRAIL_TRUSTED_KEYS": in_flagtrail("cat", "/secrets/trusted-keys").stdout.strip()}
    if witness:
        env["FLAGTRAIL_WITNESS_FILE"] = str(witness)
    server = StdioServerParameters(command=str(Path(sys.executable).parent / "flagtrail"), args=["mcp"], env=env)

    async def run() -> Any:
        async with stdio_client(server) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            tools = (await s.list_tools()).tools
            answers = []
            for name, args in calls:
                res = await s.call_tool(name, args)
                assert not res.is_error, res
                answers.append([json.loads(c.text) for c in res.content])
            return tools, answers

    return asyncio.run(run())


def test_it_offers_only_read_only_tools(stack: Stack) -> None:
    tools, [[status]] = _ask(stack, [("trail_status", {})])
    assert len(tools) == 14
    assert all(t.annotations and t.annotations.read_only_hint for t in tools), [t.name for t in tools]
    assert status["intact"] is True and status["origin_matches_pinned"] is True


def test_it_hands_back_proofs_it_checked(stack: Stack, tmp_path: Path) -> None:
    witness = tmp_path / "witness.json"
    # From long before flagtrail was watching to a minute after it started: long settled, so
    # complete, whatever the tests before this one did to the newest end of the log.
    env = next(e for e in stack.ft("/api/environments")["environments"]
               if e["name"] == "Production" and e["since"])
    end = (datetime.fromisoformat(env["since"].replace("Z", "+00:00")) + timedelta(minutes=1)).isoformat()
    _, [[entry], [pm]] = _ask(stack, [
        ("verify_entry", {"seq": 0}),
        ("postmortem", {"environment": "Production", "start": "2000-01-01T00:00:00Z", "end": end}),
    ], witness=witness)
    assert entry["verified"] is True, entry
    assert pm["verified"] is True and pm["complete"] is True, (pm.get("problems"), pm.get("window"))
    assert "started watching" in pm["note"]  # not a 404: it answers from the first snapshot
    assert pm["witnessed"] is True and witness.is_file()  # the agent's own memory of the log

    # Asked again later, the log must still extend what this agent already accepted.
    _, [[again]] = _ask(stack, [("verify_entry", {"seq": 0})], witness=witness)
    assert again["verified"] is True and again["witnessed"] is True, again
