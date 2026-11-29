"""Agents ask "since 05:00" without knowing when flagtrail started watching. Nothing before its
first snapshot of an environment is signed, so a proof for that window can't exist: the tools
start there instead, and say so. The proof is still checked against the window actually asked."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Callable
from typing import Any, TypeVar

from .queries import parse_time

F = TypeVar("F", bound=Callable[..., Any])


def _since(client: Any, environment: str) -> tuple[str, str] | None:
    """(name, first snapshot time) of the environment the agent named, if flagtrail knows it."""
    envs = client.get("/api/environments").get("environments", [])
    want = environment.replace(" / ", "/").strip()
    named = [e for e in envs if want in (str(e.get("id")), f"{e.get('project')}/{e.get('name')}")]
    if not named:
        named = [e for e in envs if e.get("name") == want]
    if len(named) != 1 or not named[0].get("since"):
        return None
    e = named[0]
    return f"{e.get('project')} / {e.get('name')}", str(e["since"])


def watched_from(client: Any, environment: str, start: str) -> tuple[str, str | None]:
    """The start to ask with, and a note for the agent when it had to move."""
    try:
        found = _since(client, environment)
        if found and parse_time(start) < parse_time(found[1]):
            return found[1], (f"flagtrail started watching {found[0]} at {found[1]}, so the answer "
                              f"starts there, not at {start}: nothing earlier was recorded")
    except (ValueError, AttributeError, TypeError):
        pass  # an unusable time or environment: let the tool report it as it always has
    return start, None


def from_first_snapshot(fn: F) -> F:
    """Wrap a tool taking (tools or self, environment, ..., start, ...): clamp start, note it."""
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    def tool(*args: Any, **kwargs: Any) -> Any:
        bound = sig.bind(*args, **kwargs)
        owner = bound.arguments.get("tools", bound.arguments.get("self"))
        assert owner is not None, "a tool is called with its Tools"
        start, note = watched_from(owner.client, bound.arguments["environment"], bound.arguments["start"])
        bound.arguments["start"] = start
        out = fn(*bound.args, **bound.kwargs)
        return {**out, "note": note} if note and isinstance(out, dict) else out

    return tool  # type: ignore[return-value]
