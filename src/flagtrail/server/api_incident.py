"""Incident routes: the postmortem of a window, the blast radius of a flag, the
environment as it was at a moment (the time machine), and the environments
themselves (how the browser extension finds the one a Flagsmith page shows)."""

from __future__ import annotations

import threading
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query
from fastapi.params import Depends
from fastapi.responses import JSONResponse

from .. import blast as bl
from .. import compliance as co
from .. import postmortem as pm
from .. import timemachine as tm
from ..attest_verify import SNAPSHOT
from ..flagsmith import population
from ..flagsmith.client import FlagsmithError
from ..ledger import Entry
from ..ledger.proofs import ProofError
from ..queries import parse_time, resolve_environment
from ..runtime import Runtime
from .api_explain import add_explanation_routes

TEXT = Query(max_length=500)
MAX_FIRST_SCAN = 100_000
PEOPLE = Body(..., embed=True, max_length=population.MAX_IDENTITIES)


def add_incident_routes(app: FastAPI, rt: Runtime, guarded: list[Depends],
                        lock: threading.Lock) -> None:
    add_explanation_routes(app, rt, guarded)

    def one_at_a_time() -> None:
        if not lock.acquire(blocking=False):
            raise HTTPException(429, "another attestation is already running; try again shortly")

    def answer(make: Any, name: str) -> JSONResponse:
        one_at_a_time()
        try:
            bundle = make()
        except ProofError as exc:
            raise HTTPException(404, str(exc)) from exc
        except (ValueError, FlagsmithError) as exc:
            raise HTTPException(422, str(exc)) from exc
        finally:
            lock.release()
        return JSONResponse(bundle, headers={
            "Content-Disposition": f'attachment; filename="flagtrail-{name}.json"'})

    @app.get("/api/postmortem", dependencies=guarded)
    def postmortem(environment: str = TEXT, start: str = Query(alias="from", max_length=64),
                   end: str | None = Query(None, alias="to", max_length=64)) -> JSONResponse:
        return answer(lambda: pm.postmortem(rt.ledger, environment, start, end), "postmortem")

    @app.get("/api/compliance", dependencies=guarded)
    def compliance(environment: str = TEXT, start: str = Query(alias="from", max_length=64),
                   end: str | None = Query(None, alias="to", max_length=64)) -> JSONResponse:
        """Change-management report for an audit period, as consecutive postmortems."""
        return answer(lambda: co.compliance(rt.ledger, environment, start, end), "compliance")

    def flagsmith_people(environment: str) -> list[dict[str, Any]]:
        client = rt.recorder.client
        if client is None:
            raise ValueError("flagtrail has no Flagsmith connection; post a population instead")
        env_id = resolve_environment(rt.ledger, environment)
        env = next((e for e in client.environments() if str(e.id) == env_id), None)
        if env is None:
            raise ValueError(f"Flagsmith has no environment {environment!r}")
        return population.from_flagsmith(client, env.api_key)

    @app.get("/api/blast", dependencies=guarded)
    def blast_flagsmith(environment: str = TEXT, flag: str = Query(max_length=500),
                        start: str = Query(alias="from", max_length=64),
                        end: str | None = Query(None, alias="to", max_length=64)) -> JSONResponse:
        """Over every identity Flagsmith holds for the environment, with current traits."""
        return answer(lambda: bl.blast(rt.ledger, environment, flag, start, end,
                                       flagsmith_people(environment),
                                       "flagsmith identities (current traits)"), "blast")

    @app.post("/api/blast", dependencies=guarded)
    def blast_stated(environment: str = TEXT, flag: str = Query(max_length=500),
                     start: str = Query(alias="from", max_length=64),
                     end: str | None = Query(None, alias="to", max_length=64),
                     identities: list[dict[str, Any]] = PEOPLE) -> JSONResponse:
        """Over a population the caller states: [{identifier, traits, key?}]."""
        def make() -> dict[str, Any]:
            people = population._bounded([population._one(p) for p in identities])
            return bl.blast(rt.ledger, environment, flag, start, end, people, "stated by the caller")
        return answer(make, "blast")

    @app.get("/api/replay", dependencies=guarded)
    def replay(environment: str = TEXT, at: str = Query(max_length=64)) -> JSONResponse:
        """The environment document as served at ``at``, from a signed snapshot."""
        try:
            return JSONResponse(tm.past(rt.ledger, environment, parse_time(at),
                                        *rt.ledger.verifiers))
        except ProofError as exc:
            raise HTTPException(409, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    first: dict[int, str] = {}  # environment id -> its first snapshot's time (never changes)

    def first_snapshot(env_id: int) -> str | None:
        if env_id not in first:
            for row in rt.ledger.store.rows(kind=SNAPSHOT, limit=MAX_FIRST_SCAN):
                try:
                    data = Entry.from_row(row).data
                except (ValueError, KeyError, TypeError, RecursionError):
                    continue
                if isinstance(data, dict) and data.get("environment_id") == env_id:
                    first[env_id] = row.at
                    break
        return first.get(env_id)

    @app.get("/api/environments", dependencies=guarded)
    def environments() -> dict[str, Any]:
        """The environments flagtrail records, with each one's client-side key (what a
        Flagsmith dashboard URL names) and when its signed history begins."""
        return {"environments": [
            {"id": e.id, "name": e.name, "project": e.project_name, "project_id": e.project_id,
             "client_key": e.api_key, "since": first_snapshot(e.id)}
            for e in rt.recorder.environments.values()]}
