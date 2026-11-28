"""Explanations over the API: a person's signed account of a change nobody reported.

``POST /api/explanations`` with ``{"about": SEQ, "text": "...", "by": "...", "paths": [...]}``.
``about`` is the snapshot that saw the change, or the alert about it. With an
``X-Flagsmith-Session`` header (the session token Flagsmith's dashboard holds),
flagtrail asks Flagsmith who that is, and the explanation is ``by_verified``. Without
it, ``by`` is a name the caller states, recorded as unverified. Either way the
change's verdict stays what it was: an explanation adds words, not a verdict.
"""

from __future__ import annotations

from typing import Any

from fastapi import Body, FastAPI, Header, HTTPException
from fastapi.params import Depends

from .. import explanations as ex
from ..runtime import Runtime

SESSION = Header(None, alias="X-Flagsmith-Session", max_length=200)
ABOUT = Body(..., ge=0)
TEXT = Body(..., max_length=ex.MAX_TEXT + 100)
BY = Body(None, max_length=ex.MAX_BY + 100)
PATHS = Body(None, max_length=ex.MAX_PATHS + 1)


def add_explanation_routes(app: FastAPI, rt: Runtime, guarded: list[Depends]) -> None:
    @app.post("/api/explanations", dependencies=guarded, status_code=201)
    def explain(about: int = ABOUT, text: str = TEXT, by: str | None = BY,
                paths: list[str] | None = PATHS, session: str | None = SESSION) -> dict[str, Any]:
        try:
            if session:
                who, verified = ex.verified_user(rt.recorder.client, session), True
            elif by:
                who, verified = by, False
            else:
                raise ValueError("say who explains it: a Flagsmith session, or 'by'")
            entry = ex.record(rt.recorder, about, text, who, verified, paths)
        except PermissionError as exc:
            raise HTTPException(403, str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        return {"seq": entry.seq, "about": entry.data["about"], "by": entry.data["by"],
                "by_verified": entry.data["by_verified"]}
