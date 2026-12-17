"""Reputation lookups with no case: indicators the analyst types (hashes, IPs, domains, URLs).
The case runs live under ``/api/cases/{id}/reputation``."""

from __future__ import annotations

from fastapi import APIRouter, Body, HTTPException

from .. import reputation

router = APIRouter(prefix="/api/reputation", tags=["reputation"])


@router.get("/adhoc")
async def adhoc_get() -> dict:
    """The last case-less run (filled while it runs)."""
    return reputation.state(None)


@router.post("/adhoc")
async def adhoc_start(payload: dict = Body(...)) -> dict:
    """Look ``{"indicators": ["…"]}`` up (``"force": true`` skips the day's cache)."""
    ind = payload.get("indicators") or []
    if not isinstance(ind, list):
        raise HTTPException(status_code=400, detail="indicators must be a list")
    try:
        return reputation.start(None, force=bool(payload.get("force")), extra=[str(x) for x in ind[:500]])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/adhoc")
async def adhoc_stop() -> dict:
    reputation.cancel(None)
    return reputation.state(None)
