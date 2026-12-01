"""Dynamic analysis tab: the WSL distros a sample could run in."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter

from ..dynamic import wsl

router = APIRouter(prefix="/api/dynamic", tags=["dynamic"])


@router.get("/distros")
async def list_distros() -> dict:
    """WSL distros on this machine; WSL 1 ones are listed but not selectable."""
    return await asyncio.to_thread(wsl.distros)
