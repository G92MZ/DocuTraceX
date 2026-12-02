"""Dynamic analysis tab: the WSL distros a sample could run in."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter

from ..dynamic import hardening, wsl

router = APIRouter(prefix="/api/dynamic", tags=["dynamic"])


@router.get("/distros")
async def list_distros() -> dict:
    """WSL distros on this machine; WSL 1 ones are listed but not selectable."""
    return await asyncio.to_thread(wsl.distros)


@router.get("/distros/{name}/checks")
async def distro_checks(name: str) -> dict:
    """Hardening checks of one distro (read-only); ``ready`` when a sample may run in it."""
    return await asyncio.to_thread(hardening.check, name)
