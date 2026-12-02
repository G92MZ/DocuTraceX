"""Dynamic analysis tab: the WSL distros a sample could run in."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Body, HTTPException
from fastapi.responses import PlainTextResponse

from ..dynamic import hardening, images, setup, wsl

router = APIRouter(prefix="/api/dynamic", tags=["dynamic"])


@router.get("/distros")
async def list_distros() -> dict:
    """WSL distros on this machine; WSL 1 ones are listed but not selectable."""
    return await asyncio.to_thread(wsl.distros)


@router.get("/distros/{name}/checks")
async def distro_checks(name: str) -> dict:
    """Hardening checks of one distro (read-only); ``ready`` when a sample may run in it."""
    return await asyncio.to_thread(hardening.check, name)


@router.get("/setup")
async def setup_steps() -> dict:
    """How to prepare a sandbox distro."""
    return setup.steps()


@router.get("/setup/script", response_class=PlainTextResponse)
async def setup_script() -> PlainTextResponse:
    """prepare_dtx.sh, as a download (LF line endings, it runs in Linux)."""
    return PlainTextResponse(setup.script(), media_type="text/x-shellscript",
                             headers={"Content-Disposition": 'attachment; filename="prepare_dtx.sh"'})


@router.get("/images")
async def list_images() -> dict:
    """Images created, where they are kept and the export in progress (with bytes written so far)."""
    return images.status()


@router.post("/images")
async def create_image(distro: str = Body(..., embed=True)) -> dict:
    """Crear imagen: export a distro that passes every check. Runs in the background."""
    r = await asyncio.to_thread(images.create, distro)
    if not r["started"]:
        raise HTTPException(status_code=409, detail=r["error"])
    return r


@router.put("/images/dir")
async def set_images_dir(path: str = Body(..., embed=True)) -> dict:
    """Change the folder images are written to (absolute path)."""
    try:
        return {"dir": str(images.set_images_dir(path))}
    except (ValueError, OSError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
