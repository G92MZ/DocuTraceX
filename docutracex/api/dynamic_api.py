"""Dynamic analysis tab: the WSL distros a sample could run in."""

from __future__ import annotations

import asyncio
import shutil
import tempfile
from pathlib import Path

from fastapi import APIRouter, Body, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import PlainTextResponse

from ..dynamic import hardening, images, queue, runs, setup, wsl

router = APIRouter(prefix="/api/dynamic", tags=["dynamic"])


def enabled() -> bool:
    from .. import appsettings
    return bool(appsettings.load().get("dynamic", {}).get("enabled", False))


def _need_enabled() -> None:
    if not enabled():
        raise HTTPException(status_code=409, detail="Dynamic analysis is off: turn it on in the Dynamic tab.")


@router.get("/enabled")
async def get_enabled() -> dict:
    """The Dynamic tab's switch (off by default): nothing runs while it is off."""
    return {"enabled": enabled()}


@router.put("/enabled")
async def set_enabled(on: bool = Body(..., embed=True)) -> dict:
    from .. import appsettings
    data = appsettings.load()
    data.setdefault("dynamic", {})["enabled"] = bool(on)
    appsettings.save(data)
    return {"enabled": enabled()}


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
    _need_enabled()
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


def _timeout(minutes: int) -> int:
    return max(1, min(int(minutes or 30), runs.MAX_TIMEOUT // 60)) * 60


@router.post("/runs")
async def run_case_file(analysis_id: str = Body(...), path: str = Body(""), minutes: int = Body(30),
                        image: str = Body(""), memdump: bool = Body(False), export: str = Body("")) -> dict:
    """Run one file of an existing case (default: its original) in the sandbox. Queued in Tasks."""
    from ..cases import CaseError, get_case
    _need_enabled()
    try:
        rel = path or get_case(analysis_id)["original"]["stored_path"]
        return {"task": queue.start(analysis_id, rel, _timeout(minutes), image=image, memdump=memdump,
                                         export=export).public()}
    except (ValueError, KeyError, OSError, CaseError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.post("/upload")
async def upload_and_run(request: Request, file: UploadFile = File(...), password: str = Form(""),  # noqa: B008
                         unwrap: bool = Form(False), minutes: int = Form(30), static: bool = Form(True),
                         image: str = Form(""), memdump: bool = Form(False), export: str = Form("")) -> dict:
    """Upload from the Dynamic tab: the case is marked ``origin: dynamic`` and its file is run. With
    ``unwrap`` every sample inside the archive (password or the usual ones) gets its own case and run."""
    from .. import cases as case_service
    from .. import unwrap as unwrapper
    from ..config import settings
    from ..tasks import manager
    from .cases import _audit_upload, _user

    _need_enabled()
    if image and runs.pick_image(image) is None:
        raise HTTPException(status_code=400, detail="That image is not available any more: pick another one.")
    work = Path(tempfile.mkdtemp(prefix="dtx-dyn-"))
    try:
        up = work / "upload.bin"
        with up.open("wb") as fh:
            shutil.copyfileobj(file.file, fh)
        items, skipped = [(up, file.filename or "sample", None)], []
        if unwrap:
            try:
                found, report = unwrapper.samples(up, password, work / "x")
            except unwrapper.UnwrapError as e:
                raise HTTPException(status_code=400, detail=str(e).replace("upload.bin", file.filename or "archive")) from e
            skipped = report.get("skipped", [])
            items = [(Path(s["path"]), s["name"], {"archive": file.filename or "archive", "inner": s["inner"],
                                                   "password_source": report.get("password_source", "")})
                     for s in found]
        made = []
        for path, name, src in items:
            with path.open("rb") as fh:
                m = case_service.create_case(fh, name, uploaded_by=_user(request), unwrapped_from=src, origin="dynamic")
            _audit_upload(request, m, "uploaded a sample to run in the dynamic sandbox")
            if static:
                manager.submit("analyze", m["analysis_id"], name, target="full", cases_dir=settings.cases_dir)
            m["task"] = queue.start(m["analysis_id"], m["original"]["stored_path"], _timeout(minutes),
                                    image=image, memdump=memdump, export=export).public()
            made.append(m)
        return {"cases": made, "skipped": skipped}
    finally:
        unwrapper.cleanup(work)


@router.get("/runs/{analysis_id}")
async def case_runs(analysis_id: str) -> dict:
    """Dynamic runs stored in a case."""
    return {"runs": queue.listing(analysis_id)}


@router.get("/runs/{analysis_id}/{run_id}/trace")
async def run_trace(analysis_id: str, run_id: str) -> dict:
    """The full trace of one run (API calls, highlights, files, registry, network, dumps, IOCs)."""
    from ..storage import CasePaths
    tr = dict(queue.traces(CasePaths(analysis_id))).get(run_id)
    if tr is None:
        raise HTTPException(status_code=404, detail="No such dynamic run in this case.")
    return tr


@router.get("/setup/wslconfig", response_class=PlainTextResponse)
async def setup_wslconfig() -> PlainTextResponse:
    """wslconfig_dtx.ps1: the optional Windows-side settings (.wslconfig), as a download (CRLF for Windows)."""
    return PlainTextResponse(setup.wslconfig_script().replace("\r\n", "\n").replace("\n", "\r\n"),
                             media_type="text/plain",
                             headers={"Content-Disposition": 'attachment; filename="wslconfig_dtx.ps1"'})
