"""Dynamic analysis tab: the WSL distros a sample could run in."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import tempfile
from pathlib import Path

from fastapi import APIRouter, Body, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import PlainTextResponse

from ..dynamic import hardening, images, pyreleases, queue, runs, setup, wsl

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


@router.get("/pythons")
async def python_versions(refresh: bool = False) -> dict:
    """Python versions the newest image lacks (pinned ones it predates, and new releases of python-build-standalone
    found by the background check that runs with the update check)."""
    return pyreleases.status(runs.pick_image(), force=refresh)


@router.post("/images")
async def create_image(distro: str = Body(..., embed=True)) -> dict:
    """Crear imagen: export a distro that passes every check. Runs in the background."""
    _need_enabled()
    r = await asyncio.to_thread(images.create, distro)
    if not r["started"]:
        raise HTTPException(status_code=409, detail=r["error"])
    return r


@router.delete("/images/{sha}")
async def delete_image(sha: str) -> dict:
    """Delete an image (refused while a run uses it). Runs already done keep their record of it."""
    try:
        info = images.delete(sha)
    except LookupError as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    except (ValueError, OSError) as e:
        raise HTTPException(status_code=409, detail=str(e)) from e
    return {"deleted": info.get("file")}


@router.put("/images/dir")
async def set_images_dir(path: str = Body(..., embed=True)) -> dict:
    """Change the folder images are written to (absolute path)."""
    try:
        return {"dir": str(images.set_images_dir(path))}
    except (ValueError, OSError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


MAX_RESPONSE_FILE = 16 << 20


def _responses(items: list[dict] | None, analysis_id: str = "") -> list[tuple[str, str, bytes]]:
    """Simulated network responses: ``[{"match", "name", "data_b64"}]`` (a file from the analyst's PC) or
    ``{"match", "path"}`` (a file of the case) → ``(match, name, data)``."""
    import base64
    import binascii
    out = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        match = str(it.get("match") or "")
        if it.get("data_b64"):
            try:
                data = base64.b64decode(str(it["data_b64"]), validate=True)
            except (binascii.Error, ValueError) as e:
                raise ValueError("A simulated response file could not be read.") from e
            name = str(it.get("name") or "response")
        elif it.get("path") and analysis_id:
            from ..storage import CasePaths
            root = CasePaths(analysis_id).root.resolve()
            p = (root / str(it["path"])).resolve()
            if root not in p.parents or not p.is_file():
                raise ValueError(f"No such file in the case: {it['path']}")
            data, name = p.read_bytes(), p.name
        else:
            continue
        if len(data) > MAX_RESPONSE_FILE:
            raise ValueError(f"A simulated response file is over {MAX_RESPONSE_FILE >> 20} MB: {name}")
        out.append((match, name, data))
    return runs.clean_responses(out)


def _timeout(minutes: int) -> int:
    return max(1, min(int(minutes or 30), runs.MAX_TIMEOUT // 60)) * 60


@router.post("/runs")
async def run_case_file(analysis_id: str = Body(...), path: str = Body(""), minutes: int = Body(30),
                        image: str = Body(""), memdump: bool = Body(False), export: str = Body(""),
                        with_files: list[str] = Body([]), arguments: str = Body(""),  # noqa: B008
                        names: dict[str, str] = Body({}),  # noqa: B008
                        responses: list[dict] = Body([]),  # noqa: B008
                        builtin_responses: bool = Body(True)) -> dict:
    """Run one file of an existing case (default: its original) in the sandbox. Queued in Tasks. ``with_files``:
    other files of the case placed next to it (its DLLs, data files). ``arguments``: the command line after
    the program (``script.lua``, ``/S``), as the dropper would launch it. ``names``: {case path: name to run it
    under} (the names the dropper gave the files, see ``/plan``). ``responses``: files that answer the
    sample's downloads, ``[{"match": part of the URL / .ext / "" (any), "name", "data_b64"}]`` or ``"path"`` of a
    case file instead of the data. ``builtin_responses``: inert answers by file type (an EXE that does nothing for
    ``.exe``, a script, a ZIP…) for the downloads those files do not answer (default on)."""
    from ..cases import CaseError, get_case
    _need_enabled()
    try:
        rel = path or get_case(analysis_id)["original"]["stored_path"]
        return {"task": queue.start(analysis_id, rel, _timeout(minutes), image=image, memdump=memdump,
                                         export=export, with_files=with_files, arguments=arguments,
                                         names=names, responses=_responses(responses, analysis_id),
                                         builtin_responses=builtin_responses).public()}
    except (ValueError, KeyError, OSError, CaseError) as e:
        raise HTTPException(status_code=400, detail=str(e)) from e


@router.post("/upload")
async def upload_and_run(request: Request, file: UploadFile = File(...), password: str = Form(""),  # noqa: B008
                         unwrap: str = Form("false"), minutes: int = Form(30), static: bool = Form(True),
                         image: str = Form(""), memdump: bool = Form(False), export: str = Form(""),
                         together: bool = Form(False), main: str = Form(""), arguments: str = Form(""),
                         responses: str = Form(""), builtin_responses: bool = Form(True)) -> dict:
    """Upload from the Dynamic tab: the case is marked ``origin: dynamic`` and its file is run. With
    ``unwrap`` every sample inside the archive (password or the usual ones) gets its own case and run. With
    ``together`` the archive is one set: ``main`` (or its only EXE) is run with the other files next to it.
    ``unwrap``: true / false / auto (opened only when it is an archive that just carries samples)."""
    from .. import cases as case_service
    from .. import unwrap as unwrapper
    from ..config import settings
    from ..tasks import manager
    from .cases import _audit_upload, _user

    _need_enabled()
    if image and runs.pick_image(image) is None:
        raise HTTPException(status_code=400, detail="That image is not available any more: pick another one.")
    try:
        answers = _responses(json.loads(responses) if responses.strip() else [])
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e) or "The simulated responses could not be read.") from e
    work = Path(tempfile.mkdtemp(prefix="dtx-dyn-")).resolve()
    try:
        up = work / "upload.bin"
        with up.open("wb") as fh:
            shutil.copyfileobj(file.file, fh)
        items, skipped = [(up, file.filename or "sample", None)], []
        mode = (unwrap or "").strip().lower()
        decided = ""
        if mode == "auto" and not together:
            opened, decided = await asyncio.to_thread(unwrapper.sample_bag, up)
            unwrap = opened
        else:
            unwrap = together or mode in ("true", "1", "on", "yes")
        if unwrap:
            try:
                found, report = await asyncio.to_thread(unwrapper.samples, up, password, work / "x")
            except unwrapper.NotAnArchive:
                if together:
                    raise HTTPException(status_code=400, detail="'Run together' needs an archive with two or more files.") from None
                found, report = None, {}                     # not an archive: the file is the sample
            except (unwrapper.UnwrapError, TimeoutError) as e:
                raise HTTPException(status_code=400, detail=str(e).replace("upload.bin", file.filename or "archive")) from e
            if found is not None:
                skipped = report.get("skipped", [])
                items = [(Path(s["path"]), s["name"], {"archive": file.filename or "archive", "inner": s["inner"],
                                                       "password_source": report.get("password_source", "")})
                         for s in found]
        if together:
            if not unwrap or len(items) < 2 or items[0][2] is None:
                raise HTTPException(status_code=400, detail="'Run together' needs an archive with two or more files.")
            items = [_pick_main(items, main)]
        made = []
        for path, name, src in items:
            others = (src or {}).pop("_others", []) if together else []
            if others:
                src["companions"] = [Path(n2).name for _p2, n2, _s2 in others]
            with path.open("rb") as fh:
                m = await asyncio.to_thread(case_service.create_case, fh, name, uploaded_by=_user(request), unwrapped_from=src, origin="dynamic")
            _audit_upload(request, m, "uploaded a sample to run in the dynamic sandbox")
            if static:
                manager.submit("analyze", m["analysis_id"], name, target="full", cases_dir=settings.cases_dir)
            with_files = []
            if others:                               # the rest of the set, kept in the case next to the sample
                from ..storage import CasePaths
                comp = CasePaths(m["analysis_id"]).root / "companions"
                comp.mkdir(parents=True, exist_ok=True)
                for p2, n2, _s2 in others:
                    dest = comp / (re.sub(r"[^A-Za-z0-9._ -]+", "_", Path(n2).name).strip(" .")[:100] or "file")
                    shutil.copyfile(p2, dest)
                    with_files.append(f"companions/{dest.name}")
            m["task"] = queue.start(m["analysis_id"], m["original"]["stored_path"], _timeout(minutes),
                                    image=image, memdump=memdump, export=export, with_files=with_files,
                                    arguments=arguments, responses=answers,
                                    builtin_responses=builtin_responses).public()
            made.append(m)
        return {"cases": made, "skipped": skipped, "unwrapped": bool(unwrap), "why": decided}
    finally:
        unwrapper.cleanup(work)


def _pick_main(items: list, main: str) -> tuple:
    """The file of the set to run: the one named ``main``, else the only EXE; the others ride in ``src``."""
    def is_exe(p: Path) -> bool:
        d = p.read_bytes()[:4096]
        try:
            e = int.from_bytes(d[0x3C:0x40], "little")
            return d[:2] == b"MZ" and d[e:e + 4] == b"PE\0\0" and not int.from_bytes(d[e + 22:e + 24], "little") & 0x2000
        except (IndexError, ValueError):
            return False
    if main:
        pick = [it for it in items if Path(it[1]).name.lower() == Path(main).name.lower()]
    else:
        pick = [it for it in items if is_exe(it[0])]
    if len(pick) != 1:
        names = ", ".join(Path(it[1]).name for it in items)
        raise HTTPException(status_code=400, detail=(f"Say which file to run (main): {names}" if not main
                                                     else f"{main} is not in the archive: {names}"))
    path, name, src = pick[0]
    src = dict(src or {}, _others=[it for it in items if it is not pick[0]])
    return path, name, src


@router.get("/plan/{analysis_id}")
async def run_plan(analysis_id: str) -> dict:
    """The run as the case's dropper script does it (the program it launches, the files it wrote next to it under
    the names it gave them, the arguments), or ``plan: null``."""
    from ..cases import CaseError, get_case
    from ..dynamic import plan as _plan
    from ..storage import CasePaths
    try:
        get_case(analysis_id)
    except (CaseError, KeyError, ValueError) as e:
        raise HTTPException(status_code=404, detail=str(e)) from e
    return {"plan": _plan.propose(CasePaths(analysis_id))}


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
    if "timeline" not in tr:                      # a run traced before the timeline existed
        from ..dynamic import timeline
        tr["timeline"] = timeline.build(tr)
    return tr


@router.get("/runs/{analysis_id}/{run_id}/timeline.jsonl", response_class=PlainTextResponse)
async def run_timeline(analysis_id: str, run_id: str) -> PlainTextResponse:
    """The run's timeline as JSON lines with Sysmon's field names (EventID, CommandLine, TargetFilename,
    TargetObject…), for Timesketch / a SIEM / next to a case's EVTX. Times are emulated: the order is Sequence."""
    import json as _json
    from ..dynamic import timeline
    from ..storage import CasePaths
    paths = CasePaths(analysis_id)
    tr = dict(queue.traces(paths)).get(run_id)
    if tr is None:
        raise HTTPException(status_code=404, detail="No such dynamic run in this case.")
    run_dir = paths.root / "dynamic" / run_id
    meta: dict = {}
    try:
        meta = _json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        pass
    events = tr.get("timeline") or timeline.build(tr)
    scripts = {}
    for e in events:                              # the PowerShell the run produced, as the script block's text
        f = str(e.get("ScriptBlockFile") or "")
        if e.get("EventID") == 4104 and f and "/" not in f and "\\" not in f and (run_dir / "dumps" / f).is_file():
            scripts[f] = (run_dir / "dumps" / f).read_bytes()[:timeline.MAX_SCRIPT_BLOCK].decode("utf-8", "replace")
    body = timeline.jsonl(events, run_id, str(meta.get("finished_utc") or ""), str(tr.get("tool") or ""),
                          image=Path(str(meta.get("file") or "")).name, scripts=scripts)
    return PlainTextResponse(body, media_type="application/x-ndjson",
                             headers={"Content-Disposition": f'attachment; filename="timeline_{run_id}.jsonl"'})


@router.get("/setup/wslconfig", response_class=PlainTextResponse)
async def setup_wslconfig() -> PlainTextResponse:
    """wslconfig_dtx.ps1: the optional Windows-side settings (.wslconfig), as a download (CRLF for Windows)."""
    return PlainTextResponse(setup.wslconfig_script().replace("\r\n", "\n").replace("\n", "\r\n"),
                             media_type="text/plain",
                             headers={"Content-Disposition": 'attachment; filename="wslconfig_dtx.ps1"'})
