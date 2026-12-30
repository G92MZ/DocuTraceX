"""Case API endpoints: upload (create), list, read, components and marks."""

from __future__ import annotations

import asyncio
import shutil
from pathlib import Path

from fastapi import APIRouter, Body, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import JSONResponse

from .. import analyze as analysis
from .. import cases as case_service
from .. import marks as marks_service
from ..config import settings
from ..errors import CaseError
from re import error as re_error

router = APIRouter(prefix="/api/cases", tags=["cases"])


def _verdict_now(paths, analysis_id: str) -> dict:
    """The verdict after a mark, with the story that goes with it."""
    from .. import story, verdict
    v = verdict.remember(paths)
    return {**v, "story": story.of_case(paths, case_service.get_case(analysis_id)["original"]["filename"], v["level"])}


def _load_findings_with_marks(analysis_id: str) -> dict:
    """Consolidated findings for a case, each enriched with its mark."""
    from ..storage import CasePaths, read_json

    paths = CasePaths(analysis_id)
    findings = marks_service.case_findings(paths)
    return marks_service.apply(findings, marks_service.read_marks(paths))


def _save_unlock(analysis_id: str, **changes) -> dict:
    """Update the case's unlock options — ``password`` (the analyst's) and
    ``wordlist`` (try every word of the email). Stored in the case folder,
    apart from case.json, so they aren't served with it."""
    from ..storage import CasePaths, read_json, write_json

    paths = CasePaths(analysis_id)
    data = read_json(paths.password) or {}
    data.update(changes)
    data = {k: v for k, v in data.items() if v}
    if data:
        write_json(paths.password, data)
    else:
        paths.password.unlink(missing_ok=True)
    return data


def _save_password(analysis_id: str, password: str) -> None:
    _save_unlock(analysis_id, password=password)


def _user(request: Request) -> str:
    return getattr(request.state, "user", "") or ""


def _audit_upload(request: Request, manifest: dict, what: str) -> None:
    from .. import audit
    audit.record(_user(request), what, case=manifest["analysis_id"],
                 addr=request.client.host if request.client else "",
                 request=f"{request.method} {request.url.path}", status=201,
                 detail=manifest["original"]["filename"])


@router.post("")
async def create_case(request: Request, file: UploadFile = File(...), password: str = Form(""),
                      engines: str = Form("")) -> JSONResponse:
    """Upload a file, create a case, and queue its analysis (runs in the
    background worker — one analysis per instance, the rest queued).
    ``password`` (optional) unlocks an encrypted document/archive. ``engines``
    ("yara,ml,c2", or "all") also runs those on-demand engines in this analysis."""
    from ..analyze import ON_DEMAND, set_case_engines
    from ..tasks import manager

    manifest = await asyncio.to_thread(case_service.create_case, file.file, file.filename or "upload.bin", uploaded_by=_user(request))
    _audit_upload(request, manifest, "uploaded a file for analysis")
    if password:
        _save_password(manifest["analysis_id"], password)
    want = ON_DEMAND if engines.strip().lower() == "all" else [e for e in engines.lower().split(",") if e in ON_DEMAND]
    if want:
        set_case_engines(manifest["analysis_id"], want)
    task = manager.submit("analyze", manifest["analysis_id"],
                          manifest["original"]["filename"], target="full",
                          cases_dir=settings.cases_dir)
    manifest["task"] = task.public()
    return JSONResponse(status_code=201, content=manifest)


@router.post("/text")
async def create_text_case(request: Request, payload: dict = Body(...)) -> JSONResponse:
    """New analysis → Paste text: ``{text, kind, name, engines, tool}``. The text becomes a file of its kind (``auto`` works it out,
    and opens a block of base64 or hexadecimal) and a case like any upload. ``tool``: only that engine, as in ``/quick``."""
    import io

    from .. import pasted
    from ..analyze import ON_DEMAND, set_case_engines
    from ..tasks import manager

    tool = str(payload.get("tool") or "")
    if tool and tool not in case_service.QUICK_TOOLS:
        raise HTTPException(status_code=400, detail=f"tool must be one of {', '.join(case_service.QUICK_TOOLS)}")
    try:
        made = pasted.to_file(str(payload.get("text") or ""), str(payload.get("kind") or "auto"), str(payload.get("name") or ""))
    except pasted.PasteError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    manifest = await asyncio.to_thread(case_service.create_case, io.BytesIO(made["data"]), made["name"], uploaded_by=_user(request),
                                       pasted=made["info"], quick={"tool": tool, "extract": False} if tool else None)
    _audit_upload(request, manifest, "analysed a pasted text")
    aid, name = manifest["analysis_id"], manifest["original"]["filename"]
    if tool:
        task = manager.submit("rerun_module", aid, name, target=tool, cases_dir=settings.cases_dir) if tool != "hex" else None
    else:
        if str(payload.get("engines") or "").strip().lower() == "all":
            set_case_engines(aid, ON_DEMAND)
        task = manager.submit("analyze", aid, name, target="full", cases_dir=settings.cases_dir)
    return JSONResponse(status_code=201, content={**case_service.get_case(aid), "task": {"id": task.id} if task else None})


@router.post("/unwrap")
async def create_unwrapped_cases(request: Request, file: UploadFile = File(...), password: str = Form(""),
                                 engines: str = Form("")) -> JSONResponse:
    """New analysis → Unwrap: the archive only carries the samples (a MalwareBazaar ZIP, a RAR of ZIPs).
    Every file inside — archives inside it opened too, with the same passwords (``infected`` and the
    usual ones are tried) — becomes its own case, as if it had been uploaded on its own; the archive
    itself does not become a case."""
    import tempfile

    from .. import unwrap
    from ..analyze import ON_DEMAND, set_case_engines
    from ..tasks import manager

    work = Path(tempfile.mkdtemp(prefix="dtx-unwrap-")).resolve()
    try:
        arc = work / "archive.bin"
        with arc.open("wb") as fh:
            shutil.copyfileobj(file.file, fh)
        try:
            found, report = await asyncio.to_thread(unwrap.samples, arc, password, work / "x")
        except (unwrap.UnwrapError, TimeoutError) as exc:
            raise HTTPException(status_code=400, detail=str(exc).replace("archive.bin", file.filename or "archive")) from exc
        want = ON_DEMAND if engines.strip().lower() == "all" else [e for e in engines.lower().split(",") if e in ON_DEMAND]
        made = []
        for s in found:
            src = {"archive": file.filename or "archive", "inner": s["inner"],
                   "password_source": report.get("password_source", "")}
            with Path(s["path"]).open("rb") as fh:
                m = await asyncio.to_thread(case_service.create_case, fh, s["name"], uploaded_by=_user(request), unwrapped_from=src)
            _audit_upload(request, m, f"uploaded a sample unwrapped from {file.filename or 'an archive'}")
            if want:
                set_case_engines(m["analysis_id"], want)
            m["task"] = manager.submit("analyze", m["analysis_id"], m["original"]["filename"], target="full",
                                       cases_dir=settings.cases_dir).public()
            made.append(m)
        return JSONResponse(status_code=201, content={"cases": made, "skipped": report.get("skipped", []),
                                                      "archive": file.filename, "kind": report.get("kind")})
    finally:
        unwrap.cleanup(work)


@router.post("/quick")
async def create_quick_case(request: Request, file: UploadFile = File(...), tool: str = Form(...),
                            extract: bool = Form(False)) -> JSONResponse:
    """Quick analysis from an engine tab (YARA, Machine Learning, C2, Hex): a
    light case that runs only that engine — not the full pipeline. ``extract``
    first runs the full analysis so the engine also sees what the file carries
    (attachments, resources, decrypted stages). Hex runs nothing: it only
    stores the file to view it."""
    from ..tasks import manager

    if tool not in case_service.QUICK_TOOLS:
        raise HTTPException(status_code=400, detail=f"tool must be one of {', '.join(case_service.QUICK_TOOLS)}")
    manifest = await asyncio.to_thread(case_service.create_case, file.file, file.filename or "upload.bin",
                                       quick={"tool": tool, "extract": extract and tool != "hex"},
                                       uploaded_by=_user(request))
    _audit_upload(request, manifest, f"analysed a loose file ({tool})")
    aid, name = manifest["analysis_id"], manifest["original"]["filename"]
    tasks = []
    if extract and tool != "hex":
        tasks.append(manager.submit("analyze", aid, name, target="full", cases_dir=settings.cases_dir))
    if tool != "hex":
        tasks.append(manager.submit("rerun_module", aid, name, target=tool, cases_dir=settings.cases_dir))
    manifest["tasks"] = [t.public() for t in tasks]
    manifest["task"] = manifest["tasks"][-1] if tasks else None
    return JSONResponse(status_code=201, content=manifest)


@router.get("")
async def list_cases() -> list[dict]:
    """List case summaries, newest first."""
    return case_service.list_cases()


@router.get("/{analysis_id}")
async def get_case(analysis_id: str) -> dict:
    """Read a case manifest."""
    try:
        return case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.delete("/{analysis_id}")
async def delete_case(analysis_id: str, request: Request) -> dict:
    """Delete a case and its folder, for good (admin only: ``authmw.py``)."""
    from .. import retention
    from ..errors import StorageError
    try:
        name = await asyncio.to_thread(retention.delete_now, analysis_id)
    except (CaseError, StorageError, ValueError) as exc:
        raise HTTPException(status_code=404, detail="Case not found.") from exc
    except retention.Busy as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    request.state.audit_detail = name
    return {"deleted": analysis_id}


@router.get("/{analysis_id}/components")
async def get_components(analysis_id: str) -> JSONResponse:
    """Return the component/relationship analysis for a case (OOXML for now)."""
    from .. import attackview, behaviours, story, verdict
    from ..storage import CasePaths, read_json

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    ran = (manifest.get("analysis") or {}).get("modules_run", [])
    modules: dict = {}
    for module in ran:
        data = read_json(paths.subresult(module))
        if data is not None:
            modules[module] = data
    ds = read_json(paths.subresult("domainsim"))     # derived after the IOCs, not a "ran" module
    if ds is not None:
        modules["domainsim"] = ds
    if modules.get("ml"):
        from ..ml import family_info
        modules["ml"] = family_info.enrich(modules["ml"])
    from ..dynamic.queue import with_dynamic_iocs
    iocs = with_dynamic_iocs(paths, read_json(paths.subresult("iocs")))
    if modules.get("yara"):                          # the file of the case each scanned object belongs to
        from ..objects import file_groups
        y = modules["yara"]
        modules["yara"] = {**y, "groups": file_groups(modules, [e.get("file") or "original" for k in ("scanned", "clean") for e in y.get(k) or []])}
    marked = _load_findings_with_marks(analysis_id)
    # every YARA hit with its mark, for the YARA tab (unmarked ones are not findings)
    triage = marks_service.apply(
        [f for f in marks_service.case_findings(paths, include_unreviewed_yara=True)
         if marks_service.is_triage_only(f)], marks_service.read_marks(paths))
    # plain JSON encoder: pydantic's refuses results nested deeper than its limit ("Circular reference
    # detected (depth exceeded)") — a long chain of stages / recipes can be that deep
    behaviours.add(marked["findings"])
    steps_run = (read_json(paths.summary) or {}).get("steps")
    adds_up = verdict.build(marked["findings"], modules, steps_run)
    adds_up["story"] = story.build(marked["findings"], modules, steps_run, manifest["original"]["filename"], adds_up["level"])
    return JSONResponse(content={
        "yara_findings": [f for f in triage["findings"] if f.get("source") != "ml"],
        "ml_findings": [f for f in triage["findings"] if f.get("source") == "ml"],
        "analysis_id": analysis_id,
        "filename": manifest["original"]["filename"],
        "state": manifest.get("state"),
        "isolation": (manifest.get("analysis") or {}).get("isolation"),
        "modules": modules,
        "iocs": iocs,
        "findings": marked["findings"],
        "behaviours": behaviours.titles(marked["findings"]),
        "attack": attackview.build(marked["findings"], modules),
        "verdict": adds_up,
        "marks_counts": marked["counts"],
        "marks_orphans": marked["orphans"],
    })


@router.get("/{analysis_id}/nested/{view_id}/components")
async def get_nested_components(analysis_id: str, view_id: str) -> JSONResponse:
    """A nested child's own analysis, shaped like ``/components`` so the UI can
    open it like a case (its tabs), plus its place in the tree."""
    import re as _re

    from .. import attackview, behaviours, exceptions, story, verdict
    from .. import nested as nested_mod
    from ..storage import CasePaths, read_json

    if not _re.fullmatch(r"[0-9a-f]{16}-[0-9a-f]{6}", view_id):
        raise HTTPException(status_code=400, detail="bad view id")
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    view = read_json(nested_mod.view_path(paths, view_id))
    if not view:
        raise HTTPException(status_code=404, detail="nested view not found (re-analyse the case)")
    # the child's own children, as its Nested tab
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []

    def find(nodes):  # noqa: ANN001, ANN202
        for n in nodes:
            if n.get("view_id") == view_id:
                return n
            hit = find(n.get("children") or [])
            if hit:
                return hit
        return None
    node = find(tree) or {}
    modules = dict(view.get("modules") or {})
    # nested keeps an Office child's semantic result as "office": expose it
    # under its format (word/excel/powerpoint), the key the case view uses
    off = modules.get("office")
    if isinstance(off, dict) and off.get("format") in ("word", "excel", "powerpoint"):
        modules.setdefault(off["format"], off)
    if "file" not in modules:
        # the file itself, always (a child with no module result of its own is still a file:
        # its type, size, hashes, folder and Hex)
        size = node.get("size_bytes", node.get("size"))
        sha = view.get("sha256") or node.get("sha256")
        read_as = node.get("read_as")
        note = node.get("note") or (f"Read as {read_as}: its IOCs are in the IOCs tab." if read_as else
                                    "No analyser has more to show for this file than the file itself.")
        modules["file"] = {"module": "file", "filename": view.get("filename") or node.get("filename"),
                           "stored_path": view.get("stored_path") or node.get("stored_path"),
                           "size_bytes": size, "detected_name": node.get("format") or view.get("kind") or node.get("kind"),
                           "hashes": {"sha256": sha} if sha else {}, "note": note, "nested_minimal": True}
    if node.get("children"):
        modules["nested"] = {"module": "nested", "tree": node["children"],
                             "counts": {"nodes": len(node["children"])}}
    # YARA runs once for the whole case (every file under extracted/), so a child has no YARA
    # result of its own: show the case's hits on THIS child's file, with the case's marks.
    stored = view.get("stored_path") or node.get("stored_path") or ""
    yara_view, yara_findings = _yara_for_file(analysis_id, paths, stored)
    if yara_view:
        modules["yara"] = yara_view
    # nested findings carry "tool"; the findings table reads "source"
    findings = [{**f, "source": f.get("source") or f.get("tool") or "nested"} for f in view.get("findings") or []]
    findings = exceptions.apply(paths, findings, place=f"nested:{view.get('chain') or view.get('filename') or ''}")
    behaviours.add(findings)
    adds_up = verdict.build(findings, modules)
    adds_up["story"] = {**story.build([{**f, "location": ""} for f in findings], modules, None, str(view.get("filename") or ""), adds_up["level"]), "not_run": []}
    return JSONResponse(content={         # plain encoder, as in get_components
        "analysis_id": analysis_id, "view_id": view_id, "nested_view": True,
        "filename": view.get("filename"), "chain": view.get("chain"), "kind": view.get("kind"),
        "state": "nested", "modules": modules, "iocs": view.get("iocs"),
        "findings": findings, "behaviours": behaviours.titles(findings), "attack": attackview.build(findings, {k: v for k, v in modules.items() if k != "nested"}),
        "verdict": adds_up,
        "yara_findings": yara_findings,
    })


def _norm_rel(p: str) -> str:
    return (p or "").replace("\\", "/").lstrip("./").lower()


def _yara_for_file(analysis_id: str, paths, stored_path: str) -> tuple[dict | None, list[dict]]:  # noqa: ANN001
    """The case's YARA result narrowed to one stored file (a nested child), plus the YARA findings
    (with their marks) for those hits. ``(None, [])`` when YARA did not run or the file has no hits
    — and also when it ran but this file has no match, a view with 0 matches so the tab says so."""
    from ..storage import read_json

    yara = read_json(paths.subresult("yara"))
    if not yara or not yara.get("rule_count") or not stored_path:
        return None, []
    want = _norm_rel(stored_path)
    # stored_path in yara.json is relative to the case root (extracted_dir.parent), like nested's.
    hits = [s for s in yara.get("scanned") or []
            if _norm_rel(s.get("stored_path") or s.get("file") or "") == want]
    ids = {m.get("finding_id") for s in hits for m in s.get("matches") or [] if m.get("finding_id")}
    sub = {k: v for k, v in yara.items() if k not in ("scanned", "clean", "findings", "counts", "match_count")}
    keys = {f"{m.get('namespace', '')}:{m.get('rule')}" for s in hits for m in s.get("matches") or []}
    sub["rules_info"] = {k: v for k, v in (yara.get("rules_info") or {}).items() if k in keys}
    sub.update(scanned=hits, match_count=sum(len(s.get("matches") or []) for s in hits),
               files_scanned=1, scope="file", scope_path=stored_path)
    sub["counts"] = {"findings": len(ids)}
    if not ids:
        return sub, []
    triage = marks_service.apply(
        [f for f in marks_service.case_findings(paths, include_unreviewed_yara=True)
         if marks_service.is_triage_only(f) and f.get("source") != "ml" and f.get("id") in ids],
        marks_service.read_marks(paths))
    return sub, triage["findings"]


@router.get("/{analysis_id}/mdreport")
def md_report(analysis_id: str) -> dict:
    """The case as Markdown, one section per part (summary, findings, IOCs, stages,
    decrypted, code, .NET, ML, C2, network, raw modules) — to paste into an LLM."""
    from .. import mdreport
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"sections": mdreport.build(analysis_id)}


@router.get("/{analysis_id}/mdreport/sections")
def md_report_sections(analysis_id: str):
    """Just the list of sections (instant) — the page then asks for each one on its own."""
    from .. import mdreport
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"sections": mdreport.sections()}


@router.get("/{analysis_id}/mdreport/section/{section}")
def md_report_section(analysis_id: str, section: str, refresh: bool = False):
    """One section of the export, cached until the case changes (``refresh`` rebuilds it)."""
    from .. import mdreport
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    rec = mdreport.build_one(analysis_id, section, refresh=refresh)
    if rec is None:
        raise HTTPException(status_code=404, detail="no such section")
    return rec


@router.get("/{analysis_id}/mdreport.md")
def md_report_file(analysis_id: str, section: str | None = None, all: bool = False):  # noqa: A002
    """The Markdown export (or one ``section``) as a .md download. Without ``all`` the raw-output sections
    (FLOSS, tool outputs, complete content, code files, raw modules) are left out; the .zip has everything."""
    from fastapi.responses import Response

    from .. import mdreport
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if section:
        rec = mdreport.build_one(analysis_id, section)
        if rec is None:
            raise HTTPException(status_code=404, detail="no such section")
        md = rec["markdown"]
    else:
        md = mdreport.full(analysis_id, cached=True, heavy=all)
    from pathlib import Path as _P
    stem = _P(manifest["original"]["filename"]).stem or analysis_id
    name = f"{analysis_id}_{stem}{'_' + section if section else ''}.md"
    return Response(md, media_type="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/{analysis_id}/mdreport.zip")
def md_report_zip(analysis_id: str):
    """The whole Markdown export plus every complete output on its own: each tool's whole output
    (results/tool_output: FLOSS's every string included) and every script recovered (extracted/code)."""
    import io
    import zipfile
    from pathlib import Path as _P

    from fastapi.responses import Response

    from .. import mdreport
    from ..storage import CasePaths
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    stem = _P(manifest["original"]["filename"]).stem or analysis_id
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"{analysis_id}_{stem}.md", mdreport.full(analysis_id, cached=True))
        for sub, arc in ((paths.results_dir / "tool_output", "tool_output"), (paths.extracted_dir / "code", "code")):
            if sub.is_dir():
                for f in sorted(p for p in sub.rglob("*") if p.is_file()):
                    z.write(f, f"{arc}/{f.relative_to(sub).as_posix()}")
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{analysis_id}_{stem}_report.zip"'})


def _one_page(analysis_id: str, defang: bool) -> dict:
    from .. import onepage
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return onepage.build(analysis_id, manifest, defang)


@router.get("/{analysis_id}/triage")
def triage(analysis_id: str) -> dict:
    """An email case in one small answer, for a script: verdict, why, indicators and whether it can be closed (``mailtriage``)."""
    from .. import mailtriage
    from ..storage import CasePaths
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return mailtriage.build(CasePaths(analysis_id))


@router.get("/{analysis_id}/onepage")
def one_page(analysis_id: str, defang: bool = True):
    """The case on one page, to print or read."""
    from fastapi.responses import HTMLResponse

    from .. import onepage
    return HTMLResponse(content=onepage.page(_one_page(analysis_id, defang)))


@router.get("/{analysis_id}/onepage/copy")
def one_page_copy(analysis_id: str, defang: bool = True) -> dict:
    """The same page to paste in a ticket: ``html`` keeps its format, ``markdown`` is text."""
    from .. import onepage
    d = _one_page(analysis_id, defang)
    return {"html": onepage.fragment(d), "markdown": onepage.markdown(d)}


@router.post("/{analysis_id}/ruledrafts")
def rule_drafts(analysis_id: str, request: Request) -> dict:
    """Drafts of Sigma (with its CrowdStrike query) and YARA rules from the case, tried. Nothing is kept."""
    from .. import appsettings, ruledraft
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return ruledraft.build(analysis_id, manifest, _user(request), appsettings.rule_settings())


@router.get("/{analysis_id}/report")
async def case_report(analysis_id: str, iocs: str = "marked"):
    """Render a self-contained HTML report for the case (printable to PDF)."""
    from fastapi.responses import HTMLResponse

    from .. import report as report_mod

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    html = report_mod.build_report_html(analysis_id, cases_dir=settings.cases_dir, all_iocs=(iocs == "all"))
    # Persist a copy under reports/ as the single current report for the case.
    try:
        from ..storage import CasePaths
        paths = CasePaths(analysis_id)
        paths.reports_dir.mkdir(parents=True, exist_ok=True)
        (paths.reports_dir / "report.html").write_text(html, encoding="utf-8")
    except OSError:
        pass
    return HTMLResponse(content=html)


@router.get("/{analysis_id}/yara.csv")
async def case_yara_csv(analysis_id: str):
    """Download every YARA match of the case as CSV (one row per matched
    string; UTF-8 with BOM; dynamic meta_* columns)."""
    from fastapi.responses import Response

    from .. import yara_csv

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    data = yara_csv.csv_bytes(analysis_id, cases_dir=settings.cases_dir)
    name = yara_csv.filename_for(manifest["original"]["filename"])
    return Response(content=data, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/{analysis_id}/ml.csv")
async def case_ml_csv(analysis_id: str):
    """Download the case's Machine Learning results as CSV (one row per scored
    object; UTF-8 with BOM)."""
    from fastapi.responses import Response

    from .. import ml_csv

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    data = ml_csv.csv_bytes(analysis_id, cases_dir=settings.cases_dir)
    name = ml_csv.filename_for(manifest["original"]["filename"])
    return Response(content=data, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/{analysis_id}/c2.csv")
async def case_c2_csv(analysis_id: str):
    """Download the case's C2 / implant configurations as CSV (UTF-8 with BOM)."""
    from fastapi.responses import Response

    from .. import c2_csv

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    data = c2_csv.csv_bytes(analysis_id, cases_dir=settings.cases_dir)
    name = c2_csv.filename_for(manifest["original"]["filename"])
    return Response(content=data, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/{analysis_id}/attack.json")
async def case_attack_layer(analysis_id: str):
    """The case's ATT&CK techniques as a layer for ATT&CK Navigator."""
    from fastapi.responses import Response

    from .. import attackview

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    data, name = attackview.layer_bytes(analysis_id, manifest)
    return Response(content=data, media_type="application/json", headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.post("/{analysis_id}/iocs/export")
async def case_iocs_export(analysis_id: str, payload: dict = Body(default={})):
    """The case's indicators as ``txt``, ``csv`` or ``stix`` (2.1). ``{format, scope: shown | marked | all, items: [[type, value]…]
    (what the page shows), defang}``. ``X-Count`` says how many went out."""
    from fastapi.responses import Response

    from .. import iocexport

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    fmt = str(payload.get("format") or "csv")
    try:
        data, name, n = iocexport.export(analysis_id, manifest, fmt, str(payload.get("scope") or "all"), payload.get("items") or [],
                                         bool(payload.get("defang", True)), cases_dir=settings.cases_dir)
    except iocexport.ExportError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(content=data, media_type=iocexport.FORMATS[fmt][0],
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "X-Count": str(n)})


@router.get("/{analysis_id}/c2/runs/{run_id}/{name}")
async def case_c2_raw(analysis_id: str, run_id: str, name: str):
    """One RAW record of a C2 run (every extractor's untouched output for one
    object), or a re-interpretation written next to it."""
    import re as _re

    from fastapi.responses import FileResponse

    from ..c2 import RUNS_DIR

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if not _re.fullmatch(r"[\w-]{1,64}", run_id) or not _re.fullmatch(r"[\w.-]{1,80}\.json", name):
        raise HTTPException(status_code=400, detail="bad run or record name")
    f = settings.cases_dir / analysis_id / "results" / RUNS_DIR / run_id / name
    if not f.is_file():
        raise HTTPException(status_code=404, detail="no such RAW record")
    return FileResponse(f, media_type="application/json", filename=f"c2_{run_id}_{name}")


@router.post("/{analysis_id}/c2/reinterpret")
async def case_c2_reinterpret(analysis_id: str, run: str | None = None) -> dict:
    """Re-read a C2 run's RAW records with the current parsers (nothing is run
    again; the RAW is untouched; the earlier interpretation is kept)."""
    from .. import c2 as c2_mod

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        return c2_mod.reinterpret(settings.cases_dir / analysis_id, run)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/{analysis_id}/marks")
async def get_marks(analysis_id: str) -> dict:
    """Return the case's findings each enriched with its mark, plus counts."""
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    marked = _load_findings_with_marks(analysis_id)
    return {
        "analysis_id": analysis_id,
        "filename": manifest["original"]["filename"],
        "state": manifest.get("state"),
        "states": list(marks_service.STATES),
        "findings": marked["findings"],
        "counts": marked["counts"],
        "orphans": marked["orphans"],
    }


def _safe_target(analysis_id: str, rel: str):
    """Resolve a case-relative path and ensure it stays inside the case folder."""
    from ..storage import CasePaths

    paths = CasePaths(analysis_id)
    root = paths.root.resolve()
    target = (paths.root / (rel or "")).resolve()
    if target != root and root not in target.parents:
        raise HTTPException(status_code=400, detail="Path escapes the case directory")
    if not target.exists():
        raise HTTPException(status_code=404, detail="File not found")
    return target


@router.post("/{analysis_id}/reveal")
async def reveal_path(analysis_id: str, payload: dict = Body(...)) -> dict:
    """Open the extracted file's containing folder in the OS file manager.

    Local tool only: this acts on the machine running the web app.
    """
    import subprocess
    import sys

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    target = _safe_target(analysis_id, str(payload.get("path", "")))
    try:
        if sys.platform.startswith("win"):
            subprocess.run(["explorer", f"/select,{target}"], check=False)  # non-zero on success
        elif sys.platform == "darwin":
            subprocess.run(["open", "-R", str(target)], check=False)
        else:
            subprocess.run(["xdg-open", str(target.parent)], check=False)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Could not open file manager: {exc}") from exc
    return {"opened": True, "path": str(target)}


@router.get("/{analysis_id}/file")
async def download_file(analysis_id: str, path: str):
    """Download an extracted file (fallback when the file manager isn't local)."""
    from fastapi.responses import FileResponse

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    target = _safe_target(analysis_id, path)
    if not target.is_file():
        raise HTTPException(status_code=400, detail="Not a file")
    return FileResponse(str(target), filename=target.name,
                        media_type="application/octet-stream")


# --- Hex tab ---------------------------------------------------------------------

def _hex_target(analysis_id: str, path: str):
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    target = _safe_target(analysis_id, path)
    if not target.is_file():
        raise HTTPException(status_code=400, detail="Not a file")
    return target


@router.get("/{analysis_id}/hex/files")
async def hex_files(analysis_id: str) -> dict:
    """Every file of the case that the Hex tab can open."""
    from .. import hexview
    from ..storage import CasePaths, read_json
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    orig = (manifest.get("original") or {}).get("stored_path") or ""
    return {"files": hexview.list_files(paths.root, tree, orig)}


@router.get("/{analysis_id}/hex/read")
async def hex_read(analysis_id: str, path: str, offset: int = 0, length: int = 4096) -> dict:
    from .. import hexview
    return hexview.read(_hex_target(analysis_id, path), offset, length)


@router.get("/{analysis_id}/hex/entropy")
async def hex_entropy(analysis_id: str, path: str) -> dict:
    from .. import hexview
    return await asyncio.to_thread(hexview.entropy, _hex_target(analysis_id, path))


@router.get("/{analysis_id}/hex/search")
async def hex_search(analysis_id: str, path: str, q: str, mode: str = "hex", start: int = 0,
                     ignore_case: bool = False) -> dict:
    from .. import hexview
    target = _hex_target(analysis_id, path)
    try:
        return await asyncio.to_thread(hexview.search, target, mode, q, start, hexview.MAX_HITS, ignore_case)
    except (ValueError, re_error) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{analysis_id}/hex/regions")
async def hex_regions(analysis_id: str, path: str = Query(...)) -> dict:
    """Structures of the file (PE headers / sections / directories / overlay,
    ELF headers / sections) for colouring and jumps."""
    from .. import hexview
    return {"regions": await asyncio.to_thread(hexview.structures, _hex_target(analysis_id, path))}


@router.get("/{analysis_id}/hex/decode")
async def hex_decode(analysis_id: str, path: str = Query(...), offset: int = Query(0, ge=0),
                     length: int = Query(..., ge=1), recipe: str = Query("")) -> dict:
    """Decode a selection with a recipe (``base64 | xor 41 | zlib``…): preview only."""
    from .. import hexview
    target = _hex_target(analysis_id, path)
    try:
        return await asyncio.to_thread(hexview.decode_preview, target, offset, length, recipe)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/{analysis_id}/hex/extracts")
async def hex_extracts(analysis_id: str) -> dict:
    from .. import hexview
    from ..storage import CasePaths
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"extracts": hexview.load_extracts(CasePaths(analysis_id).root)}


@router.post("/{analysis_id}/hex/extract")
async def hex_extract(analysis_id: str, payload: dict = Body(...)) -> dict:
    """Keep a selection (raw or decoded) as a nested child: recorded in the case
    and analysed by a re-analysis (queued here), like any extracted file."""
    from .. import hexview
    from ..storage import CasePaths
    from ..tasks import manager

    path = str(payload.get("path") or "")
    target = _hex_target(analysis_id, path)
    paths = CasePaths(analysis_id)
    try:
        rel = target.resolve().relative_to(paths.root.resolve()).as_posix()
        spec = await asyncio.to_thread(hexview.add_extract, paths.root, rel, int(payload.get("offset", 0)), int(payload.get("length", 0)),
                                       str(payload.get("recipe") or ""), str(payload.get("name") or ""))
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    manifest = case_service.get_case(analysis_id)
    task = manager.submit("rerun", analysis_id, manifest["original"]["filename"], target="full",
                          cases_dir=settings.cases_dir)
    return {"extract": spec, "task": task.public()}


@router.delete("/{analysis_id}/hex/extract/{index}")
async def hex_extract_delete(analysis_id: str, index: int) -> dict:
    from .. import hexview
    from ..storage import CasePaths
    from ..tasks import manager
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    root = CasePaths(analysis_id).root
    items = hexview.load_extracts(root)
    if not 0 <= index < len(items):
        raise HTTPException(status_code=404, detail="No such extraction")
    items.pop(index)
    hexview.save_extracts(root, items)
    task = manager.submit("rerun", analysis_id, manifest["original"]["filename"], target="full",
                          cases_dir=settings.cases_dir)
    return {"extracts": items, "task": task.public()}


@router.get("/{analysis_id}/objects")
def case_objects(analysis_id: str) -> dict:
    """Every object of a case YARA / ML / C2 can scan (the original and all that
    was extracted), with the id a run's ``objects`` selection uses."""
    from ..objects import case_objects as _objs
    from ..storage import CasePaths
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    return {"objects": _objs(paths, paths.root / manifest["original"]["stored_path"])}


@router.post("/{analysis_id}/rerun")
async def rerun_case(analysis_id: str, payload: dict = Body(default={})) -> dict:
    """Queue a re-analysis of a case: the whole case, or one module in isolation
    (``{"module": "oletools"}``). Marks are preserved (stable finding ids)."""
    from ..tasks import manager

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    module = (payload or {}).get("module")
    objs = (payload or {}).get("objects")
    if module in ("yara", "ml", "c2"):
        from ..objects import save_selection
        from ..storage import CasePaths
        if objs is not None and (not isinstance(objs, list) or not all(isinstance(x, str) for x in objs)):
            raise HTTPException(status_code=400, detail="objects must be a list of object ids")
        save_selection(CasePaths(analysis_id), module, objs if objs else None)
    if not module:                                  # a full analysis: a quick case becomes a full one
        case_service.clear_quick(analysis_id)
    task = manager.submit(
        "rerun_module" if module else "rerun", analysis_id,
        manifest["original"]["filename"], target=module or "full",
        cases_dir=settings.cases_dir,
    )
    return {"task": task.public()}


@router.post("/{analysis_id}/password")
async def set_password(analysis_id: str, payload: dict = Body(...)) -> dict:
    """Give (or clear) the password of an encrypted original / archive and
    queue a full re-analysis that decrypts it first. Marks are preserved."""
    from ..tasks import manager

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    password = (payload or {}).get("password", "")
    if not isinstance(password, str) or len(password) > 512:
        raise HTTPException(status_code=400, detail="password must be a string (max 512 chars)")
    _save_password(analysis_id, password)
    task = manager.submit("rerun", analysis_id, manifest["original"]["filename"], target="full",
                          cases_dir=settings.cases_dir)
    return {"password_set": bool(password), "task": task.public()}


@router.post("/{analysis_id}/wordlist")
async def set_wordlist(analysis_id: str, payload: dict = Body(default={})) -> dict:
    """Try every word of the email (body, subject, attachment names, addresses)
    as the password of its encrypted attachments: queue a full re-analysis with
    that option on (``{"enabled": false}`` turns it off). No time limit."""
    from ..tasks import manager

    try:
        manifest = case_service.get_case(analysis_id)
    # bhd1Sl5iFX
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    enabled = bool((payload or {}).get("enabled", True))
    _save_unlock(analysis_id, wordlist=enabled)
    task = manager.submit("rerun", analysis_id, manifest["original"]["filename"], target="full",
                          cases_dir=settings.cases_dir)
    return {"wordlist": enabled, "task": task.public()}


@router.get("/{analysis_id}/tasks")
async def case_tasks(analysis_id: str) -> dict:
    """Attempt history for a case (results/tasks.json) plus its live tasks."""
    from ..storage import CasePaths, read_json
    from ..tasks import manager

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    history = read_json(CasePaths(analysis_id).tasks) or {"attempts": []}
    return {"analysis_id": analysis_id, "attempts": history.get("attempts", []),
            "live": manager.list(analysis_id)}


@router.put("/{analysis_id}/marks/{finding_id}")
async def set_mark(analysis_id: str, finding_id: str,
                   payload: dict = Body(...)) -> dict:
    """Create or update the mark for one finding (TP/FP/Suspicious/...). Answers with the verdict as it is after it."""
    from ..storage import CasePaths

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        mark = marks_service.set_mark(
            CasePaths(analysis_id), finding_id,
            str(payload.get("state", "")), str(payload.get("comment", "") or ""),
        )
    except marks_service.MarkError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"finding_id": finding_id, "mark": mark, "verdict": _verdict_now(CasePaths(analysis_id), analysis_id)}


@router.get("/{analysis_id}/exception-options/{finding_id}")
async def exception_options(analysis_id: str, finding_id: str) -> dict:
    """What an exception for this finding can be tied to: its rule, the file's name, SHA-256 and publisher."""
    from .. import exceptions
    from ..storage import CasePaths

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    f = next((x for x in marks_service.case_findings(paths, include_unreviewed_yara=True) if x.get("id") == finding_id), None)
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    return exceptions.options(paths, f)


@router.post("/{analysis_id}/manual-findings")
async def add_manual_finding(analysis_id: str, payload: dict = Body(...)) -> dict:
    """Add a component item (IOC, attachment, header, ...) as a finding by hand,
    optionally marking it right away (e.g. true_positive)."""
    from ..storage import CasePaths

    try:
        case_service.get_case(analysis_id)
    # id: c9omYR6Yrv
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    try:
        f = marks_service.add_manual(
            paths, str(payload.get("kind", "item")), str(payload.get("detail", "")),
            str(payload.get("location", "") or ""), str(payload.get("evidence", "") or ""),
            str(payload.get("severity", "medium") or "medium"))
        state = str(payload.get("state", "") or "")
        mark = None
        if state:
            mark = marks_service.set_mark(paths, f["id"], state, str(payload.get("comment", "") or ""))
    except marks_service.MarkError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # sJkzUVgDiA
    return {"finding": f, "mark": mark, "verdict": _verdict_now(paths, analysis_id)}


@router.delete("/{analysis_id}/manual-findings/{finding_id}")
async def remove_manual_finding(analysis_id: str, finding_id: str) -> dict:
    from ..storage import CasePaths

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if not marks_service.remove_manual(CasePaths(analysis_id), finding_id):
        raise HTTPException(status_code=404, detail="Manual finding not found")
    return {"removed": finding_id, "verdict": _verdict_now(CasePaths(analysis_id), analysis_id)}


# --- network checks (on demand, through the configured proxy) -----------------------

_NET_KINDS = ("url", "domain", "ip", "submit", "shot_live")


@router.post("/{analysis_id}/netcheck")
async def queue_netcheck(analysis_id: str, payload: dict = Body(...)) -> dict:
    """Queue a network check: ``{"kind": "url"|"domain"|"ip", "target": ...}``,
    ``{"kind": "submit", "check_id": ..., "form": n}`` or
    ``{"kind": "shot_live", "check_id": ...}``."""
    import ipaddress
    import re as _re

    from ..tasks import manager

    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    kind = str(payload.get("kind") or "")
    if kind not in _NET_KINDS:
        raise HTTPException(status_code=400, detail=f"kind must be one of {', '.join(_NET_KINDS)}")
    params: dict = {"kind": kind}
    target = str(payload.get("target") or "").strip()
    if kind == "url":
        if not _re.match(r"^https?://[^\s/]+", target, _re.I):
            raise HTTPException(status_code=400, detail="target must be an http(s) URL")
        params["target"] = target
    elif kind == "domain":
        if not _re.match(r"^(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$", target.lower().rstrip(".")):
            raise HTTPException(status_code=400, detail="target must be a domain name")
        params["target"] = target.lower().rstrip(".")
    elif kind == "ip":
        try:
            params["target"] = str(ipaddress.ip_address(target))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="target must be an IP address") from exc
    else:
        params["check_id"] = str(payload.get("check_id") or "")
        if not _re.fullmatch(r"[0-9a-f]{12}", params["check_id"]):
            raise HTTPException(status_code=400, detail="check_id required")
        if kind == "submit":
            params["form"] = int(payload.get("form") or 0)
    task = manager.submit("netcheck", analysis_id, manifest["original"]["filename"],
                          target=f"netcheck:{kind}", cases_dir=settings.cases_dir, params=params)
    return {"task": task.public()}


@router.get("/{analysis_id}/netcheck")
async def get_netcheck(analysis_id: str) -> dict:
    from ..storage import CasePaths, read_json

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return read_json(CasePaths(analysis_id).subresult("netcheck")) or {"checks": []}


@router.get("/{analysis_id}/netcheck/asset")
async def netcheck_asset(analysis_id: str, path: str):
    """Serve a check's screenshot (PNG) or safe preview (HTML) inline. Previews
    get a CSP that blocks scripts and every network load; the UI also shows
    them in a sandboxed iframe."""
    from fastapi.responses import FileResponse

    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if (not path.startswith(("extracted/netcheck/", "extracted/html/"))
            or not path.endswith((".png", ".preview.html"))):
        # id: gmzpt
        raise HTTPException(status_code=400, detail="Not a network-check asset")
    target = _safe_target(analysis_id, path)
    if path.endswith(".png"):
        return FileResponse(str(target), media_type="image/png")
    return FileResponse(str(target), media_type="text/html; charset=utf-8", headers={
        "Content-Security-Policy": ("default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
                                    "font-src data:; form-action 'none'; sandbox"),
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer"})


# --- reputation (VirusTotal / MalwareBazaar / AbuseIPDB, on demand) ----------------

def _rep_root(analysis_id: str):
    from ..storage import CasePaths
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return CasePaths(analysis_id).root


@router.get("/{analysis_id}/reputation")
async def get_reputation(analysis_id: str) -> dict:
    """The last reputation lookup of the case (filled while it runs) and which keys are set."""
    from .. import reputation
    return reputation.state(_rep_root(analysis_id))


@router.post("/{analysis_id}/reputation")
async def start_reputation(analysis_id: str, payload: dict = Body(default={})) -> dict:
    """Look the case's hashes, domains, IPs and URLs up (``{"force": true}`` skips the day's cache;
    ``{"extra": ["…"]}`` adds indicators of the analyst's own)."""
    from .. import reputation
    payload = payload or {}
    extra = payload.get("extra") or []
    if not isinstance(extra, list):
        raise HTTPException(status_code=400, detail="extra must be a list of indicators")
    try:
        return reputation.start(_rep_root(analysis_id), force=bool(payload.get("force")),
                                extra=[str(x) for x in extra[:500]])
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/{analysis_id}/reputation")
async def stop_reputation(analysis_id: str) -> dict:
    from .. import reputation
    root = _rep_root(analysis_id)
    reputation.cancel(root)
    return reputation.state(root)


# --- Code analysis (Go tab subtabs / Code tab) -----------------------------------

def _code_ctx(analysis_id: str, sha256: str, mode: str):
    import re as _re

    from ..codeanalysis import case as code_case
    from ..storage import CasePaths
    if not _re.fullmatch(r"[0-9a-f]{64}", sha256) or mode not in ("go", "native"):
        raise HTTPException(status_code=400, detail="bad code result id")
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    full = code_case.load(paths.root, sha256, mode)
    if full is None:
        raise HTTPException(status_code=404, detail="no code analysis for this object")
    return manifest, paths, full


@router.get("/{analysis_id}/code/{sha256}/{mode}")
def code_overview(analysis_id: str, sha256: str, mode: str) -> dict:
    """Summary, function list, strings and imported APIs of one analysed binary."""
    from ..codeanalysis import case as code_case
    _m, _p, full = _code_ctx(analysis_id, sha256, mode)
    return code_case.overview(full)


@router.get("/{analysis_id}/code/{sha256}/{mode}/fn/{addr}")
def code_function(analysis_id: str, sha256: str, mode: str, addr: int) -> dict:
    """One function: metadata, callers / callees, strings, pseudocode, disassembly."""
    from ..codeanalysis import case as code_case
    _m, _p, full = _code_ctx(analysis_id, sha256, mode)
    fv = code_case.function_view(full, addr)
    if fv is None:
        raise HTTPException(status_code=404, detail="function not in the analysis")
    return fv


@router.post("/{analysis_id}/code/{sha256}/{mode}/fn/{addr}/decompile")
def code_decompile(analysis_id: str, sha256: str, mode: str, addr: int) -> dict:
    """Decompile (and disassemble) one function now, and keep the result."""
    from pathlib import Path as _P

    from ..codeanalysis import case as code_case
    from ..storage import read_json
    manifest, paths, full = _code_ctx(analysis_id, sha256, mode)
    if code_case.function_view(full, addr) is None:
        raise HTTPException(status_code=404, detail="function not in the analysis")
    orig_rel = (manifest.get("original") or {}).get("stored_path") or ""
    original = paths.root / orig_rel if orig_rel else _P("/nonexistent")
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    target = code_case.locate(paths.root, original, tree, sha256)
    if target is None:
        raise HTTPException(status_code=404, detail="the binary is no longer in the case")
    try:
        r = code_case.decompile_on_demand(paths.root, target, sha256, mode, addr)
    except TimeoutError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if r.get("status") == "unavailable":
        raise HTTPException(status_code=503, detail="Rizin + rz-ghidra not provisioned")
    return code_case.function_view(code_case.load(paths.root, sha256, mode) or full, addr) or {}


def _code_target(manifest, paths, sha256: str):
    from pathlib import Path as _P

    from ..codeanalysis import case as code_case
    from ..storage import read_json
    orig_rel = (manifest.get("original") or {}).get("stored_path") or ""
    original = paths.root / orig_rel if orig_rel else _P("/nonexistent")
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    target = code_case.locate(paths.root, original, tree, sha256)
    if target is None:
        raise HTTPException(status_code=404, detail="the binary is no longer in the case")
    return target


@router.get("/{analysis_id}/code/{sha256}/{mode}/decompile-all")
def code_decompile_all_status(analysis_id: str, sha256: str, mode: str) -> dict:
    """State of the background "decompile all" job of one binary, and how many
    functions each choice would decompile."""
    from ..codeanalysis import case as code_case
    _m, paths, full = _code_ctx(analysis_id, sha256, mode)
    st = code_case.batch_status(paths.root, sha256, mode)
    st["pending"] = {w: len(code_case.batch_targets(full, w)) for w in ("large", "all")}
    return st


@router.post("/{analysis_id}/code/{sha256}/{mode}/decompile-all")
def code_decompile_all(analysis_id: str, sha256: str, mode: str, which: str = "large") -> dict:
    """Start decompiling, in the background, the large functions (``which=large``)
    or every program function still without pseudocode (``which=all``)."""
    from ..codeanalysis import available
    from ..codeanalysis import case as code_case
    if which not in ("large", "all"):
        raise HTTPException(status_code=400, detail="which must be large or all")
    if not available():
        raise HTTPException(status_code=503, detail="Rizin + rz-ghidra not provisioned")
    manifest, paths, _full = _code_ctx(analysis_id, sha256, mode)
    return code_case.start_batch(paths.root, _code_target(manifest, paths, sha256), sha256, mode, which)


@router.delete("/{analysis_id}/code/{sha256}/{mode}/decompile-all")
def code_decompile_all_cancel(analysis_id: str, sha256: str, mode: str) -> dict:
    """Stop the background job after the chunk in progress (what is done is kept)."""
    from ..codeanalysis import case as code_case
    _m, paths, _full = _code_ctx(analysis_id, sha256, mode)
    return code_case.cancel_batch(paths.root, sha256, mode)


@router.get("/{analysis_id}/code/{sha256}/{mode}/floss-full")
def code_floss_full_status(analysis_id: str, sha256: str, mode: str) -> dict:
    """State of the background full FLOSS run (tight strings on every function)."""
    from ..codeanalysis import case as code_case
    _m, paths, _full = _code_ctx(analysis_id, sha256, mode)
    return code_case.full_floss_status(paths.root, sha256, mode)


@router.post("/{analysis_id}/code/{sha256}/{mode}/floss-full/cancel")
def code_floss_full_cancel(analysis_id: str, sha256: str, mode: str) -> dict:
    """Stop a running Deep FLOSS (kills its process tree)."""
    from ..codeanalysis import case as code_case
    _m, paths, _full = _code_ctx(analysis_id, sha256, mode)
    return code_case.cancel_full_floss(paths.root, sha256, mode)


@router.post("/{analysis_id}/code/{sha256}/{mode}/floss-full")
def code_floss_full(analysis_id: str, sha256: str, mode: str) -> dict:
    """Run the full FLOSS in the background on a large file whose automatic run
    skipped the tight strings; new strings land in Code → Strings."""
    from ..codeanalysis import case as code_case
    from ..config import settings
    if settings.floss_executable() is None:
        raise HTTPException(status_code=503, detail="FLOSS not provisioned")
    manifest, paths, _full = _code_ctx(analysis_id, sha256, mode)
    return code_case.start_full_floss(paths.root, _code_target(manifest, paths, sha256), sha256, mode)


@router.get("/{analysis_id}/code/{sha256}/{mode}/graph")
def code_graph(analysis_id: str, sha256: str, mode: str) -> dict:
    """Call graph of one analysed binary (nodes, edges, roots, paths to sensitive code)."""
    from ..codeanalysis import case as code_case
    _m, _p, full = _code_ctx(analysis_id, sha256, mode)
    return code_case.graph(full)


@router.get("/{analysis_id}/code/{sha256}/{mode}/fn/{addr}/cfg")
def code_cfg(analysis_id: str, sha256: str, mode: str, addr: int) -> dict:
    """Control-flow graph of one function (computed on first request, then kept)."""
    from pathlib import Path as _P

    from ..codeanalysis import case as code_case
    from ..storage import read_json
    manifest, paths, full = _code_ctx(analysis_id, sha256, mode)
    if code_case.function_view(full, addr) is None:
        raise HTTPException(status_code=404, detail="function not in the analysis")
    cached = (full.get("cfg") or {}).get(str(addr))
    if cached:
        return cached
    orig_rel = (manifest.get("original") or {}).get("stored_path") or ""
    original = paths.root / orig_rel if orig_rel else _P("/nonexistent")
    tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    target = code_case.locate(paths.root, original, tree, sha256)
    if target is None:
        raise HTTPException(status_code=404, detail="the binary is no longer in the case")
    try:
        r = code_case.cfg_on_demand(paths.root, target, sha256, mode, addr)
    except TimeoutError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    if r.get("status") == "unavailable":
        raise HTTPException(status_code=503, detail="Rizin + rz-ghidra not provisioned")
    return r


@router.get("/{analysis_id}/golang/{sha256}/types")
def go_types_view(analysis_id: str, sha256: str) -> dict:
    """Types, interfaces, methods and source files of one Go object."""
    import re as _re

    from ..golang import types as go_types
    from ..storage import CasePaths, read_json
    if not _re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise HTTPException(status_code=400, detail="bad id")
    try:
        case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    data = read_json(go_types.types_file(CasePaths(analysis_id).root, sha256))
    if data is None:
        raise HTTPException(status_code=404, detail="no type information for this object")
    return data


# --- .NET decompilation on demand (ILSpy CLI; de4dot --strtyp none first when obfuscated)

def _dotnet_ctx(analysis_id: str, sha256: str):
    import re as _re

    from ..storage import CasePaths, read_json
    if not _re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise HTTPException(status_code=400, detail="bad id")
    try:
        manifest = case_service.get_case(analysis_id)
    except CaseError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    paths = CasePaths(analysis_id)
    objs = (read_json(paths.subresult("dotnet")) or {}).get("objects") or []
    obj = next((o for o in objs if o.get("sha256") == sha256 and not o.get("duplicate")), None)
    if obj is None:
        raise HTTPException(status_code=404, detail="no .NET analysis for this object")
    return manifest, paths, obj


@router.get("/{analysis_id}/dotnet/{sha256}/decompiled")
def dotnet_decompiled(analysis_id: str, sha256: str) -> dict:
    """What was decompiled so far, the prioritised methods and the tools' state."""
    from ..dotnet import decompile as dn_dec
    _m, paths, obj = _dotnet_ctx(analysis_id, sha256)
    return {**dn_dec.load(paths.root, sha256), "priority": dn_dec.priority_methods(obj), "tools": dn_dec.status()}


@router.post("/{analysis_id}/dotnet/{sha256}/decompile")
def dotnet_decompile(analysis_id: str, sha256: str, payload: dict = Body(default={})) -> dict:
    """Decompile one prioritised method (``{"method": "Ns.Type::Name"}``) or the
    first prioritised methods of the module (``{"module": true}``)."""
    from ..dotnet import decompile as dn_dec
    manifest, paths, obj = _dotnet_ctx(analysis_id, sha256)
    if not dn_dec.ilspy_available():
        raise HTTPException(status_code=503, detail="ILSpy CLI not provisioned (Diagnostics → Retry ilspy)")
    prio = dn_dec.priority_methods(obj)
    if payload.get("module"):
        methods = prio[:dn_dec.MAX_MODULE]
    else:
        method = str(payload.get("method") or "")
        if method not in prio:
            raise HTTPException(status_code=400, detail="only prioritised methods are decompiled")
        methods = [method]
    target = _code_target(manifest, paths, sha256)
    try:
        data = dn_dec.decompile(paths.root, target, obj, methods)
    except TimeoutError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {**data, "priority": prio, "tools": dn_dec.status()}
