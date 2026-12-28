"""Dynamic runs as Tasks: one at a time, a live counter in the task, Stop = the task's Cancel.

A run is a background task of the case (``type: dynamic``, target = the case-relative file). While another
run is going it waits as *queued*. The result goes to ``<case>/dynamic/<task id>/``: ``run.json`` (state,
image, timings, the tool's full report) and ``dropped.zip`` (files the sample wrote), also when stopped.
"""

from __future__ import annotations

import base64
import json
import threading
import time
from pathlib import Path

from ..storage import CasePaths
from . import runs, trace

_SLOT = threading.Lock()


def _clock(s: float) -> str:
    s = int(s)
    return f"{s // 3600}:{s // 60 % 60:02d}:{s % 60:02d}" if s >= 3600 else f"{s // 60}:{s % 60:02d}"


def detail(p: dict) -> str:
    """The live counter shown in the task: time, phase, API calls, instructions, last API."""
    parts = [_clock(p.get("elapsed", 0)), p.get("phase", "")]
    if p.get("calls") is not None:
        parts.append(f"{p['calls']:,} API calls")
    if p.get("instructions"):
        parts.append(f"{p['instructions']:,} instructions")
    if p.get("last"):
        parts.append(f"last: {p['last']}")
    if p.get("stalled"):
        parts.append(f"⚠ no progress for {_clock(p['stalled'])}: it may be stuck (Stop keeps what was seen)")
    elif p.get("quiet"):
        parts.append(f"⚠ no new API call for {_clock(p['quiet'])}: a busy loop or a long decoding "
                     "(Stop keeps what was seen)")
    return " · ".join(x for x in parts if x)


def run_dir(paths: CasePaths, run_id: str) -> Path:
    """A folder of its own for the run. Task ids start again at task-0001 when DocuTraceX restarts, so a case
    can already have a run under that id from an earlier session: never overwrite it."""
    base = paths.root / "dynamic"
    d = base / run_id
    if (d / "run.json").exists():
        stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        d = base / f"{run_id}-{stamp}"
        n = 2
        while d.exists():
            d = base / f"{run_id}-{stamp}-{n}"
            n += 1
    return d


def save(paths: CasePaths, run_id: str, rel: str, out: dict, static_files: list[Path] | None = None) -> Path:
    d = run_dir(paths, run_id)
    run_id = d.name
    d.mkdir(parents=True, exist_ok=True)
    res = dict(out.get("result") or {})
    z = res.pop("dropped_zip_b64", "")
    if z:
        (d / "dropped.zip").write_bytes(base64.b64decode(z))
    mz = base64.b64decode(res.pop("memdump_zip_b64", "") or "")
    if mz:
        (d / "memdump.zip").write_bytes(mz)
    doc = {k: v for k, v in out.items() if k != "result"}
    static, files = [], []
    for p in static_files or []:                 # the sample and its files as they are on disk
        try:
            data = p.read_bytes()
        except OSError:
            continue
        static.append(data)
        files.append((p.name, data))
    t = trace.build(res, d, base64.b64decode(z) if z else b"", mz, static=static, files=files,
                    state=str(out.get("state") or ""))
    doc.update(run_id=run_id, file=rel, finished_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               result=res, dropped_zip="dropped.zip" if z else "", memdump_zip="memdump.zip" if mz else "",
               summary=t["summary"])
    (d / "trace.json").write_text(json.dumps(t, default=str), encoding="utf-8")
    (d / "run.json").write_text(json.dumps(doc, indent=1, default=str), encoding="utf-8")
    return d


MAX_NESTED = 64


def nested_items(paths: CasePaths) -> list[dict]:
    """What every finished run left for the static analysis, as Nested children (``source: dynamic``): the dumps
    (code generated at run time, PE images in memory, files written) and the regions of the process memory dump
    (not the stack: mostly the emulator's frames). Each with its recipe: tool, image, run and where it came from."""
    items: list[dict] = []
    base = paths.root / "dynamic"
    for rid, t in traces(paths):
        try:
            run = json.loads((base / rid / "run.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            run = {}
        img = ((run.get("image") or {}).get("sha256") or "")[:12]
        who = f"{t.get('tool') or 'emulator'} (WSL, image {img or '?'}) run {rid}"
        for d in t.get("dumps") or []:
            p = base / rid / "dumps" / d["name"]
            if p.is_file():
                items.append({"path": str(p), "filename": f"{rid}_{d['name']}", "source": "dynamic",
                              "origin": f"{who}: {d['source']}",
                              "recipe": [f"dynamic run {rid} of {run.get('file') or '?'}", d["source"]]})
        for r in ((t.get("memdump") or {}).get("regions") or []):
            if r.get("origin") == "stack":
                continue
            p = base / rid / trace.MEMDUMP_DIR / r["file"]
            if p.is_file():
                where = f"process memory {r.get('base')} ({r.get('origin')}, {r.get('perms') or '?'}, {r.get('tag')})"
                items.append({"path": str(p), "filename": f"{rid}_{r['file']}", "source": "dynamic",
                              "origin": f"{who}: {where}",
                              "recipe": [f"dynamic run {rid} of {run.get('file') or '?'}", where]})
    return items[:MAX_NESTED]


def traces(paths: CasePaths) -> list[tuple[str, dict]]:
    base = paths.root / "dynamic"
    out = []
    for f in sorted(base.glob("*/trace.json")) if base.is_dir() else []:
        try:
            out.append((f.parent.name, json.loads(f.read_text(encoding="utf-8"))))
        except (OSError, ValueError):
            continue
    return out


def with_dynamic_iocs(paths: CasePaths, doc: dict | None) -> dict | None:
    """The case's IOCs plus those seen in emulation: a value already found statically gets the
    ``seen_in_emulation`` flag and the run as one more occurrence; a new one is added with it."""
    runs_ = traces(paths)
    if not runs_:
        return doc
    doc = dict(doc or {})
    items = [dict(i) for i in doc.get("iocs") or []]
    index = {(i.get("type"), i.get("value")): i for i in items}
    for run_id, t in runs_:
        for i in t.get("iocs") or []:
            occ = {"module": "dynamic", "location": f"seen in emulation (run {run_id})"}
            cur = index.get((i.get("type"), i.get("value")))
            if cur is None:
                cur = dict(i, occurrences=[], count=0)
                items.append(cur)
                index[(i.get("type"), i.get("value"))] = cur
            cur["seen_in_emulation"] = True
            cur["occurrences"] = [*(cur.get("occurrences") or []), occ]
            cur["count"] = (cur.get("count") or 0) + 1
    doc["iocs"] = items
    return doc


def listing(analysis_id: str) -> list[dict]:
    out = []
    base = CasePaths(analysis_id).root / "dynamic"
    for f in sorted(base.glob("*/run.json")) if base.is_dir() else []:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        r = doc.get("result") or {}
        out.append({k: doc.get(k) for k in ("run_id", "file", "state", "kind", "error", "finished_utc", "image",
                                             "dropped_zip", "memdump_zip", "summary", "warnings", "companions")} | {"tool": r.get("tool"), "elapsed": r.get("elapsed")})
    return sorted(out, key=lambda x: str(x.get("finished_utc") or ""))


def _named(p: Path, root: Path, names: dict[str, str] | None) -> str:
    """The name a file runs under: the one asked for (the name the dropper gave it), else its own."""
    from .plan import name_for
    return name_for(p.relative_to(root).as_posix(), names, p.name)


def start(analysis_id: str, rel: str, timeout: int = runs.DEFAULT_TIMEOUT, arch: str | None = None,
          execute=runs.execute, image: str = "", memdump: bool = False, export: str = "",
          with_files: list[str] | None = None, arguments: str = "", names: dict[str, str] | None = None,
          responses: list[tuple[str, str, bytes]] | None = None, builtin_responses: bool = True):
    """Queue a run of ``rel`` (a file inside the case) in the image with SHA-256 ``image`` (default: the newest).
    Returns the task."""
    if image and runs.pick_image(image) is None:
        raise ValueError("That image is not available any more: pick another one in the Dynamic tab.")
    from ..config import settings
    from ..tasks import QUEUED, RUNNING, manager
    paths = CasePaths(analysis_id)
    root = paths.root.resolve()
    target = (paths.root / rel).resolve()
    if root not in target.parents or not target.is_file():
        raise ValueError("No such file in the case.")
    rel = target.relative_to(root).as_posix()
    others = []
    for w in with_files or []:
        p = (paths.root / w).resolve()
        if root not in p.parents or not p.is_file():
            raise ValueError(f"No such file in the case: {w}")
        if p != target and p not in others:
            others.append(p)
    if len(others) > 64:
        raise ValueError("At most 64 companion files.")

    def job(task, cancel: threading.Event) -> str:
        manager.set_background_state(task, QUEUED)
        manager.set_step_detail(task, "waiting for the run in progress")
        while not _SLOT.acquire(timeout=1):
            if cancel.is_set():
                return "cancelled before it started"
        try:
            manager.set_background_state(task, RUNNING)
            manager.set_step_detail(task, "preparing the disposable copy")
            extra = {"image": runs.pick_image(image)} if image else {}
            if memdump:
                extra["memdump"] = True
            if export:
                extra["export"] = export
            if arguments:
                extra["arguments"] = arguments
            if responses:
                extra["responses"] = list(responses)
            if not builtin_responses:
                extra["builtin_responses"] = False
            if others:
                extra["companions"] = [(Path(_named(p, root, names)).name, p.read_bytes()) for p in others]
            out = execute(target.read_bytes(), _named(target, root, names), timeout=timeout, arch=arch, cancel=cancel, **extra,
                          on_progress=lambda p: manager.set_step_detail(task, detail(p)))
        finally:
            _SLOT.release()
        manager.hold_case(task)
        try:
            saved = save(paths, task.id, rel, out, [target, *others]).name
        finally:
            manager.release_case(task)
        if any(it["filename"].startswith(saved + "_") for it in nested_items(paths)):
            # dumps / memory regions → Nested: the case is re-analysed so they get the full static analysis
            manager.submit("rerun", analysis_id, target.name, target="full", cases_dir=settings.cases_dir)
        if out["state"] == "failed":
            raise RuntimeError(out["error"] or "the run failed")
        if out["state"] != "done":                # not_supported / stopped…: no result, its reason is the note
            return f"{out['state']}: {(out.get('error') or '').strip()[:300] or target.name}"
        return f"{out['state']}: {(out.get('result') or {}).get('tool', '')} on {target.name}"

    return manager.start_background("dynamic", analysis_id, target.name, rel, job, "Dynamic analysis (WSL)",
                                    cases_dir=settings.cases_dir)
