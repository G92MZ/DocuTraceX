"""In-app task manager and analysis queue (the Tasks tab).

A few analyses run at once (``settings.max_concurrent_analyses``, default 2);
the rest wait in a FIFO queue, drained by a small pool of daemon workers — so a
batch upload of many files is processed a couple at a time. Each task carries a
live state (queued, running,
cancelling, cancelled, completed, failed), a coarse phase and an
optional progress (``None`` means *unknown*, deliberately distinct from 0%).

A failed task never blocks the independent ones behind it (each run is wrapped).
When a run finishes, an attempt record is appended to the case's
``results/tasks.json`` and the previous consolidated results are snapshotted
under ``results/history/`` so nothing is overwritten. Marks live in their own
file keyed by stable finding ids, so they are preserved across re-runs with no
extra work here.
"""

from __future__ import annotations

import itertools
import queue
import shutil
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import settings
from .logging_config import get_logger
from .storage import CasePaths, read_json, write_json

log = get_logger(__name__)

# Live states.
QUEUED, RUNNING, CANCELLING, CANCELLED = "queued", "running", "cancelling", "cancelled"
COMPLETED, FAILED = "completed", "failed"
HISTORY_LIMIT = 500      # finished tasks listed in the Tasks tab
_ACTIVE = {QUEUED, RUNNING, CANCELLING}
_FINAL_FROM_SUMMARY = {"completed": COMPLETED, "error": FAILED}


def _now_ms() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _duration(task: "Task") -> float | None:
    """Precise duration from the monotonic start; ISO timestamps (second
    resolution) only as a fallback."""
    if task.t0 is not None:
        return round(time.monotonic() - task.t0, 2)
    return _elapsed(task.started_utc or task.finished_utc, task.finished_utc or _now())


def _elapsed(start: str, end: str) -> float | None:
    try:
        s = datetime.strptime(start, "%Y-%m-%dT%H:%M:%SZ")
        e = datetime.strptime(end, "%Y-%m-%dT%H:%M:%SZ")
        return round((e - s).total_seconds(), 1)
    except (ValueError, TypeError):
        return None


@dataclass
class Task:
    id: str
    type: str               # "analyze" | "rerun" | "rerun_module" | "netcheck"
    analysis_id: str
    filename: str
    target: str = "full"    # "full" or a module name
    state: str = QUEUED
    phase: str = ""
    progress: float | None = None     # None = unknown (not 0%)
    created_utc: str = field(default_factory=_now)
    started_utc: str | None = None
    finished_utc: str | None = None
    duration_s: float | None = None
    error: str | None = None
    counts: dict[str, Any] = field(default_factory=dict)
    steps: list[dict[str, Any]] = field(default_factory=list)
    cases_dir: str | None = None
    params: dict[str, Any] = field(default_factory=dict)   # netcheck: kind/target/...
    t0: float | None = field(default=None, repr=False)     # monotonic start (precise duration)
    # a background job (FLOSS of a large binary): runs beside the case's own tasks; it only
    # holds the case (like a running task) while it writes its results (``applying``)
    background: bool = False
    applying: bool = False
    parent: str | None = None          # background job: the task that started it

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id, "type": self.type, "analysis_id": self.analysis_id,
            "filename": self.filename, "target": self.target, "state": self.state,
            "phase": self.phase, "progress": self.progress,
            "created_utc": self.created_utc, "started_utc": self.started_utc,
            "finished_utc": self.finished_utc, "duration_s": self.duration_s,
            "error": self.error, "counts": self.counts, "steps": self.steps,
            "params": {k: v for k, v in self.params.items() if k in ("kind", "target", "check_id", "form")},
            "background": self.background, "parent": self.parent,
        }


def _snapshot_history(paths: CasePaths) -> None:
    """Copy the current consolidated results aside so a re-run can't lose them."""
    summary = paths.summary
    if not summary.exists():
        return
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    dest = paths.results_dir / "history" / stamp
    try:
        dest.mkdir(parents=True, exist_ok=True)
        for name in ("summary.json", "findings.json"):
            src = paths.results_dir / name
            # k: MH22fELbKP
            if src.exists():
                shutil.copy2(src, dest / name)
    except OSError as exc:  # noqa: BLE001
        log.warning("Could not snapshot history for %s: %s", paths.root.name, exc)


def _append_attempt(paths: CasePaths, task: Task) -> None:
    data = read_json(paths.tasks)
    if not isinstance(data, dict) or "attempts" not in data:
        data = {"attempts": []}
    data["attempts"].append({
        "attempt": len(data["attempts"]) + 1,
        "task_id": task.id, "type": task.type, "target": task.target,
        "state": task.state, "started_utc": task.started_utc,
        "finished_utc": task.finished_utc, "duration_s": task.duration_s,
        "error": task.error, "counts": task.counts,
        # per-step timings, so a finished task can be inspected after a restart
        "steps": list(task.steps or [])[:200], "filename": task.filename,
    })
    data["updated_utc"] = _now()
    try:
        write_json(paths.tasks, data)
    except Exception as exc:  # noqa: BLE001
        log.warning("Could not append attempt for %s: %s", paths.root.name, exc)


class TaskManager:
    """Thread-safe FIFO queue of analysis tasks, drained by a small pool of
    daemon workers. ``settings.max_concurrent_analyses`` (default 2) analyses
    run at once; the rest wait in the queue — so a batch upload of many files is
    processed a few at a time instead of all at once or strictly one by one."""

    def __init__(self, max_workers: int | None = None) -> None:
        self._lock = threading.Lock()
        self._tasks: dict[str, Task] = {}
        self._order: list[str] = []
        self._queue: queue.Queue[str] = queue.Queue()
        self._cancel: set[str] = set()
        self._counter = itertools.count(1)
        self._hist: list[dict[str, Any]] | None = None
        self._hist_dir = ""
        self._workers: list[threading.Thread] = []
        self._max_workers = max_workers
        self._bg_cancel: dict[str, threading.Event] = {}
        self._running: dict[str, threading.Event] = {}      # cancel of the tasks being run

    def _worker_count(self) -> int:
        if self._max_workers is not None:        # pinned (tests)
            return max(1, min(8, int(self._max_workers)))
        try:
            from . import appsettings
            return appsettings.analysis_concurrency()
        except Exception:  # noqa: BLE001
            return max(1, min(8, int(settings.max_concurrent_analyses)))

    def _ensure_workers(self) -> None:
        """Spawn workers up to the current concurrency (called on submit and when
        the setting is raised). Shrinking is handled by workers exiting in _run."""
        with self._lock:
            self._workers = [w for w in self._workers if w.is_alive()]
            while len(self._workers) < self._worker_count():
                w = threading.Thread(target=self._run, name=f"dtx-task-worker-{len(self._workers) + 1}",
                                     daemon=True)
                self._workers.append(w)
                w.start()

    def reconcile(self) -> int:
        """Apply a changed concurrency setting now: top up the pool (increase);
        a decrease takes effect as running workers finish. Returns the target."""
        self._ensure_workers()
        return self._worker_count()

    def submit(self, type: str, analysis_id: str, filename: str, target: str = "full",
               cases_dir: Path | None = None, params: dict[str, Any] | None = None) -> Task:
        self._ensure_workers()
        with self._lock:
            tid = f"task-{next(self._counter):04d}"
            task = Task(id=tid, type=type, analysis_id=analysis_id, filename=filename,
                        target=target or "full",
                        cases_dir=str(cases_dir) if cases_dir else None, params=dict(params or {}))
            self._tasks[tid] = task
            self._order.append(tid)
        self._queue.put(tid)
        log.info("Queued %s task %s for case %s (target=%s)", type, tid, analysis_id, target)
        return task

    # --- background jobs ---------------------------------------------------------

    def new_id(self) -> str:
        """A task id, reserved (for ``start_background(task_id=…)``)."""
        with self._lock:
            return f"task-{next(self._counter):04d}"

    def start_background(self, type: str, analysis_id: str, filename: str, target: str, run: Any,
                         step: str, cases_dir: Path | None = None, task_id: str | None = None) -> Task:
        """A job beside the queue (it does not wait for, nor hold, the case's other tasks):
        ``run(task, cancel_event)`` in its own thread; listed in Tasks, cancellable. To write
        into the case it calls ``hold_case(task, cancel)`` first and ``release_case(task)``."""
        with self._lock:
            tid = task_id or f"task-{next(self._counter):04d}"
            parent = next((o.id for o in self._tasks.values() if o.analysis_id == analysis_id
                           and o.state == RUNNING and not o.background), None)
            task = Task(id=tid, type=type, analysis_id=analysis_id, filename=filename, target=target,
                        state=RUNNING, started_utc=_now(), t0=time.monotonic(), phase=step,
                        cases_dir=str(cases_dir) if cases_dir else None, background=True, parent=parent)
            task.steps = [{"step": step, "status": "running", "started_utc": _now_ms()}]
            self._tasks[tid] = task
            self._order.append(tid)
            ev = self._bg_cancel[tid] = threading.Event()

        def go() -> None:
            err, note = None, None
            try:
                note = run(task, ev)
            except Exception as exc:  # noqa: BLE001
                err = str(exc)[:500]
                log.warning("background %s for %s failed: %s", type, analysis_id, exc)
            self.release_case(task)
            with self._lock:
                task.finished_utc = _now()
                task.duration_s = _duration(task)
                cancelled = ev.is_set()
                task.state = CANCELLED if cancelled else FAILED if err else COMPLETED
                task.error = err
                task.phase = "done"
                task.steps = [{"step": step, "status": "cancelled" if cancelled else "error" if err else "ok",
                               "duration_s": task.duration_s, "note": err or note}]
                self._bg_cancel.pop(tid, None)
            paths = CasePaths(analysis_id, cases_dir=Path(task.cases_dir) if task.cases_dir else settings.cases_dir)
            _append_attempt(paths, task)
            log.info("Background %s %s finished: %s", type, tid, task.state)
        threading.Thread(target=go, name=f"dtx-bg-{tid}", daemon=True).start()
        return task

    def hold_case(self, task: Task, cancel: threading.Event | None = None, poll: float = 1.0) -> bool:
        """Wait until no other task of the case runs, then hold it (queued tasks of the case
        wait). False when cancelled while waiting."""
        while True:
            with self._lock:
                busy = any(o.analysis_id == task.analysis_id and o.state == RUNNING and o.id != task.id
                           and (not o.background or o.applying) for o in self._tasks.values())
                if not busy:
                    task.applying = True
                    return True
            if cancel is not None and cancel.wait(poll):
                return False
            if cancel is None:
                time.sleep(poll)

    def release_case(self, task: Task) -> None:
        with self._lock:
            task.applying = False

    def set_step_detail(self, task: Task, detail: str) -> None:
        with self._lock:
            if task.steps and task.steps[-1].get("status") in ("running", "queued"):
                task.steps = [{**task.steps[-1], "detail": detail}]

    def set_background_state(self, task: Task, state: str) -> None:
        """A background job waiting for a slot (``heavyjobs``) is queued, then running —
        the task and its step alike."""
        with self._lock:
            if task.background and task.state in (QUEUED, RUNNING):
                task.state = state
                if task.steps and task.steps[-1].get("status") in ("running", "queued"):
                    task.steps = [{**task.steps[-1], "status": state}]

    def cancel(self, tid: str) -> bool:
        with self._lock:
            ev = self._bg_cancel.get(tid)
            task = self._tasks.get(tid)
            if ev is not None and task is not None and task.state in (RUNNING, QUEUED):
                ev.set()
                task.state = CANCELLING
                return True
            if task is None:
                return False
            if task.state == QUEUED:
                task.state = CANCELLED
                task.finished_utc = _now()
                self._cancel.add(tid)
                return True
            if task.state == RUNNING:
                task.state = CANCELLING
                self._cancel.add(tid)
                if (running := self._running.get(tid)) is not None:
                    running.set()               # its processes are ended (proctree.py)
                return True
            return False

    def get(self, tid: str) -> dict[str, Any] | None:
        with self._lock:
            task = self._tasks.get(tid)
            return task.public() if task else None

    def forget(self, analysis_id: str) -> None:
        """Drop the finished tasks of a case that was deleted."""
        with self._lock:
            for tid in [t.id for t in self._tasks.values() if t.analysis_id == analysis_id and t.state not in _ACTIVE]:
                del self._tasks[tid]
                self._order.remove(tid)

    def list(self, analysis_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            tasks = [self._tasks[i] for i in reversed(self._order)]
        if analysis_id:
            tasks = [t for t in tasks if t.analysis_id == analysis_id]
        out = [t.public() for t in tasks]
        # Finished tasks of earlier runs of the app (persisted per case in
        # results/tasks.json), so the list survives a restart.
        live = {(t["analysis_id"], t["id"], t["started_utc"]) for t in out}
        cases_dir = Path(settings.cases_dir)
        try:
            existing = {p.name for p in cases_dir.iterdir()} if cases_dir.is_dir() else set()
        except OSError:
            existing = set()
        for h in self._history():
            if h["analysis_id"] not in existing or (analysis_id and h["analysis_id"] != analysis_id):
                continue
            if (h["analysis_id"], h["id"], h["started_utc"]) not in live:
                out.append(h)
        active = [t for t in out if t["state"] in _ACTIVE]
        done = sorted((t for t in out if t["state"] not in _ACTIVE),
                      key=lambda t: t.get("finished_utc") or t.get("created_utc") or "", reverse=True)
        return active + done[:HISTORY_LIMIT]

    def _history(self) -> list[dict[str, Any]]:
        """Persisted attempts of every case, read once per process (the tasks
        of this session are in memory and appended to the same files)."""
        with self._lock:
            if self._hist is not None and self._hist_dir == str(settings.cases_dir):
                return self._hist
        hist: list[dict[str, Any]] = []
        cases_dir = Path(settings.cases_dir)
        for case in sorted(cases_dir.iterdir()) if cases_dir.is_dir() else []:
            if not case.is_dir():
                continue                    # .gitkeep and other stray files
            try:
                data = read_json(case / "results" / "tasks.json")
            except Exception:  # noqa: BLE001  (one broken case must not hide the rest)
                continue
            if not isinstance(data, dict):
                continue
            fname = ""
            for a in data.get("attempts") or []:
                if not isinstance(a, dict) or a.get("state") in _ACTIVE:
                    continue
                if not fname and not a.get("filename"):
                    try:
                        man = read_json(case / "case.json") or {}
                    except Exception:  # noqa: BLE001
                        man = {}
                    fname = (man.get("original") or {}).get("filename", "")
                hist.append({
                    "id": a.get("task_id") or f"attempt-{a.get('attempt')}", "type": a.get("type") or "analyze",
                    "analysis_id": case.name, "filename": a.get("filename") or fname,
                    "target": a.get("target") or "full", "state": a.get("state") or "completed",
                    "phase": "done", "progress": 1.0, "created_utc": a.get("started_utc"),
                    "started_utc": a.get("started_utc"), "finished_utc": a.get("finished_utc"),
                    "duration_s": a.get("duration_s"), "error": a.get("error"),
                    "counts": a.get("counts") or {}, "steps": a.get("steps") or [], "params": {},
                    "history": True,
                })
        with self._lock:
            # only attempts that predate this process: this session's tasks are
            # in memory (and would otherwise be listed twice)
            mine = {(t.analysis_id, t.id, t.started_utc) for t in self._tasks.values()}
            self._hist = [h for h in hist if (h["analysis_id"], h["id"], h["started_utc"]) not in mine]
            self._hist_dir = str(settings.cases_dir)
            return self._hist

    def active_count(self) -> int:
        with self._lock:
            return sum(1 for t in self._tasks.values() if t.state in _ACTIVE)

    # --- worker --------------------------------------------------------------

    def _run(self) -> None:
        me = threading.current_thread()
        while True:
            tid = self._queue.get()
            # One task at a time per case, in order: a quick YARA / ML / C2 run queued after the
            # full analysis of the same file waits for it instead of reading half-written results.
            with self._lock:
                t = self._tasks.get(tid)
                busy = t is not None and t.state == QUEUED and any(
                    o.analysis_id == t.analysis_id and o.state in (RUNNING, CANCELLING) and o.id != tid
                    and (not o.background or o.applying) for o in self._tasks.values())
            if busy:
                self._queue.task_done()
                time.sleep(0.3)
                self._queue.put(tid)
                continue
            try:
                self._process(tid)
            except Exception as exc:  # noqa: BLE001  (never let one task kill the worker)
                log.exception("Task %s crashed: %s", tid, exc)
                with self._lock:
                    t = self._tasks.get(tid)
                    if t and t.state in _ACTIVE:
                        t.state = FAILED
                        t.error = str(exc)
                        t.finished_utc = _now()
            finally:
                self._queue.task_done()
            # Honour a lowered concurrency setting: a surplus worker retires.
            with self._lock:
                self._workers = [w for w in self._workers if w.is_alive()]
                if me in self._workers and len(self._workers) > self._worker_count():
                    self._workers.remove(me)
                    return

    def _process(self, tid: str) -> None:
        with self._lock:
            task = self._tasks.get(tid)
            if task is None:
                return
            if tid in self._cancel and task.state == CANCELLED:
                self._cancel.discard(tid)
                return
            task.state = RUNNING
            stop = self._running[tid] = threading.Event()
            task.started_utc = _now()
            task.t0 = time.monotonic()
            task.phase = "network check" if task.type == "netcheck" else "analyzing"
            task.progress = None  # unknown, not 0%
            cases_dir = Path(task.cases_dir) if task.cases_dir else settings.cases_dir

        from . import analyze

        # rev: AeWckx3pKh
        paths = CasePaths(task.analysis_id, cases_dir=cases_dir)
        if task.type == "netcheck":
            # tag: gmzpt
            self._process_netcheck(task, paths, stop)
            return
        module = None if task.target in ("", "full") else task.target
        if module or task.type != "analyze":
            _snapshot_history(paths)  # re-run: keep the previous results

        def on_step(event: str, rec: dict[str, Any]) -> None:
            # live sub-steps: a "running" row (with its precise start, for the
            # UI's ticking counter) replaced by the timed record when it ends
            with self._lock:
                if event == "start":
                    task.steps = list(task.steps) + [{"step": rec["step"], "status": "running",
                                                      "started_utc": _now_ms()}]
                    task.phase = rec["step"]
                elif event == "progress":
                    # progress inside the running step, e.g. "script 7/23"
                    steps = list(task.steps)
                    for i in range(len(steps) - 1, -1, -1):
                        if steps[i].get("status") == "running" and steps[i]["step"] == rec.get("step"):
                            steps[i] = {**steps[i], "detail": rec.get("detail", "")}
                            break
                    task.steps = steps
                else:
                    steps = list(task.steps)
                    for i in range(len(steps) - 1, -1, -1):
                        if steps[i].get("status") == "running" and steps[i]["step"] == rec["step"]:
                            steps[i] = dict(rec)
                            break
                    else:
                        steps.append(dict(rec))
                    task.steps = steps

        task.steps = []
        analyze.set_step_listener(on_step)
        analyze.set_cancel(stop)
        error = None
        try:
            analyze.run_analysis(paths.root, module=module)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)
        finally:
            analyze.set_step_listener(None)
            analyze.set_cancel(None)

        summary = read_json(paths.summary) or {}
        with self._lock:
            task.finished_utc = _now()
            task.duration_s = _duration(task)
            task.counts = summary.get("counts", {})
            task.steps = summary.get("steps") or task.steps
            task.phase = "done"
            self._running.pop(tid, None)
            if tid in self._cancel:
                task.state = CANCELLED
                self._cancel.discard(tid)
            elif error:
                task.state = FAILED
                task.error = error
            else:
                task.state = _FINAL_FROM_SUMMARY.get(summary.get("state", "completed"), COMPLETED)
        _append_attempt(paths, task)
        log.info("Task %s finished: %s (%.1fs)", tid, task.state, task.duration_s or 0.0)
        if task.type == "analyze" and task.state == COMPLETED:
            from . import reputation
            reputation.auto_after_analysis(paths.root)   # only when the analyst turned it on

    def _process_netcheck(self, task: Task, paths: CasePaths, stop: threading.Event) -> None:
        from . import netcheck

        error = None
        try:
            netcheck.run_task(paths.root, task.params, cancel=stop)
        except Exception as exc:  # noqa: BLE001
            error = str(exc)[:500]
        summary = read_json(paths.summary) or {}
        with self._lock:
            task.finished_utc = _now()
            task.duration_s = _duration(task)
            task.counts = summary.get("counts", {})
            task.steps = [_netcheck_step(task, error)]
            task.phase = "done"
            task.state = CANCELLED if stop.is_set() and error else FAILED if error else COMPLETED
            task.error = None if task.state == CANCELLED else error
            self._running.pop(task.id, None)
            self._cancel.discard(task.id)
        _append_attempt(paths, task)
        log.info("Network check %s finished: %s", task.id, task.state)


def _netcheck_step(task: Task, error: str | None) -> dict[str, Any]:
    p = task.params
    what = p.get("target") or p.get("check_id", "")
    if p.get("kind") == "submit":
        what = f"form #{int(p.get('form', 0)) + 1} of {p.get('check_id')}"
    return {"step": f"netcheck: {p.get('kind')} {what}"[:200], "status": "error" if error else "ok",
            "note": error, "duration_s": task.duration_s}


# Process-wide singleton: one shared queue drained by a small worker pool.
manager = TaskManager()
