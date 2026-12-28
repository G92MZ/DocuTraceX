"""Deleting cases: one, from the Cases tab (admin only), or the old ones, by themselves, when the admin asks for
it (Settings → Data; off by default).

A case is old when nothing in it has changed for the days set: an analysis, a mark or a comment
starts the count again. One with a task waiting or running is never touched. Each
deletion is written to the audit trail.
"""

from __future__ import annotations

import os
import shutil
import stat
import threading
import time
from pathlib import Path
from typing import Any

from . import appsettings, audit
from .logging_config import get_logger

log = get_logger(__name__)
MAX_DAYS = 3650
EVERY = 6 * 3600
_lock = threading.Lock()
_GONE = ".deleted-"          # a case on its way out: no longer listed, and removed later if something kept it


class Busy(RuntimeError):
    """The case cannot be deleted now."""


def days() -> int:
    try:
        return max(0, min(MAX_DAYS, int((appsettings.load().get("retention") or {}).get("days") or 0)))
    except (TypeError, ValueError):
        return 0


def set_days(n: Any) -> int:
    n = int(n)
    if not 0 <= n <= MAX_DAYS:
        raise ValueError(f"days must be 0 (never) to {MAX_DAYS}")
    data = appsettings.load()
    data["retention"] = {"days": n}
    appsettings.save(data)
    return n


def _last_change(root: Path) -> float:
    last = 0.0
    for d in (root, root / "results"):
        try:
            last = max([last, *(e.stat().st_mtime for e in os.scandir(d) if e.is_file(follow_symlinks=False))])
        except OSError:
            continue
    return last


def old_cases(n: int, now: float | None = None) -> list[Path]:
    """Folders of cases with no change in ``n`` days (none for 0)."""
    from .config import settings
    if n <= 0:
        return []
    limit = (time.time() if now is None else now) - n * 86400
    out = []
    try:
        entries = [e for e in os.scandir(settings.cases_dir) if e.is_dir(follow_symlinks=False)]
    except OSError:
        return []
    for e in entries:
        p = Path(e.path)
        if not e.name.startswith(".") and (p / "case.json").is_file() and 0 < _last_change(p) < limit:       # only what is a case
            out.append(p)
    return sorted(out)


def _busy() -> set[str]:
    from .tasks import _ACTIVE, manager
    return {t["analysis_id"] for t in manager.list() if t["state"] in _ACTIVE}


def _writable(func: Any, path: str, _exc: Any) -> None:
    """The original of a case is read-only: Windows does not delete it like that."""
    os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
    func(path)


def _remove(folder: Path) -> None:
    try:
        shutil.rmtree(folder, onexc=_writable)
    except TypeError:                                 # Python < 3.12
        shutil.rmtree(folder, onerror=_writable)


def delete_case(root: Path) -> None:
    """The case's folder, with everything in it. It is renamed first: when another program has one of its files open
    Windows refuses that, and then nothing is lost; a case is never left half deleted."""
    from .config import settings
    base = settings.cases_dir.resolve()
    root = root.resolve()
    if root.parent != base or not (root / "case.json").is_file():
        raise ValueError(f"not a case: {root}")
    gone = base / f"{_GONE}{root.name}"
    os.rename(root, gone)
    try:
        _remove(gone)
    except OSError as exc:
        log.warning("%s: part of the deleted case is still there, it is tried again later: %s", gone.name, exc)


def clean() -> None:
    """What was left of deleted cases."""
    from .config import settings
    try:
        left = [Path(e.path) for e in os.scandir(settings.cases_dir) if e.name.startswith(_GONE) and e.is_dir(follow_symlinks=False)]
    except OSError:
        return
    for p in left:
        try:
            _remove(p)
        except OSError as exc:
            log.warning("%s not removed yet: %s", p.name, exc)


def delete_now(analysis_id: str) -> str:
    """Delete one case, asked for by an admin; the name of its file. CaseError: there is no such case.
    Busy: a task of the case is waiting or running, or another program has one of its files open."""
    from .cases import get_case
    from .storage import CasePaths
    from .tasks import manager
    with _lock:
        name = str((get_case(analysis_id).get("original") or {}).get("filename") or "")
        if analysis_id in _busy():
            raise Busy("This case has a task waiting or running: cancel it in Tasks, or wait for it to end.")
        try:
            delete_case(CasePaths(analysis_id).root)
        except OSError as exc:
            log.warning("case %s not deleted: %s", analysis_id, exc)
            raise Busy("Nothing was deleted: another program has a file or the folder of this case open. Close it and try again.") from exc
        manager.forget(analysis_id)
    log.info("case %s deleted", analysis_id)
    return name


def run_once(now: float | None = None) -> list[str]:
    """Delete the old cases; their ids."""
    n, gone = days(), []
    if not n:
        return gone
    with _lock:
        for p in old_cases(n, now):
            if p.name in _busy():
                continue
            try:
                delete_case(p)
            except (OSError, ValueError) as exc:
                log.warning("old case %s not deleted: %s", p.name, exc)
                continue
            gone.append(p.name)
            audit.record("(automatic)", "deleted an old case", case=p.name, detail=f"no change in {n} days")
    if gone:
        log.info("%d case(s) with no change in %d days deleted", len(gone), n)
    return gone


def start() -> None:
    """Look now and every few hours, while the app runs."""
    def loop() -> None:
        time.sleep(60)
        while True:
            try:
                clean()
                run_once()
            except Exception:
                log.exception("old cases not looked at")
            time.sleep(EVERY)
    threading.Thread(target=loop, name="dtx-retention", daemon=True).start()
