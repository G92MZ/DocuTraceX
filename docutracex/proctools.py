"""Run an external tool with a HARD time limit, killing its whole process tree.

Why not plain ``subprocess.run(..., capture_output=True, timeout=...)``:
standalone tools built with PyInstaller *onefile* (floss.exe, capa.exe, diec
helpers...) are a bootloader that starts a CHILD process doing the real work.
On timeout, ``subprocess.run`` kills only the bootloader; the child keeps
running and keeps the inherited stdout/stderr pipe handles open — and on
Windows ``subprocess.run`` then calls ``communicate()`` with NO timeout, so it
blocks until that orphan finishes (or forever). Result: the analysis "hangs".

Here:
- output goes to temporary FILES, not pipes, so an orphan can never block us;
- on timeout the whole tree is killed (``taskkill /T /F`` on Windows, the
  process group elsewhere);
- the tool runs in its own process group (Windows) / session (POSIX).

Never raises: returns a record {rc, out, err, timed_out, duration_s, error}.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from .logging_config import get_logger

log = get_logger(__name__)

_WIN = sys.platform.startswith("win")
_OUT_CAP = 64 * 1024 * 1024   # never read more than this from a tool's stdout


_JOBS: dict[int, tuple[Any, Any]] = {}


def hold(proc: subprocess.Popen) -> subprocess.Popen:
    """Windows: ``proc`` and all it starts in a job, that ends them when it is closed: :func:`kill_tree` does not have to find
    them (``taskkill`` cannot, where the analysis runs with few permissions). :func:`let_go` when it is over."""
    if _WIN:
        from .limits import Limits, _job
        try:
            job = _job(proc, Limits())
        except Exception:  # noqa: BLE001
            job = None
        if job:
            _JOBS[proc.pid] = job
    return proc


def let_go(proc: subprocess.Popen) -> bool:
    """Close the job of :func:`hold`; whatever was still running in it ends. False: there was none."""
    job = _JOBS.pop(proc.pid, None)
    if job:
        job[0].CloseHandle(job[1])
    return bool(job)


def kill_tree(proc: subprocess.Popen) -> None:
    """Kill ``proc`` and every process it started."""
    try:
        if let_go(proc):
            pass
        elif _WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                           capture_output=True, timeout=30, stdin=subprocess.DEVNULL)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception as exc:  # noqa: BLE001
        log.warning("could not kill process tree %s: %s", proc.pid, exc)
    try:
        proc.kill()
    except Exception:  # noqa: BLE001
        pass
    try:
        proc.wait(timeout=10)
    except Exception:  # noqa: BLE001
        pass


def _read(f: Any, limit: int) -> str:
    try:
        f.seek(0)
        return f.read(limit).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return ""


def group() -> dict[str, Any]:
    """What Popen needs for :func:`kill_tree` to reach everything the process starts."""
    if _WIN:
        return {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {"start_new_session": True}


def run_bounded(cmd: list[str], timeout: int | None, cwd: Path | None = None,
                env: dict[str, str] | None = None, cancel: Any = None, limits: Any = None) -> dict[str, Any]:
    """Run ``cmd`` with a hard ``timeout`` (seconds; None: no limit). ``cancel`` (a
    threading.Event) stops it at any time, killing the tree like a timeout
    (``cancelled`` in the record). ``limits`` (:class:`docutracex.limits.Limits`): what the system holds it to. See the module docstring."""
    t0 = time.perf_counter()
    rec: dict[str, Any] = {"rc": None, "out": "", "err": "", "timed_out": False}
    kw = group()
    with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
        try:
            opts = dict(stdout=fo, stderr=fe, stdin=subprocess.DEVNULL, cwd=str(cwd) if cwd else None, env=env, **kw)
            if limits is not None:
                from .limits import spawn
                held = spawn(cmd, limits, **opts)
                proc = hold(held.proc)
            else:
                held, proc = None, hold(subprocess.Popen(cmd, **opts))
        except Exception as exc:  # noqa: BLE001
            rec["error"] = str(exc)
            rec["duration_s"] = round(time.perf_counter() - t0, 2)
            return rec
        try:
            if cancel is None:
                rec["rc"] = proc.wait(timeout=timeout)
            else:                              # wait in steps, so a cancel is seen within a second
                end = None if timeout is None else time.monotonic() + timeout
                while True:
                    try:
                        rec["rc"] = proc.wait(timeout=1)
                        break
                    except subprocess.TimeoutExpired:
                        if cancel.is_set():
                            rec["cancelled"] = True
                            log.info("%s cancelled — killing its process tree (pid %s)", Path(cmd[0]).name, proc.pid)
                            kill_tree(proc)
                            break
                        if end is not None and time.monotonic() > end:
                            raise
        except subprocess.TimeoutExpired:
            rec["timed_out"] = True
            log.warning("%s timed out after %ss — killing its process tree (pid %s)",
                        Path(cmd[0]).name, timeout, proc.pid)
            kill_tree(proc)
        except Exception as exc:  # noqa: BLE001
            rec["error"] = str(exc)
            kill_tree(proc)
<<<<<<< HEAD
        if held is not None:
            held.close()
=======
        let_go(proc)
>>>>>>> fix/boxps-layers
        rec["out"] = _read(fo, _OUT_CAP)
        rec["err"] = _read(fe, 1024 * 1024)[-4000:]
    rec["duration_s"] = round(time.perf_counter() - t0, 2)
    return rec
