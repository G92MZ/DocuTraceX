"""One limit for a whole analysis: the portable Python and every tool it starts.

``limits.py`` bounds one tool; this bounds the sum. The analysis runs on the portable Python in a
process of its own, which starts dozens of others: :class:`Tree` holds them all, so that

* over the **memory** of the analysis (``DOCUTRACEX_ANALYSIS_MEM_MB``; default: three quarters of the
  machine's, at least 4 GB) or its **CPU time** (``DOCUTRACEX_ANALYSIS_CPU_S``; default: twice its time
  limit) the system or the watchdog ends it, and only that task fails;
* **Cancel** in Tasks ends it at once, tools included;
* it runs at a lower priority: the page keeps answering.

Windows: a Job Object, which every child inherits, killed when it is closed (also if DocuTraceX dies).
Elsewhere: the descendants are followed through ``ps`` / ``/proc`` (the tools start sessions of their own).
"""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .logging_config import get_logger

log = get_logger(__name__)
_WIN = os.name == "nt"
JOB_OBJECT_LIMIT_JOB_TIME = 0x4
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x200
STEP = 0.5                     # seconds between looks


class Stopped(RuntimeError):
    """The analysis was ended here; ``why``: memory / cpu / cancel."""

    def __init__(self, why: str, text: str) -> None:
        super().__init__(text)
        self.why = why


def total_ram_mb() -> int:
    try:
        if _WIN:
            class Status(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32)] \
                    + [(n, ctypes.c_uint64) for n in ("ullTotalPhys", "a", "b", "c", "d", "e", "f")]
            st = Status()
            st.dwLength = ctypes.sizeof(st)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(st))  # type: ignore[attr-defined]
            return int(st.ullTotalPhys >> 20)
        return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") >> 20)
    except (OSError, ValueError, AttributeError):
        return 0


def _env(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, default)))
    except ValueError:
        return default


def memory_limit_mb() -> int:
    ram = total_ram_mb()
    return _env("DOCUTRACEX_ANALYSIS_MEM_MB", max(4096, ram * 3 // 4) if ram else 0)


def cpu_limit_s(timeout: float | None) -> int:
    return _env("DOCUTRACEX_ANALYSIS_CPU_S", int(timeout * 2) if timeout else 0)


def popen_flags() -> dict[str, Any]:
    if _WIN:
        return {"creationflags": getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0x4000)
                | getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {"start_new_session": True}


def _processes() -> dict[int, tuple[int, str, int, float]]:
    """pid → (parent, start, resident KB, CPU seconds) of every process (Linux, macOS)."""
    out: dict[int, tuple[int, str, int, float]] = {}
    if Path("/proc/self/stat").exists():
        page, tick = os.sysconf("SC_PAGE_SIZE") // 1024, os.sysconf("SC_CLK_TCK")
        for d in os.listdir("/proc"):
            if d.isdigit():
                try:
                    f = Path("/proc", d, "stat").read_text().rsplit(") ", 1)[1].split()
                    if f[0] != "Z":
                        out[int(d)] = (int(f[1]), f[19], int(f[21]) * page, sum(map(int, f[11:15])) / tick)
                except (OSError, IndexError, ValueError):
                    continue
        return out
    try:
        r = subprocess.run(["ps", "-axo", "pid=,ppid=,rss=,time=,lstart="], capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return out
    for ln in r.stdout.splitlines():
        p = ln.split(None, 4)
        try:
            cpu = 0.0
            for x in p[3].replace("-", ":").split(":"):
                cpu = cpu * 60 + float(x)
            out[int(p[0])] = (int(p[1]), p[4], int(p[2]), cpu)
        except (IndexError, ValueError):
            continue
    return out


class Tree:
    """A started process and everything it starts. Use :meth:`wait`, then :meth:`close`."""

    def __init__(self, proc: subprocess.Popen, mem_mb: int = 0, cpu_s: int = 0) -> None:
        self.proc, self.mem_mb, self.cpu_s = proc, mem_mb, cpu_s
        self._job: Any = None
        self._known: dict[int, str] = {}
        self._cpu: dict[tuple[int, str], float] = {}
        if _WIN:
            try:
                self._job = self._make_job()
            except Exception as exc:  # noqa: BLE001
                log.warning("analysis without system limits: %s", exc)
        else:
            try:
                os.setpriority(os.PRIO_PROCESS, proc.pid, 5)
            except OSError:
                pass

    # -- Windows
    def _make_job(self) -> Any:
        from . import limits as L
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        k32.CreateJobObjectW.restype = ctypes.c_void_p
        k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
        for f, a in (("SetInformationJobObject", [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]),
                     ("AssignProcessToJobObject", [ctypes.c_void_p, ctypes.c_void_p]),
                     ("TerminateJobObject", [ctypes.c_void_p, ctypes.c_uint32]), ("CloseHandle", [ctypes.c_void_p]),
                     ("QueryInformationJobObject", [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p])):
            getattr(k32, f).argtypes = a
        job = k32.CreateJobObjectW(None, None)
        if not job:
            raise OSError(ctypes.get_last_error(), "CreateJobObject")  # type: ignore[attr-defined]
        info = L._ExtendedLimit()
        flags = L.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if self.mem_mb:
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
            info.JobMemoryLimit = self.mem_mb * 1024 * 1024
        if self.cpu_s:
            flags |= JOB_OBJECT_LIMIT_JOB_TIME
            info.BasicLimitInformation.PerJobUserTimeLimit = self.cpu_s * 10_000_000
        info.BasicLimitInformation.LimitFlags = flags
        if not (k32.SetInformationJobObject(job, L.JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info))
                and k32.AssignProcessToJobObject(job, ctypes.c_void_p(int(self.proc._handle)))):
            err = ctypes.get_last_error()  # type: ignore[attr-defined]
            k32.CloseHandle(job)
            raise OSError(err, "AssignProcessToJobObject")
        return k32, job

    def _peak_mb(self) -> int:
        from . import limits as L
        k32, job = self._job
        info = L._ExtendedLimit()
        if k32.QueryInformationJobObject(job, L.JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info), None):
            return int(info.PeakJobMemoryUsed >> 20)
        return 0

    def _cpu_used(self) -> float:
        """User CPU seconds of the job, the ended processes included (its exit codes vary)."""
        k32, job = self._job
        info = (ctypes.c_int64 * 6)()                 # JOBOBJECT_BASIC_ACCOUNTING_INFORMATION: TotalUserTime first
        if k32.QueryInformationJobObject(job, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            return info[0] / 10_000_000
        return 0.0

    # -- elsewhere
    def _look(self) -> tuple[int, float]:
        """Follow the descendants; (resident MB now, CPU seconds so far)."""
        ps = _processes()
        self._known = {p: s for p, s in self._known.items() if p in ps and ps[p][1] == s}
        if self.proc.pid in ps:
            self._known[self.proc.pid] = ps[self.proc.pid][1]
        grew = True
        while grew:                                   # children of the known ones, and theirs
            grew = False
            for pid, (parent, start, _, _) in ps.items():
                if pid not in self._known and parent in self._known:
                    self._known[pid] = start
                    grew = True
        for p, s in self._known.items():
            self._cpu[(p, s)] = ps[p][3]
        return sum(ps[p][2] for p in self._known) // 1024, sum(self._cpu.values())

    def kill(self) -> None:
        """End every process of the analysis."""
        if self._job:
            k32, job = self._job
            k32.TerminateJobObject(job, 1)
        elif _WIN:
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.proc.pid)], capture_output=True, timeout=30, check=False,
                           stdin=subprocess.DEVNULL)
        else:
            for _ in range(3):                        # one started while the others were ending
                self._look()
                if not self._known:
                    break
                for p in list(self._known):
                    try:
                        os.kill(p, signal.SIGKILL)
                    except OSError:
                        pass
                time.sleep(0.05)
        try:
            self.proc.kill()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            log.warning("process %s does not end", self.proc.pid)

    def wait(self, timeout: float | None = None, cancel: threading.Event | None = None) -> int:
        """The exit code. :class:`Stopped` on a limit or a cancel, ``subprocess.TimeoutExpired`` on time;
        in every case nothing of the analysis is left running."""
        end = None if timeout is None else time.monotonic() + timeout
        while True:
            try:
                rc = self.proc.wait(timeout=STEP)
                if self._job and rc != 0:             # the system refused memory or ended the job
                    if self.cpu_s and self._cpu_used() >= self.cpu_s * 0.97:
                        raise Stopped("cpu", self._text("cpu"))
                    if self.mem_mb and self._peak_mb() >= self.mem_mb * 0.97:
                        raise Stopped("memory", self._text("memory"))
                return rc
            except subprocess.TimeoutExpired:
                pass
            if cancel is not None and cancel.is_set():
                self.kill()
                raise Stopped("cancel", "Cancelled.")
            if end is not None and time.monotonic() > end:
                self.kill()
                raise subprocess.TimeoutExpired(self.proc.args, timeout or 0)
            if not _WIN and (self.mem_mb or self.cpu_s):
                mem, cpu = self._look()
                why = "memory" if self.mem_mb and mem > self.mem_mb else "cpu" if self.cpu_s and cpu > self.cpu_s else ""
                if why:
                    self.kill()
                    raise Stopped(why, self._text(why))

    def _text(self, why: str) -> str:
        if why == "memory":
            return (f"The analysis was stopped at its memory limit ({self.mem_mb} MB, all its tools together): the file may be "
                    "crafted to exhaust it, or very large (DOCUTRACEX_ANALYSIS_MEM_MB).")
        return f"The analysis was stopped at its CPU time limit ({self.cpu_s} s; DOCUTRACEX_ANALYSIS_CPU_S)."

    def close(self) -> None:
        """Nothing outlives the analysis (Windows: closing the job kills what is left)."""
        if self._job:
            k32, job = self._job
            k32.CloseHandle(job)
            self._job = None
        elif not _WIN and self._known:
            self._look()
            for p in list(self._known):
                try:
                    os.kill(p, signal.SIGKILL)
                except OSError:
                    pass
