"""Memory and CPU limits for the external tools that parse untrusted binaries (GoReSym, rizin, the Garble
emulator…): a crafted file must not take the analyst's machine with it.

:func:`spawn` starts the process with limits the operating system enforces:

* **Windows**: a Job Object with a per-process committed-memory limit, a per-process user CPU time limit and
  *kill on close* (the tool dies with DocuTraceX). The system kills a process over its CPU time with
  ``ERROR_NOT_ENOUGH_QUOTA``; over its memory, its allocations fail (the tool reports *out of memory*).
* **Linux / macOS**: ``RLIMIT_DATA`` (heap and anonymous mappings) and ``RLIMIT_CPU`` (``SIGXCPU``, then
  ``SIGKILL``), set in the child before it runs.

On top of either, a watchdog thread measures the resident memory (psutil) and kills the process over the
limit: the fallback when the system limit could not be set, and a cut-off a tool that reserves memory
lazily cannot dodge. :func:`communicate` waits with a wall-clock timeout too, and :func:`cause` says which
limit stopped it (``memory`` / ``cpu`` / ``time``) for the analyst.
"""
from __future__ import annotations

import contextlib
import ctypes
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any

ERROR_NOT_ENOUGH_QUOTA = 1816
_OOM = ("out of memory", "cannot allocate memory", "could not allocate", "memoryerror", "std::bad_alloc",
        "failed to allocate", "not enough memory", "fatal error: runtime: out of memory")


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, default)))
    except ValueError:
        return default


@dataclass
class Limits:
    mem_mb: int = 0               # 0: none
    cpu_s: int = 0                # CPU time of the process (user), 0: none
    how: list[str] = field(default_factory=list)
    killed: str | None = None     # set by the watchdog

    def public(self) -> dict[str, Any]:
        return {"mem_mb": self.mem_mb or None, "cpu_s": self.cpu_s or None, "how": list(self.how)}


def default(kind: str = "tool") -> Limits:
    """The limits for a kind of tool, from ``DOCUTRACEX_<KIND>_MEM_MB`` / ``_CPU_S`` (0 turns one off)."""
    k = kind.upper()
    mem = {"GO": 2048, "EMU": 4096}.get(k, 3072)    # an emulator (Unicorn) reserves ~1 GB for its code cache
    cpu = {"GO": 300, "EMU": 300}.get(k, 900)
    return Limits(_env_int(f"DOCUTRACEX_{k}_MEM_MB", mem), _env_int(f"DOCUTRACEX_{k}_CPU_S", cpu))


# -- Windows: Job Object ------------------------------------------------------------------------------------
class _IoCounters(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                               "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _BasicLimit(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32), ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32), ("SchedulingClass", ctypes.c_uint32)]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BasicLimit), ("IoInfo", _IoCounters),
                ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


JOB_OBJECT_LIMIT_PROCESS_TIME = 0x2
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x100
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JobObjectExtendedLimitInformation = 9


def _job(proc: subprocess.Popen, lim: Limits) -> Any:
    """A Job Object with the limits, the process assigned to it; its handle (kept open while the process runs:
    closing it kills the process). None when it could not be made."""
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.CreateJobObjectW.restype = ctypes.c_void_p
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]
    k32.SetInformationJobObject.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    k32.AssignProcessToJobObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = _ExtendedLimit()
    flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if lim.mem_mb:
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.ProcessMemoryLimit = lim.mem_mb * 1024 * 1024
    if lim.cpu_s:
        flags |= JOB_OBJECT_LIMIT_PROCESS_TIME
        info.BasicLimitInformation.PerProcessUserTimeLimit = lim.cpu_s * 10_000_000      # 100 ns units
    info.BasicLimitInformation.LimitFlags = flags
    ok = k32.SetInformationJobObject(job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)) \
        and k32.AssignProcessToJobObject(job, ctypes.c_void_p(int(proc._handle)))
    if not ok:
        k32.CloseHandle(job)
        return None
    return (k32, job)


# -- POSIX: rlimits -----------------------------------------------------------------------------------------
def _preexec(lim: Limits):
    def set_limits() -> None:
        import resource
        if lim.mem_mb:
            b = lim.mem_mb * 1024 * 1024
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource.RLIMIT_DATA, (b, b))
        if lim.cpu_s:
            with contextlib.suppress(ValueError, OSError):
                resource.setrlimit(resource.RLIMIT_CPU, (lim.cpu_s, lim.cpu_s + 5))
    return set_limits


# -- spawn / wait ---------------------------------------------------------------------------------------------
class Limited:
    """A started process with its limits; use :func:`communicate`."""

    def __init__(self, proc: subprocess.Popen, lim: Limits, job: Any) -> None:
        self.proc, self.lim, self._job = proc, lim, job
        self.t0 = time.monotonic()
        self._stop = threading.Event()
        self._w = threading.Thread(target=self._watch, daemon=True)
        self._w.start()

    def _watch(self) -> None:
        if not self.lim.mem_mb:
            return
        try:
            import psutil
            ps = psutil.Process(self.proc.pid)
        except Exception:  # noqa: BLE001
            return
        cap = self.lim.mem_mb * 1024 * 1024
        while self.proc.poll() is None and not self._stop.wait(0.25):
            try:
                if ps.memory_info().rss > cap:
                    self.lim.killed = "memory"
                    self.proc.kill()
                    return
            except Exception:  # noqa: BLE001
                return

    def close(self) -> None:
        self._stop.set()
        self._w.join(timeout=1)
        if self._job:
            k32, job = self._job
            with contextlib.suppress(Exception):
                k32.CloseHandle(job)
            self._job = None


def spawn(cmd: list[str], lim: Limits, **kw: Any) -> Limited:
    """``subprocess.Popen(cmd, **kw)`` under ``lim``. Raises what Popen raises."""
    lim.how = []
    if os.name == "posix" and (lim.mem_mb or lim.cpu_s):
        kw["preexec_fn"] = _preexec(lim)
        lim.how.append("rlimit")
    proc = subprocess.Popen(cmd, **kw)
    job = None
    if os.name == "nt" and (lim.mem_mb or lim.cpu_s):
        try:
            job = _job(proc, lim)
        except Exception:  # noqa: BLE001
            job = None
        if job:
            lim.how.append("job object")
    if lim.mem_mb:
        lim.how.append("watchdog")
    return Limited(proc, lim, job)


def communicate(lp: Limited, timeout: float | None = None, input: Any = None) -> tuple[Any, Any, bool]:
    """(stdout, stderr, timed_out); kills it at ``timeout`` (wall clock)."""
    try:
        out, err = lp.proc.communicate(input=input, timeout=timeout)
        return out, err, False
    except subprocess.TimeoutExpired:
        lp.proc.kill()
        lp.close()                                     # Windows: with its job goes whatever it started, that shares its output
        try:
            out, err = lp.proc.communicate(timeout=10)
        except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
            out, err = getattr(exc, "stdout", None), getattr(exc, "stderr", None)
        return out, err, True
    finally:
        lp.close()


def cause(lp: Limited, timed_out: bool, stderr: Any = "") -> str | None:
    """Which limit stopped the process: ``memory``, ``cpu``, ``time`` or None."""
    if lp.lim.killed:
        return lp.lim.killed
    if timed_out:
        return "time"
    rc = lp.proc.returncode
    err = (stderr.decode("utf-8", "replace") if isinstance(stderr, bytes) else str(stderr or "")).lower()
    if lp.lim.mem_mb and rc not in (0, None) and any(m in err for m in _OOM):
        return "memory"
    if lp.lim.cpu_s and rc is not None:
        if os.name == "nt" and rc == ERROR_NOT_ENOUGH_QUOTA:
            return "cpu"
        if os.name == "posix" and rc in (-signal.SIGXCPU, -signal.SIGKILL) and \
                time.monotonic() - lp.t0 >= lp.lim.cpu_s * 0.9 / max(1, os.cpu_count() or 1):
            return "cpu"
    return None


def describe(what: str | None, lim: Limits, timeout: float | None = None) -> str:
    """The analyst-facing sentence for a limit that stopped a tool."""
    if what == "memory":
        return f"stopped at its memory limit ({lim.mem_mb} MB): the file may be crafted to exhaust it, or very large"
    if what == "cpu":
        return f"stopped at its CPU time limit ({lim.cpu_s} s)"
    if what == "time":
        return f"stopped at its time limit ({int(timeout or 0)} s)"
    return ""

