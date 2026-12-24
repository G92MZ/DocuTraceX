"""One of the app's own helper processes, kept between files.

A helper that reads untrusted files runs in a process of its own, so a file that crashes it or hangs it takes
nothing else down. Starting one costs a quarter of a second (Python and the library it needs), and an installer brings
hundreds of programs. This keeps the process and hands it one file after another; the protection is the same, because
the one that crashes or runs out of time is thrown away and the next file gets a new one.

The helper reads a line of JSON (its argument) on stdin and answers with one line, ``MARK`` and JSON. It ends by
itself when stdin closes: when the app does.
"""

from __future__ import annotations

import atexit
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

MARK = "=>docutracex "
MAX_USES = 200                            # a new one now and then: what a library never frees goes with it
IDLE = 60.0                               # seconds without work before it is closed

_LOCK = threading.Lock()
_IDLE: dict[tuple[int, str], list[_Worker]] = {}
_TIDYING: set[tuple[int, str]] = set()                # the ones with a timer running


class Failed(Exception):
    """The helper ended or answered nonsense (not a timeout: that is TimeoutError)."""


class _Worker:
    def __init__(self, module: str) -> None:
        self.uses, self.last = 0, time.monotonic()
        self.lines: queue.Queue[str | None] = queue.Queue()
        self.p = subprocess.Popen(
            [sys.executable, "-m", module, "--serve"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            cwd=str(Path(__file__).resolve().parents[1]), creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        try:
            for ln in self.p.stdout or ():
                if ln.startswith(MARK):           # a library may print something of its own
                    self.lines.put(ln[len(MARK):])
        except (OSError, ValueError):
            pass
        self.lines.put(None)

    def ask(self, arg: Any, timeout: float) -> Any:
        self.uses += 1
        try:
            assert self.p.stdin is not None
            self.p.stdin.write(json.dumps(arg) + "\n")
            self.p.stdin.flush()
        except (OSError, ValueError) as exc:
            raise Failed(str(exc)) from exc
        try:
            ln = self.lines.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError from None
        if ln is None:
            raise Failed("it ended")
        try:
            return json.loads(ln)
        except ValueError as exc:
            raise Failed(str(exc)) from exc

    def close(self) -> None:
        for step in (lambda: self.p.stdin and self.p.stdin.close(), self.p.kill, lambda: self.p.wait(5)):
            try:
                step()
            except (OSError, ValueError, subprocess.SubprocessError):
                pass


def ask(module: str, arg: Any, timeout: float) -> Any:
    """What ``python -m module --serve`` answers to ``arg``. TimeoutError or Failed when it does not."""
    key = (os.getpid(), module)                   # a forked process does not share its parent's
    with _LOCK:
        idle = _IDLE.setdefault(key, [])
        w = idle.pop() if idle else None
    if w is None or w.p.poll() is not None:
        w = _Worker(module)
    try:
        out = w.ask(arg, timeout)
    except BaseException:
        w.close()
        raise
    if w.uses >= MAX_USES:
        w.close()
        return out
    w.last = time.monotonic()
    with _LOCK:
        idle.append(w)
        if key not in _TIDYING:
            _TIDYING.add(key)
            _later(key)
    return out


def _later(key: tuple[int, str]) -> None:
    t = threading.Timer(IDLE, _tidy, (key,))
    t.daemon = True
    t.start()


def _tidy(key: tuple[int, str]) -> None:
    now = time.monotonic()
    with _LOCK:
        idle = _IDLE.get(key) or []
        old = [w for w in idle if now - w.last >= IDLE - 1]
        idle[:] = [w for w in idle if w not in old]
        if idle:
            _later(key)
        else:
            _TIDYING.discard(key)
    for w in old:
        w.close()


@atexit.register
def _end() -> None:
    for (pid, _module), idle in list(_IDLE.items()):
        if pid == os.getpid():
            for w in idle:
                w.close()


def serve(answer: Any) -> None:
    """The helper's side: ``answer(arg)`` for each line, until stdin closes."""
    for ln in sys.stdin:
        out = json.dumps(answer(json.loads(ln)), default=str)
        sys.stdout.write(f"\n{MARK}{out}\n")
        sys.stdout.flush()
