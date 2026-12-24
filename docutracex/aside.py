"""Run one function on a file of a case in that case's container (docutracex/isolation.py), for what the web service needs
at once: identify an upload, open an archive of samples, a view of the Hex or Registry tabs, one more function decompiled.

``@apart(...)`` marks such a function. Called in the web service, it runs in a process of its own, isolated. Where there is no
container (another system, turned off in Settings) it is still a process of the portable Python, which has the libraries that
read files: the web service may run on a Python without them. Called inside a container, or when both are the same Python, it
is the function and nothing else.

The arguments and the result are plain data (JSON, with bytes, tuples and paths marked). The result is what a process that has
read a hostile file says: ``check`` looks at it before it is used, wherever it is more than text to show.
"""

from __future__ import annotations

import base64
import builtins
import contextlib
import functools
import importlib
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

from . import isolation
from .errors import DocuTraceXError
from .logging_config import get_logger

log = get_logger(__name__)
ENV = "DOCUTRACEX_APART"                 # set inside, without a container: the folder of the request
REQUEST, ANSWER = "request.json", "answer.json"
MAX_ANSWER = 512 * 1024 * 1024
_ERRORS = ("ValueError", "TimeoutError", "FileNotFoundError", "RuntimeError", "LookupError", "KeyError", "PermissionError", "OSError")


class Failed(DocuTraceXError, RuntimeError):
    """It ended without an answer: the file made it fail, or it ran out of time or memory. It is not tried outside."""


# ------------------------------------------------------------------ data
def pack(v: Any) -> Any:
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (bytes, bytearray)):
        return {"@b": base64.b64encode(bytes(v)).decode("ascii")}
    if isinstance(v, Path):
        return {"@p": str(v)}
    if isinstance(v, tuple):
        return {"@t": [pack(x) for x in v]}
    if isinstance(v, (list, set, frozenset)):
        return [pack(x) for x in v]
    if isinstance(v, dict):
        if all(isinstance(k, str) and not k.startswith("@") for k in v):
            return {k: pack(x) for k, x in v.items()}
        return {"@d": [[pack(k), pack(x)] for k, x in v.items()]}
    return str(v)


def unpack(v: Any) -> Any:
    if isinstance(v, list):
        return [unpack(x) for x in v]
    if isinstance(v, dict):
        if len(v) == 1:
            (k, x), = v.items()
            if k == "@b":
                return base64.b64decode(x)
            if k == "@p":
                return Path(x)
            if k == "@t":
                return tuple(unpack(y) for y in x)
            if k == "@d":
                return {unpack(a): unpack(b) for a, b in x}
        return {k: unpack(x) for k, x in v.items()}
    return v


# ------------------------------------------------------------------ outside
_BUSY: dict[str, threading.Lock] = {}
_BUSY_LOCK = threading.Lock()


def _turn(root: Path) -> threading.Lock:
    with _BUSY_LOCK:
        return _BUSY.setdefault(str(root), threading.Lock())


def _full(v: Any) -> Any:
    return v.resolve() if isinstance(v, Path) else v


def apart(root: Callable[..., Path | None] | None = None, timeout: int = 120, mem_mb: int = 2048, writes: bool = False,
          check: Callable[[Any, Path], Any] | None = None, plain: bool = True) -> Callable:
    """``root(*args)``: the folder it works on, the only one it is let into (none: an empty one of its own). ``writes``: it
    changes the case's results, so one at a time in each case. ``check(result, root)``: returns the result to use.
    ``plain=False``: without a container it is the function itself, that has its own way to reach the portable Python."""
    def deco(f: Callable) -> Callable:
        @functools.wraps(f)
        def call(*a: Any, **k: Any) -> Any:
            if isolation.inside() or os.environ.get(ENV):
                return f(*a, **k)
            isolation.first_check()
            other = _other_python() if plain else None
            if not isolation.usable() and other is None:
                return f(*a, **k)
            a, k = tuple(map(_full, a)), {n: _full(v) for n, v in k.items()}
            own = None
            where = root(*a, **k) if root else None
            if where is None:
                where = own = Path(tempfile.mkdtemp(prefix="dtx-apart-"))
            where = Path(where).resolve()
            turn = _turn(where) if writes else None
            if turn and not turn.acquire(timeout=600):
                raise TimeoutError("another analysis of this case is still running")
            try:
                done, value = _run(f, a, k, where, timeout, mem_mb)
                if not done:                           # no container here, and Settings allow to go on without it
                    if other is None:
                        return f(*a, **k)
                    _, value = _run(f, a, k, where, timeout, mem_mb, contained=False)
                return check(value, where) if check else value
            finally:
                if turn:
                    turn.release()
                if own:
                    shutil.rmtree(own, ignore_errors=True)
        call._apart = True  # type: ignore[attr-defined]
        return call
    return deco


def _other_python() -> Path | None:
    """The portable Python, when it is not the one of this process."""
    from .config import settings
    py = settings.portable_python()
    return py if py and py.resolve() != Path(sys.executable).resolve() else None


class _Plain:
    """Like :class:`docutracex.isolation.Run`, without a container."""

    def __init__(self, cmd: list[str], env: dict[str, str]) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="dtx-apart-"))
        (self.dir / "tmp").mkdir()
        self.cmd, self.env = cmd, {**env, ENV: str(self.dir)}

    def close(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)


def _run(f: Callable, a: tuple, k: dict, root: Path, timeout: int, mem_mb: int, contained: bool = True) -> tuple[bool, Any]:
    from . import native
    from .config import APP_ROOT, settings
    from .limits import Limits
    from .proctools import run_bounded
    py = settings.portable_python()
    if py is None:                                     # the one of the web service is not the container's to read
        if isolation.mode() == "required":
            raise isolation.Unavailable("It was not done: it has to be isolated (Settings), and that needs the portable Python of DocuTraceX")
        return False, None
    cmd = [str(py), "-m", "docutracex.aside"]
    run: Any = isolation.start(cmd, root, native.subprocess_env(), light=True) if contained else _Plain(cmd, native.subprocess_env())
    if run is None:
        return False, None
    what = f"{f.__module__.rpartition('.')[2]}.{f.__name__}"
    try:
        (run.dir / REQUEST).write_text(json.dumps({"module": f.__module__, "name": f.__qualname__, "args": pack(a), "kw": pack(k)}),
                                       encoding="utf-8")
        r = run_bounded(run.cmd, timeout, cwd=APP_ROOT, env=run.env, limits=Limits(mem_mb=mem_mb))
        why = isolation.failed(r.get("rc"), r.get("err") or "") if contained else None
        if why:
            isolation.broken(why)                      # "required": raises
            return False, None
        out = _answer(run.dir / "tmp" / ANSWER)
    finally:
        run.close()
        if contained:
            isolation.sweep(root)
    if out is None:
        if r.get("timed_out"):
            raise TimeoutError(f"it took longer than {timeout} s")
        log.warning("%s on a file of %s ended without an answer (%s): %s", what, root.name, r.get("rc"), (r.get("err") or "").strip()[-400:])
        raise Failed("the file could not be read: the process that was reading it failed")
    if "error" in out:
        raise _error(f.__module__, str(out.get("error")), str(out.get("text") or "")[:2000])
    return True, unpack(out.get("ok"))


def _answer(p: Path) -> dict[str, Any] | None:
    try:
        st = os.lstat(p)
        if not stat.S_ISREG(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400 or st.st_size > MAX_ANSWER:
            return None
        got = json.loads(p.read_text(encoding="utf-8"))
        return got if isinstance(got, dict) else None
    except (OSError, ValueError, RecursionError):
        return None


def _error(module: str, name: str, text: str) -> Exception:
    """The same error it raised: a usual one, or one of its own module."""
    if name in _ERRORS:
        return getattr(builtins, name)(text)
    own = getattr(sys.modules.get(module), name, None)
    if isinstance(own, type) and issubclass(own, Exception) and own.__module__ == module:
        return own(text)
    return RuntimeError(f"{name}: {text}"[:500])


def of_case(path: Path, *_a: Any, **_k: Any) -> Path:
    """``root`` for a function about a stored file."""
    return isolation.case_of(path) or Path(path).parent


def files_in(root: Path, names: list[Any]) -> list[Path]:
    """Those of ``names`` that are regular files under ``root``, reached through no link."""
    return [p for p in (isolation.plain_file(n, (root,)) for n in names) if p is not None]


# ------------------------------------------------------------------ inside
def main() -> int:
    folder = os.environ.get(isolation.ENV_DESK) if isolation.inside() else os.environ.get(ENV)
    if not folder:
        print("this is started by DocuTraceX", file=sys.stderr)
        return 2
    here = Path(folder)
    q = json.loads((here / REQUEST).read_text(encoding="utf-8"))
    out: dict[str, Any]
    try:
        f = getattr(importlib.import_module(q["module"]), q["name"])
        if not getattr(f, "_apart", False):
            raise ValueError("not a function to run apart")
        out = {"ok": pack(f(*unpack(q["args"]), **unpack(q["kw"])))}
    except Exception as exc:  # noqa: BLE001 - it goes back to who asked
        out = {"error": type(exc).__name__, "text": str(exc)}
    part = here / "tmp" / (ANSWER + ".part")
    with open(part, "w", encoding="utf-8") as fh:
        json.dump(out, fh)
    os.replace(part, here / "tmp" / ANSWER)
    with contextlib.suppress(OSError, ValueError):
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
