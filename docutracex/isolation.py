"""The analysis of a file, kept apart from the rest of the machine (Windows: AppContainer).

The analysis never runs the sample, but it reads it with dozens of parsers, and a file made to exploit one of them
would run with the analyst's account. Inside the container that code can

* read Windows, the installed programs, DocuTraceX's own code and tools, and **its case**;
* write in its case and in a temporary folder of its own;

and it cannot read the analyst's files, the other cases or ``config/`` (users, keys), use the network, touch other
programs, or outlive the task. Every case has its own container: one cannot read another's.

How: ``isolate_launch.py`` starts the program with a *lowbox* token. No administrator rights, no Windows feature, no
extra account. A folder is opened to it with an entry in its permissions: one for "DocuTraceX may read this" on the
app's own folders (once per installation), one for the case on its folder.

What the container writes is not trusted either: links to other folders are removed from the case before the web
service reads it (:func:`sweep`), and pickles of the tools stay in the case, for its container only (:func:`cache_dir`).

``analysis.isolation`` in the settings: ``on`` (default: isolated where it works, said in the case where it does not),
``required`` (an analysis that cannot be isolated fails) or ``off``. Linux and macOS: not available.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import isolate_launch as launcher
from .config import APP_ROOT, settings
from .logging_config import get_logger

log = get_logger(__name__)

MODES = ("on", "required", "off")
ENV = "DOCUTRACEX_ISOLATED"            # set inside: the case's folder
ENV_TMP = "DOCUTRACEX_ISOLATED_TMP"    # Windows points TEMP at a folder of the container that does not exist
FAILED, RC_FAILED = launcher.FAILED, launcher.RC_FAILED
APP_READ = "docutracexAppRead"         # the capability that opens the app's folders
_SECRET_ENV = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL")
_LOCK = threading.Lock()
_STATE: dict[str, Any] = {}            # the last check of this process: {"ok", "why", "checked"}


class Unavailable(RuntimeError):
    """The analysis had to be isolated (``required``) and could not be."""


# ------------------------------------------------------------------ settings and state
def mode() -> str:
    from . import appsettings
    m = str(os.environ.get("DOCUTRACEX_ISOLATION") or (appsettings.load().get("analysis") or {}).get("isolation") or "on").lower()
    return m if m in MODES else "on"


def set_mode(m: str) -> str:
    from . import appsettings
    m = str(m).lower()
    if m not in MODES:
        raise ValueError(f"isolation must be one of {', '.join(MODES)}")
    data = appsettings.load()
    data.setdefault("analysis", {})["isolation"] = m
    appsettings.save(data)
    return m


def supported() -> bool:
    return os.name == "nt" and sys.getwindowsversion() >= (6, 2)  # type: ignore[attr-defined]


def inside() -> bool:
    """Is this process in the container?"""
    return bool(os.environ.get(ENV))


def public() -> dict[str, Any]:
    st = dict(_STATE)
    return {"isolation": mode(), "isolation_modes": list(MODES), "isolation_supported": supported(),
            "isolation_ok": st.get("ok"), "isolation_why": st.get("why", "")}


# ------------------------------------------------------------------ permissions
def _system32(exe: str) -> str:
    return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / exe)


def _icacls(path: Path, *args: str, timeout: int = 900) -> None:
    r = subprocess.run([_system32("icacls.exe"), str(path), *args, "/Q"], capture_output=True, timeout=timeout, check=False,
                       stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise OSError(f"icacls {path.name}: {(r.stderr or r.stdout).decode('mbcs', 'replace').strip()[-300:]}")


def container_name(case_root: Path) -> str:
    return f"DocuTraceX.{case_root.name}"[:64]


def app_folders() -> list[Path]:
    """What every analysis may read: the code, the tools and the YARA rules. Never ``config/`` nor ``cases/``."""
    out = [APP_ROOT / "docutracex", settings.tools_dir, settings.yara_dir, APP_ROOT / "VERSION"]
    py = settings.portable_python()
    if py and settings.tools_dir not in py.parents:
        out.append(py.parent)                       # DOCUTRACEX_PYTHON: another folder
    return [p for p in out if p.exists()]


def _marker() -> Path:
    return settings.tools_dir / "isolation.json"


def _signature() -> str:
    """Changes when a tool is installed or DocuTraceX is updated: the permissions are looked at again."""
    parts = [str(APP_ROOT), (APP_ROOT / "VERSION").read_text(encoding="utf-8").strip() if (APP_ROOT / "VERSION").is_file() else ""]
    for d in app_folders():
        with contextlib.suppress(OSError):
            parts += [f"{e.name}:{int(e.stat().st_mtime)}" for e in sorted(os.scandir(d), key=lambda e: e.name)
                      if e.is_dir() and e.name not in ("cache", "reputation", "__pycache__")] if d.is_dir() else [d.name]
    import hashlib
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def open_app_folders(force: bool = False) -> None:
    """Let the containers read the app's folders. Once: Windows passes it on to what they hold, now and later."""
    sig = _signature()
    with _LOCK:
        try:
            done = json.loads(_marker().read_text(encoding="utf-8")).get("signature") == sig
        except (OSError, ValueError, AttributeError):
            done = False
        if done and not force:
            return
        t0 = time.monotonic()
        cap = launcher.capability_sid(APP_READ)
        _icacls(APP_ROOT, "/grant", f"*{cap}:(RX)")                       # this folder only: to find the package in it
        for p in app_folders():
            _icacls(p, "/grant", f"*{cap}:(OI)(CI)(RX)" if p.is_dir() else f"*{cap}:(R)")
        # a tool moved here from another folder keeps the permissions it had there: inherited again
        for p in (settings.tools_dir,):
            for e in os.scandir(p):
                if e.is_dir() and not e.is_symlink():
                    with contextlib.suppress(OSError):
                        _icacls(Path(e.path), "/reset", "/T", "/C")
        _marker().write_text(json.dumps({"signature": sig, "capability": cap}), encoding="utf-8")
        log.info("isolation: the app's folders are readable from the containers (%.1f s)", time.monotonic() - t0)


def open_case(case_root: Path) -> None:
    _icacls(case_root, "/grant", f"*{launcher.package_sid(container_name(case_root))}:(OI)(CI)(M)")


# ------------------------------------------------------------------ one run
def _config_copy(to: Path) -> None:
    """The settings the rules look at (own domains, trusted services…), without a key or a password."""
    from . import appsettings
    to.mkdir(parents=True, exist_ok=True)
    (to / "settings.json").write_text(json.dumps(appsettings.map_protected(appsettings.load(), lambda _v: "")), encoding="utf-8")


_USERS: dict[str, int] = {}            # container → processes of this app using it: forgotten with the last one


def _profile(name: str, use: bool) -> None:
    with _LOCK:
        n = _USERS.get(name, 0) + (1 if use else -1)
        if use and n == 1:
            launcher.profile(name, True)
        elif not use and n <= 0:
            launcher.profile(name, False)
        _USERS[name] = max(n, 0)


def forget_old() -> int:
    """Containers of cases a closed or crashed app left registered."""
    import winreg
    base = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings"
    names = []
    with contextlib.suppress(OSError), winreg.OpenKey(winreg.HKEY_CURRENT_USER, base) as k:  # type: ignore[attr-defined]
        for i in range(winreg.QueryInfoKey(k)[0]):  # type: ignore[attr-defined]
            with contextlib.suppress(OSError), winreg.OpenKey(k, winreg.EnumKey(k, i)) as s:  # type: ignore[attr-defined]
                names.append(str(winreg.QueryValueEx(s, "Moniker")[0]))  # type: ignore[attr-defined]
    old = [n for n in names if n.lower().startswith("docutracex.") and not _USERS.get(n)]
    for n in old:
        launcher.profile(n, False)
    return len(old)


class Run:
    """What one isolated process needs. ``cmd`` and ``env`` are ready to start; :meth:`close` removes the rest."""

    def __init__(self, cmd: list[str], case_root: Path, env: dict[str, str] | None = None, cwd: Path | None = None) -> None:
        case_root = Path(case_root).resolve()
        open_app_folders()
        open_case(case_root)
        seed(case_root)
        self.case_root = case_root
        self.dir = Path(tempfile.mkdtemp(prefix="dtx-iso-")).resolve()
        self.name = name = container_name(case_root)
        self._registered = False
        try:
            _profile(name, True)
            self._registered = True
            (self.dir / "tmp").mkdir()
            _config_copy(self.dir / "config")
            (self.dir / "spec.json").write_text(json.dumps({
                "name": name, "capabilities": [launcher.capability_sid(APP_READ)], "cwd": str(cwd or APP_ROOT)}), encoding="utf-8")
            _icacls(self.dir, "/grant", f"*{launcher.package_sid(name)}:(OI)(CI)(M)")
        except BaseException:
            self.close()
            raise
        e = {k: v for k, v in (env if env is not None else os.environ).items() if not any(s in k.upper() for s in _SECRET_ENV)}
        tmp = str(self.dir / "tmp")
        e.update({ENV: str(case_root), ENV_TMP: tmp, "TEMP": tmp, "TMP": tmp, "DOCUTRACEX_CONFIG_DIR": str(self.dir / "config"),
                  "DOTNET_EnableDiagnostics": "0", "DOTNET_CLI_HOME": tmp, "POWERSHELL_TELEMETRY_OPTOUT": "1"})
        self.env = e
        py = settings.portable_python() or Path(sys.executable)
        self.cmd = [str(py), "-I", "-S", str(Path(launcher.__file__).resolve()), str(self.dir / "spec.json"), "--", *map(str, cmd)]

    def close(self) -> None:
        if self._registered:
            self._registered = False
            _profile(self.name, False)
        for _ in range(3):
            shutil.rmtree(self.dir, onerror=_writable)
            if not self.dir.exists():
                return
            time.sleep(0.3)


def _writable(f: Any, p: str, _e: Any) -> None:
    with contextlib.suppress(OSError):
        os.chmod(p, stat.S_IWRITE)
        f(p)


def failed(rc: int | None, err: str) -> str | None:
    """Why the container could not be started (nothing ran), or None."""
    if rc != RC_FAILED or FAILED not in err:
        return None
    return err.split(FAILED, 1)[1].splitlines()[0][:300]


def start(cmd: list[str], case_root: Path, env: dict[str, str] | None = None, cwd: Path | None = None) -> Run | None:
    """``cmd`` ready to run in the container of ``case_root``; None to run it as before (off, not here, or it cannot
    be prepared: :func:`note` says so in the case). ``required``: raises :class:`Unavailable` instead."""
    m = mode()
    if m == "off" or inside():
        return None
    why = "" if supported() else "only on Windows"
    if not why and _STATE.get("ok") is False:
        why = str(_STATE.get("why") or "the check failed")
    if not why:
        try:
            return Run(cmd, case_root, env, cwd)
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            why = str(exc)[:300]
            log.warning("isolation could not be prepared for %s: %s", Path(case_root).name, why)
    if m == "required":
        raise Unavailable(f"The analysis was not started: it has to be isolated (Settings) and it cannot be: {why}")
    return None


def usable() -> bool:
    """Will a process started now be isolated? (``required``: yes, or it is not started.)"""
    m = mode()
    return m == "required" or (m == "on" and supported() and _STATE.get("ok") is not False)


def bounded(cmd: list[str], case_root: Path, timeout: int | None, cancel: Any = None) -> dict[str, Any]:
    """:func:`docutracex.proctools.run_bounded` in the case's container. Its record says ``error`` when it cannot be
    started there: a tool whose work stays in the container's folder is not run outside it."""
    from .proctools import run_bounded
    try:
        run = start(cmd, case_root)
    except Unavailable as exc:
        return {"rc": None, "out": "", "err": "", "timed_out": False, "error": str(exc)}
    if run is None:
        return {"rc": None, "out": "", "err": "", "timed_out": False, "error": "the container could not be prepared: run it again"}
    try:
        r = run_bounded(run.cmd, timeout, env=run.env, cancel=cancel)
    finally:
        run.close()
        sweep(case_root)
    why = failed(r.get("rc"), r.get("err") or "")
    if why:
        r["error"] = f"the container could not be started: {why}"
        with contextlib.suppress(Unavailable):
            broken(why)
    return r


def broken(why: str) -> None:
    """The container did not start: the next analyses do not try again until the app is restarted or the setting saved."""
    _STATE.update(ok=False, why=why, checked=time.time())
    log.warning("isolation: the container could not be started: %s", why)
    if mode() == "required":
        raise Unavailable(f"The analysis was not started: it has to be isolated (Settings) and it cannot be: {why}")


def note(case_root: Path, used: bool) -> None:
    """In the case: whether its last analysis was isolated and, if it should have been, why not."""
    from .storage import CasePaths, read_json, write_json
    f = CasePaths(Path(case_root).name, cases_dir=Path(case_root).parent).manifest
    m = read_json(f)
    if not isinstance(m, dict):
        return
    why = "" if used else "turned off in Settings" if mode() == "off" else str(_STATE.get("why") or ("" if supported() else "only on Windows"))
    rec = {"used": used, **({"why": why} if why else {})}
    if (m.get("analysis") or {}).get("isolation") != rec:
        m.setdefault("analysis", {})["isolation"] = rec
        write_json(f, m)


def case_of(path: Path) -> Path | None:
    """The case a stored file belongs to."""
    base = Path(settings.cases_dir).resolve()
    with contextlib.suppress(ValueError, OSError):
        rel = Path(path).resolve().relative_to(base)
        if len(rel.parts) > 1 and not rel.parts[0].startswith("."):
            return base / rel.parts[0]
    return None


# ------------------------------------------------------------------ what comes out is not trusted
def sweep(case_root: Path) -> list[str]:
    """Remove links (symbolic, junctions) a process left in the case: the web service would follow them out of it."""
    gone: list[str] = []
    todo = [Path(case_root)]
    while todo:
        d = todo.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
                link = e.is_symlink() or bool(getattr(st, "st_file_attributes", 0) & 0x400)        # any reparse point
                if link:
                    (os.rmdir if e.is_dir() and not (e.is_symlink() and os.name != "nt") else os.unlink)(e.path)
                    gone.append(str(Path(e.path).relative_to(case_root)))
                elif e.is_dir(follow_symlinks=False):
                    todo.append(Path(e.path))
            except OSError as exc:
                log.warning("isolation: %s could not be checked: %s", e.path, exc)
    if gone:
        log.warning("isolation: links removed from case %s: %s", Path(case_root).name, ", ".join(gone[:20]))
    return gone


PENDING = "shared_pending.json"
_CACHED = r"%s\.[\w.-]{1,60}\.json"


def pending(case_root: Path, what: str, data: Any) -> None:
    """Inside: something that needs what other cases left (the C2 and ML indexes). :func:`share` does it outside."""
    from .storage import read_json, write_json
    f = Path(case_root) / "results" / PENDING
    write_json(f, {**(read_json(f) or {}), what: data})


def _original_sha(case_root: Path) -> str:
    from .storage import read_json
    m = read_json(Path(case_root) / "case.json") or {}
    return str((((m.get("original") or {}).get("hashes") or {}).get("sha256")) or "").lower()


def _pairs(case_root: Path, sha: str) -> list[tuple[Path, Path]]:
    """(folder of every case, folder of this case) of the results kept by file: FLOSS / capa, and the code analysis."""
    base = Path(case_root).parent
    own = Path(case_root) / ".tools_cache"
    return [(base / ".tools_cache" / sha[:2], own / sha[:2]), (base / ".code-cache", own / "code")]


def _copy_results(src: Path, dst: Path, sha: str) -> None:
    import re
    rx = re.compile(_CACHED % re.escape(sha))
    if not src.is_dir():
        return
    for f in src.iterdir():
        if rx.fullmatch(f.name) and f.is_file() and not (dst / f.name).exists() and f.stat().st_size < 256 << 20:
            with contextlib.suppress(OSError, ValueError):
                json.loads(f.read_text(encoding="utf-8"))
                dst.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, dst / f.name)


def seed(case_root: Path) -> None:
    """Results another case already has for this very file, put where the container can read them."""
    sha = _original_sha(case_root)
    for shared, own in _pairs(case_root, sha) if len(sha) == 64 else []:
        with contextlib.suppress(OSError, ValueError):
            _copy_results(shared, own, sha)


def share(case_root: Path) -> None:
    """After a container: keep its results for the same file in another case, and compare its C2 and ML results with the
    other cases'. Data only (JSON); under the file's own hash, so what it says can only be about itself."""
    case_root = Path(case_root)
    sha = _original_sha(case_root)
    for shared, own in _pairs(case_root, sha) if len(sha) == 64 else []:
        with contextlib.suppress(OSError, ValueError):
            _copy_results(own, shared, sha)
    if not (case_root / "results" / PENDING).is_file():
        return
    from . import native
    py = settings.portable_python() or Path(sys.executable)          # numpy is there, not in the web service
    try:
        r = subprocess.run([str(py), "-m", "docutracex.isolation", str(case_root)], capture_output=True, text=True, timeout=300, check=False,
                           cwd=APP_ROOT, env=native.subprocess_env(), stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode:
            log.warning("isolation: %s was not compared with the other cases: %s", case_root.name, r.stderr.strip()[-300:])
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("isolation: %s was not compared with the other cases: %s", case_root.name, exc)


def compare(case_root: Path) -> None:
    """The comparisons :func:`pending` left: ``related`` in the C2 configurations, ``similar`` in the ML objects."""
    from .storage import CasePaths, read_json, write_subresult
    case_root = Path(case_root).resolve()
    paths = CasePaths(case_root.name, cases_dir=case_root.parent)
    f = case_root / "results" / PENDING
    todo = read_json(f) or {}
    f.unlink(missing_ok=True)
    if isinstance(todo.get("c2"), dict) and isinstance((res := read_json(paths.subresult("c2"))), dict):
        from .c2.correlate import relate_and_index
        relate_and_index(case_root.parent, case_root.name, res.get("configs") or [], partial=bool(todo["c2"].get("partial")))
        write_subresult(paths, "c2", res)
    if todo.get("ml") and isinstance((res := read_json(paths.subresult("ml"))), dict):
        from .ml.proximity import similar_and_index
        items = [x for x in todo["ml"] if isinstance(x, dict) and str(x.get("model") or "").replace("_", "").replace("-", "").isalnum()]
        similar_and_index(case_root.parent, case_root.name, items)
        said = {(x.get("sha256"), x.get("label"), x.get("model")): x.get("similar") for x in items}
        for x in res.get("items") or []:
            if (s := said.get((x.get("sha256"), x.get("label"), x.get("model")))) is not None:
                x["similar"] = s
        write_subresult(paths, "ml", res)


def cache_dir(case_root: Path | None = None) -> Path:
    """Where the tools keep their work. Inside: in the case, because vivisect's files are pickles, and one that a
    container wrote must never be opened outside it. ``case_root``: for a process about to be started in its container."""
    if case_root is not None:
        return Path(case_root) / ".tools_cache"
    return Path(os.environ[ENV]) / ".tools_cache" if inside() else Path(settings.cases_dir) / ".tools_cache"


# ------------------------------------------------------------------ inside
def enter() -> None:
    """First thing of a process in the container: its temporary folder, and pipes under a name it may create."""
    tmp = os.environ.get(ENV_TMP)
    if not inside() or not tmp:
        return
    os.environ["TEMP"] = os.environ["TMP"] = tmp
    tempfile.tempdir = tmp
    if os.name != "nt":
        return
    import itertools
    import multiprocessing.connection as mc
    n = itertools.count()
    old = mc.arbitrary_address
    mc.arbitrary_address = lambda family: (rf"\\.\pipe\LOCAL\dtx-{os.getpid()}-{next(n)}-{os.urandom(6).hex()}"  # type: ignore[assignment]
                                           if family == "AF_PIPE" else old(family))


_PROBE = r"""
import json, os, socket, sys, tempfile
sys.path.insert(0, sys.argv[1])
out = {}
def can(f):
    try:
        f()
        return True
    except Exception as e:
        return f"{type(e).__name__}: {e}"[:160]
from docutracex import isolation
isolation.enter()
out["case"] = can(lambda: open(os.path.join(os.environ["DOCUTRACEX_ISOLATED"], "probe.txt"), "w").write("x"))
out["tmp"] = can(lambda: tempfile.TemporaryFile().write(b"x"))
out["tools"] = can(lambda: os.listdir(sys.argv[2]))
out["config"] = can(lambda: open(sys.argv[3]).read())
out["profile"] = can(lambda: open(sys.argv[4]).read())
s = socket.socket(); s.settimeout(3)
out["network"] = can(lambda: s.connect(("127.0.0.1", int(sys.argv[5]))))
print(json.dumps(out))
"""


def check() -> dict[str, Any]:
    """Start a container for real and see what it can do. The result decides whether the analyses use it."""
    if not supported():
        _STATE.update(ok=False, why="only on Windows")
        return dict(_STATE)
    import socket
    why, seen = "", {}
    work = Path(tempfile.mkdtemp(prefix="dtx-iso-check-")).resolve()
    run = None
    try:
        secret, case = work / "outside.txt", work / f"check-{os.getpid()}"
        secret.write_text("x")
        case.mkdir()
        (work / "config").mkdir()
        conf = work / "config" / "settings.json"
        conf.write_text("{}")
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen()
            py = settings.portable_python() or Path(sys.executable)
            run = Run([str(py), "-c", _PROBE, str(APP_ROOT), str(settings.tools_dir), str(conf), str(secret), str(srv.getsockname()[1])], case)
            r = subprocess.run(run.cmd, env=run.env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, check=False,
                               stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        why = failed(r.returncode, r.stderr) or ""
        if not why:
            try:
                seen = json.loads(r.stdout.strip().splitlines()[-1])
            except (ValueError, IndexError):
                why = f"the program did not start inside (exit {r.returncode & 0xFFFFFFFF:#x}): {r.stderr.strip()[-300:]}"
            else:
                no = [k for k in ("case", "tmp", "tools") if seen.get(k) is not True]
                open_ = [k for k in ("config", "profile", "network") if seen.get(k) is True]
                why = "; ".join([f"it cannot use its {k}: {seen.get(k)}" for k in no] + [f"it can still reach: {k}" for k in open_])
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        why = str(exc)[:300]
    finally:
        if run:
            run.close()
        shutil.rmtree(work, ignore_errors=True)
    _STATE.update(ok=not why, why=why, checked=time.time(), seen=seen)
    (log.info if not why else log.warning)("isolation of the analyses: %s", "on" if not why else f"not available: {why}")
    return dict(_STATE)


def on_start() -> None:
    """In the background when the app starts."""
    for d in Path(settings.cases_dir).glob("*/.tools_cache/viv"):           # large, and only of use while its case is analysed
        shutil.rmtree(d, ignore_errors=True)
    if supported():
        with contextlib.suppress(OSError):
            forget_old()
        if mode() != "off":
            check()


if __name__ == "__main__":
    compare(Path(sys.argv[1]))
