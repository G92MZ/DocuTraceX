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
import ctypes
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

from . import isolate_child
from . import isolate_launch as launcher
from .config import APP_ROOT, settings
from .errors import DocuTraceXError
from .logging_config import get_logger

log = get_logger(__name__)

MODES = ("on", "required", "off")
ENV = "DOCUTRACEX_ISOLATED"            # set inside: the case's folder
ENV_TMP = "DOCUTRACEX_ISOLATED_TMP"    # Windows points TEMP at a folder of the container that does not exist
ENV_DRIVE = "DOCUTRACEX_ISOLATED_DRIVE"
ENV_DESK = "DOCUTRACEX_ISOLATED_DESK"  # where it asks for what only the system can say: Desk
FAILED, RC_FAILED = launcher.FAILED, launcher.RC_FAILED
APP_READ = "docutracexAppRead"         # the capability that opens the app's folders
_SECRET_ENV = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL")
_LOCK = threading.Lock()
_STATE: dict[str, Any] = {}            # the last check of this process: {"ok", "why", "checked"}


class Unavailable(DocuTraceXError, RuntimeError):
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


def _open_already() -> list[Path]:
    """Windows lets every container read these."""
    return [Path(os.environ[k]) for k in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)") if os.environ.get(k)]


def app_folders() -> list[Path]:
    """What every analysis may read: the code, the tools and the YARA rules. Never ``config/`` nor ``cases/``."""
    out = [APP_ROOT / "docutracex", settings.tools_dir, settings.yara_dir, APP_ROOT / "VERSION"]
    py = settings.portable_python()
    if py and settings.tools_dir not in py.parents:
        out.append(py.parent)                       # DOCUTRACEX_PYTHON: another folder
    java = settings.java_executable()
    if java and not any(java.is_relative_to(d) for d in _open_already() + [settings.tools_dir]):
        out.append(java.parent.parent)              # JAVA_HOME in a folder of the user
    return [p for p in out if p.exists()]


def _marker() -> Path:
    return settings.tools_dir / "isolation.json"


def _tool_folders() -> dict[str, str]:
    """Each tool's folder and when it was installed or changed (``os.stat``: what a listing says of a folder can be old)."""
    out = {}
    for e in os.scandir(settings.tools_dir):
        with contextlib.suppress(OSError):
            if e.is_dir(follow_symlinks=False) and e.name not in ("cache", "reputation"):
                out[e.name] = str(os.stat(e.path).st_ctime_ns if os.name == "nt" else os.stat(e.path).st_ino)
    return out


def open_app_folders(force: bool = False) -> None:
    """Let the containers read the app's folders. Once: Windows passes it on to what they hold, now and later. Then only the
    folder of a tool installed since: one moved here from another place keeps the permissions it had there, until told."""
    cap = launcher.capability_sid(APP_READ)
    folders = [str(p) for p in app_folders()]
    with _LOCK:
        try:
            old = json.loads(_marker().read_text(encoding="utf-8"))
            done = old["tools"] if old.get("folders") == folders and old.get("capability") == cap and not force else None
        except (OSError, ValueError, AttributeError, KeyError):
            done = None
        now = _tool_folders()
        if done == now:
            return
        t0 = time.monotonic()
        if done is None:
            _icacls(APP_ROOT, "/grant", f"*{cap}:(RX)")                   # this folder only: to find the package in it
            for p in app_folders():
                try:
                    _icacls(p, "/grant", f"*{cap}:(OI)(CI)(RX)" if p.is_dir() else f"*{cap}:(R)")
                except OSError as exc:
                    if p.is_relative_to(APP_ROOT):
                        raise
                    log.warning("isolation: %s stays closed to the isolated analyses: %s", p, exc)
        for name in now:
            if (done or {}).get(name) != now[name]:
                with contextlib.suppress(OSError):
                    _icacls(settings.tools_dir / name, "/reset", "/T", "/C")
        _marker().write_text(json.dumps({"folders": folders, "capability": cap, "tools": now}), encoding="utf-8")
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


def _capa_cache() -> Path:
    """capa's compiled rules, 4 s less in each program. It is a pickle: containers get a copy, and none comes back."""
    return Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "flare" / "capa" / "cache"


def _warm_capa() -> None:
    """Have it written once, with a program of the app."""
    py, rules, cache = settings.portable_python(), settings.capa_rules_dir(), _capa_cache()
    if inside() or not py or not rules or (cache.is_dir() and any(cache.glob("*.cache"))):
        return
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        subprocess.run([str(py), "-I", str(settings.vivtools_script()), "capa", "--rules", str(rules), "--", "-j", "-q", str(py)],
                       capture_output=True, timeout=600, check=False,
                       stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0))


def _work_dir() -> Path:
    """The folder of one run. In the app's, for :class:`_Drive`; each container is let into its own only."""
    base = APP_ROOT / ".isolation"
    try:
        if not base.is_dir():
            base.mkdir()
        _icacls(base, "/grant", f"*{launcher.capability_sid(APP_READ)}:(RA,X,S)")       # that it exists, not what it holds
        return Path(tempfile.mkdtemp(prefix="run-", dir=base)).resolve()
    except OSError:
        return Path(tempfile.mkdtemp(prefix="dtx-iso-")).resolve()


class _Drive:
    """A letter for the app's folder while something is analysed. PowerShell works only on drives whose root it can look at,
    and the root of the disk is not the container's to look at: on this one it finds itself, box-ps and its work."""

    def __init__(self) -> None:
        self.users, self.root = 0, ""

    def _define(self, flags: int, letter: str) -> bool:
        k = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        return bool(k.DefineDosDeviceW(ctypes.c_uint32(flags), ctypes.c_wchar_p(letter), ctypes.c_wchar_p("\\??\\" + str(APP_ROOT))))

    def take(self) -> str:
        """``X:\\``, or nothing when there is no letter to give."""
        with _LOCK:
            self.users += 1
            if self.root and os.path.isdir(self.root + "docutracex"):
                return self.root
            self.root = ""
            if str(APP_ROOT).startswith("\\\\"):
                return ""
            used = ctypes.WinDLL("kernel32").GetLogicalDrives()  # type: ignore[attr-defined]
            for c in "YXWVUTSRQPONMLKJIHG":
                if not used >> (ord(c) - 65) & 1 and self._define(0x9, f"{c}:"):         # raw path, and without telling every window
                    self.root = f"{c}:\\"
                    break
            return self.root

    def leave(self) -> None:
        with _LOCK:
            self.users = max(0, self.users - 1)
            if self.root and not self.users:
                self._define(0xF, self.root[:2])                   # that one definition, and no other of the letter
                self.root = ""

    def forget_old(self) -> None:
        """Letters a closed app left."""
        k = ctypes.WinDLL("kernel32")  # type: ignore[attr-defined]
        for c in "YXWVUTSRQPONMLKJIHG":
            b = ctypes.create_unicode_buffer(4096)
            if k.QueryDosDeviceW(ctypes.c_wchar_p(f"{c}:"), b, 4000) and b.value.lower() == ("\\??\\" + str(APP_ROOT)).lower() and not self.users:
                self._define(0xF, f"{c}:")


_DRIVE = _Drive()


def on_drive(path: Path) -> Path | None:
    """Inside: ``path``, one of the app's folder, on its letter (:class:`_Drive`)."""
    root = os.environ.get(ENV_DRIVE)
    try:
        return Path(root) / Path(path).relative_to(APP_ROOT) if root else None
    except ValueError:
        return None


class Run:
    """What one isolated process needs. ``cmd`` and ``env`` are ready to start; :meth:`close` removes the rest."""

    def __init__(self, cmd: list[str], case_root: Path, env: dict[str, str] | None = None, cwd: Path | None = None, light: bool = False) -> None:
        """``light``: for something short (docutracex/aside.py), without what only a whole analysis uses."""
        case_root = Path(case_root).resolve()
        open_app_folders()
        open_case(case_root)
        if not light:
            seed(case_root)
        self.case_root = case_root
        self.dir = _work_dir()
        self._drive = False
        self.name = name = container_name(case_root)
        self._registered = False
        self._desk: Desk | None = None
        try:
            _profile(name, True)
            self._registered = True
            for d in ("tmp", "ask", "answers"):
                (self.dir / d).mkdir()
            _config_copy(self.dir / "config")
            if not light and (rules := _capa_cache()).is_dir():
                shutil.copytree(rules, self.dir / "tmp" / "local" / "flare" / "capa" / "cache", dirs_exist_ok=True)
            (self.dir / "spec.json").write_text(json.dumps({
                "name": name, "capabilities": [launcher.capability_sid(APP_READ)], "cwd": str(cwd or APP_ROOT)}), encoding="utf-8")
            sid = launcher.package_sid(name)
            _icacls(self.dir, "/grant", f"*{sid}:(OI)(CI)(RX)")
            for d in ("tmp", "config", "ask"):
                _icacls(self.dir / d, "/grant", f"*{sid}:(OI)(CI)(M)")
            self._desk = Desk(self.dir, case_root)
        except BaseException:
            self.close()
            raise
        e = {k: v for k, v in (env if env is not None else os.environ).items() if not any(s in k.upper() for s in _SECRET_ENV)}
        tmp = str(self.dir / "tmp")
        self._drive = not light
        e[ENV_DRIVE] = _DRIVE.take() if self._drive else ""
        e.update({ENV: str(case_root), ENV_TMP: tmp, ENV_DESK: str(self.dir), "TEMP": tmp, "TMP": tmp, "DOCUTRACEX_CONFIG_DIR": str(self.dir / "config"),
                  "DOTNET_EnableDiagnostics": "0", "DOTNET_CLI_HOME": tmp, "POWERSHELL_TELEMETRY_OPTOUT": "1",
                  # Node looks at every folder above its script, and those are not the container's to look at
                  "NODE_OPTIONS": "--preserve-symlinks --preserve-symlinks-main"})
        self.env = e
        py = settings.portable_python() or Path(sys.executable)
        self.cmd = [str(py), "-I", "-S", str(Path(launcher.__file__).resolve()), str(self.dir / "spec.json"), "--", *map(str, cmd)]

    def close(self) -> None:
        if self._desk:
            self._desk.close()
        if self._drive:
            self._drive = False
            _DRIVE.leave()
        if self._registered:
            self._registered = False
            _profile(self.name, False)
        for _ in range(3):
            shutil.rmtree(self.dir, onerror=_writable)
            if not self.dir.exists():
                return
            time.sleep(0.3)


def plain_file(name: Any, roots: tuple[Path, ...]) -> Path | None:
    """``name``, given by a container, if it is a regular file under one of ``roots`` reached through no link. Nothing
    outside them is touched to know it."""
    if not isinstance(name, (str, Path)) or len(str(name)) > 2000 or "\0" in str(name):
        return None
    p = Path(os.path.normpath(name))
    root = next((r for r in roots if p != r and p.is_relative_to(r)), None)
    if root is None or (os.name == "nt" and any(":" in x for x in p.relative_to(root).parts)):
        return None
    at = root
    try:
        for part in p.relative_to(root).parts:
            at = at / part
            st = os.lstat(at)
            if stat.S_ISLNK(st.st_mode) or getattr(st, "st_file_attributes", 0) & 0x400:
                return None
        return p if stat.S_ISREG(st.st_mode) else None
    except OSError:
        return None


class Desk:
    """What a container asks outside, because Windows does not let it work inside:

    - ``signature``: what Windows says of a file's signature. It is checked against the system's catalogs and online.
    - ``shot``: the picture of a page. Chromium cannot start in there; outside it does with its own sandbox, scripts off and
      no request allowed.
    - ``upx``: ``upx -d``. Windows starts in a container only programs that can be loaded at any address, and it is not one.
    - ``kuna``: the decompiler, a program that asks Windows for the full path of its file, which no container may. With a
      memory limit, like the one before.

    It leaves ``ask/<id>.json`` and reads ``answers/<id>.json``, a folder it cannot write in. What it asks is untrusted: only
    these, with arguments of a fixed form, about a regular file in its own case or temporary folder, reached through no link."""

    MAX, EVERY_S = 2000, 0.15
    _ID = re.compile(r"[0-9a-f]{16}\.json")

    def __init__(self, run_dir: Path, case_root: Path) -> None:
        self.dir, self.roots = run_dir, (case_root, run_dir / "tmp")
        self._stop, self._few = threading.Event(), threading.Semaphore(3)
        threading.Thread(target=self._serve, name="dtx-isolation-desk", daemon=True).start()

    def close(self) -> None:
        self._stop.set()

    def file(self, name: Any) -> Path | None:
        """``name`` if it is a file the container may ask about."""
        return plain_file(name, self.roots)

    def answer(self, q: Any, name: str = "") -> dict[str, Any] | None:
        f = self.file(q.get("file")) if isinstance(q, dict) and q.get("what") in ("signature", "shot", "upx", "kuna") else None
        if f is None:
            return None
        if q["what"] == "signature":
            digest = q.get("digest")
            if not isinstance(digest, str) or not re.fullmatch(r"[\w. -]{0,40}", digest):
                return None
            from .parsers import authenticode
            return authenticode.verify(f, content_digest_algorithm=digest)
        if q["what"] == "shot":
            from .netcheck import _shot
            out = self.dir / "answers" / (name.partition(".")[0] + ".png")
            res = _shot("offline", str(f), out, sandbox=True)
            return {"ok": bool(res.get("ok")), "error": str(res.get("error") or "")[:300], "picture": out.name if res.get("ok") else ""}
        if q["what"] == "upx":
            from .parsers import unpack
            out = self.dir / "answers" / (name.partition(".")[0] + ".bin")
            return {**unpack.upx_for_container(f, out, self._stop), "unpacked": out.name if out.is_file() else ""}
        from .codeanalysis import kuna
        return kuna.for_container(f, q.get("args"), q.get("seconds"), self._stop)

    def _serve(self) -> None:
        done: set[str] = set()
        while not self._stop.wait(self.EVERY_S):
            with contextlib.suppress(OSError):
                for name in sorted(os.listdir(self.dir / "ask")):
                    if self._stop.is_set() or len(done) >= self.MAX:
                        return
                    if name in done or not self._ID.fullmatch(name):
                        continue
                    done.add(name)
                    threading.Thread(target=self._one, args=(name,), name="dtx-isolation-answer", daemon=True).start()

    def _one(self, name: str) -> None:
        with self._few:
            if self._stop.is_set():
                return
            res = None
            try:
                with open(self.dir / "ask" / name, encoding="utf-8") as fh:
                    res = self.answer(json.loads(fh.read(20_000)), name)
            except Exception as exc:  # noqa: BLE001 - whatever it wrote there
                log.warning("isolation: a question that could not be answered: %s", type(exc).__name__)
            with contextlib.suppress(OSError):                     # its run may have ended
                tmp = self.dir / "answers" / (name + ".part")
                tmp.write_text(json.dumps(res), encoding="utf-8")
                os.replace(tmp, self.dir / "answers" / name)


def ask(what: str, timeout: float = 30, **q: Any) -> dict[str, Any] | None:
    """Inside: the answer of the :class:`Desk`, or None."""
    d = os.environ.get(ENV_DESK)
    if not inside() or not d:
        return None
    name = os.urandom(8).hex() + ".json"
    try:
        part = Path(d) / "ask" / (name + ".part")
        part.write_text(json.dumps({"what": what, **q}), encoding="utf-8")
        os.replace(part, Path(d) / "ask" / name)
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            with contextlib.suppress(FileNotFoundError, PermissionError):
                r = json.loads((Path(d) / "answers" / name).read_text(encoding="utf-8"))
                return r if isinstance(r, dict) else None
            time.sleep(0.1)
    except (OSError, ValueError) as exc:
        log.warning("isolation: no answer about %s: %s", what, exc)
    return None


def answered(name: Any) -> Path | None:
    """Inside: a file the :class:`Desk` left with its answer."""
    d = os.environ.get(ENV_DESK)
    p = Path(d) / "answers" / str(name) if d and re.fullmatch(r"[0-9a-f]{16}\.(png|bin)", str(name)) else None
    return p if p and p.is_file() else None


def _writable(f: Any, p: str, _e: Any) -> None:
    with contextlib.suppress(OSError):
        os.chmod(p, stat.S_IWRITE)
        f(p)


def failed(rc: int | None, err: str) -> str | None:
    """Why the container could not be started (nothing ran), or None."""
    if rc != RC_FAILED or FAILED not in err:
        return None
    return err.split(FAILED, 1)[1].splitlines()[0][:300]


def start(cmd: list[str], case_root: Path, env: dict[str, str] | None = None, cwd: Path | None = None, light: bool = False) -> Run | None:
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
            return Run(cmd, case_root, env, cwd, light)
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


def lock_file() -> Path:
    """Inside: a file every container can open, and none can write, to take turns (``codeanalysis.rz.exclusive``)."""
    return _marker()


# ------------------------------------------------------------------ inside
def enter() -> None:
    """First thing of a process in the container (docutracex/isolate_child.py; importing docutracex has already done it)."""
    isolate_child.enter()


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
out["tmp"] = can(lambda: open(os.path.join(tempfile.mkdtemp(), "x"), "w").write("x"))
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


_CHECKING = threading.Lock()


def first_check() -> None:
    """:func:`check`, if nobody has done it yet in this process (the app has just started, or it is the MCP server)."""
    if supported() and mode() != "off" and "ok" not in _STATE:
        with _CHECKING:
            if "ok" not in _STATE:
                check()


def on_start() -> None:
    """In the background when the app starts."""
    for d in Path(settings.cases_dir).glob("*/.tools_cache/viv"):           # large, and only of use while its case is analysed
        shutil.rmtree(d, ignore_errors=True)
    if supported():
        with contextlib.suppress(OSError):
            forget_old()
            _DRIVE.forget_old()
            for d in (APP_ROOT / ".isolation").glob("run-*") if not _USERS else ():
                shutil.rmtree(d, ignore_errors=True)
        if mode() != "off" and check()["ok"]:
            _warm_capa()


if __name__ == "__main__":
    compare(Path(sys.argv[1]))
