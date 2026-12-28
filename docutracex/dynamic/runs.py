"""One dynamic run: a disposable copy of the image, the sample in, the trace out, the copy destroyed.

1. The image's SHA-256 must still match its manifest (a tampered or truncated image is never used).
2. ``wsl --import dtx-run-<id>`` makes a throw-away distro from it and the hardening checks run again on it.
3. (Every command uses ``wsl --exec``: no shell in between to split ``;`` or expand ``$``.)
   The sample goes in on **stdin** with the runner script (``inside.py``) — no Windows path, nothing written
   to the image — and runs as the non-root ``dtx`` user: speakeasy for PE / shellcode, Qiling for ELF.
4. Stop or the time limit send ``SIGUSR1``: the emulation ends and still reports what it saw; if it does not
   answer within a grace period the distro is terminated.
5. Always, even on errors: ``--terminate``, ``--unregister`` (deletes its disk), ``wsl --shutdown`` (this
   closes every WSL distro) and the run folder is removed. ``cleanup_orphans`` does the same at startup for
   any ``dtx-run-*`` left by a crash.
"""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import threading
import time
import uuid
from collections.abc import Callable
from pathlib import Path

from .. import aside
from . import hardening, images, sandbox, setnames, wsl

PREFIX = "dtx-run-"
DEFAULT_TIMEOUT = 30 * 60
MAX_TIMEOUT = 2 * 3600
GRACE = 90
RECHECK_WAIT = 5                  # seconds before checking again a copy whose network was still on
XTOOLS: dict = {}                 # tests only: stand-ins for box-js / pwsh / box-ps paths
RESCUE = 30                     # after Stop, the runner reports what it saw if the emulator has not stopped
STALL = 120                     # no new API call, instruction or phase for this long: the run looks stuck
MAX_OUTPUT = 512 << 20          # a compromised run cannot flood DocuTraceX: past this it is killed
RESULT_WAIT = 900               # the result is on its way (large: trace + files + memory dump): wait this long for it
RESULT_IDLE = 30                # … as long as bytes keep coming at least this often
MAX_API_CALLS = 5_000_000
PYTHON = {"pe": "/opt/dtx/speakeasy/bin/python", "shellcode": "/opt/dtx/speakeasy/bin/python",
          "elf": "/opt/dtx/qiling/bin/python", "js": "/usr/bin/python3", "ps": "/usr/bin/python3",
          "lua": "/opt/dtx/winmock/bin/python", "py": "/opt/dtx/winmock/bin/python",
          "vbs": "/usr/bin/python3", "bat": "/usr/bin/python3", "lnk": "/usr/bin/python3", "hta": "/usr/bin/python3",
          "wsf": "/usr/bin/python3", "vba": "/usr/bin/python3", "dotnet": "/usr/bin/python3", "java": "/usr/bin/python3",
          **{k: "/usr/bin/python3" for k in ("au3", "sh", "tcl", "applescript", "php", "pl", "rb", "ahk", "reg", "url", "wsh",
                                              "inf", "msc", "chm", "msica")}}
WINMOCK = Path(__file__).with_name("winmock.py")
PYCOMPAT = Path(__file__).with_name("pycompat.py")       # what a script imports and the sandbox lacks
PSMOCK = Path(__file__).with_name("psmock.py")           # the Windows a PowerShell script expects
WINMOCK27 = Path(__file__).with_name("winmock27.py")     # Python 2.7 bytecode: winmock's recorders in Python 2
JS_SANDBOX = Path(__file__).resolve().parents[1] / "js_sandbox.py"
EVALRUN = Path(__file__).with_name("evalrun.py")
DTXNET = Path(__file__).with_name("dtxnet.cs")
DTXAGENT = Path(__file__).with_name("DtxAgent.java")
RESOLVE = Path(__file__).resolve().parents[1] / "resolve"
PARSERS = Path(__file__).resolve().parents[1] / "parsers"


@aside.apart(timeout=600)
def vba_project(data: bytes, name: str) -> dict | None:
    """The document's VBA modules joined + the context the macros read (text, properties, cells, controls), or
    None when it has no macros. Parsed here, like the static analysis does; only the macros run in the sandbox."""
    import tempfile
    from oletools.olevba import VBA_Parser
    from ..parsers import vba_context
    with tempfile.TemporaryDirectory(prefix="dtx-vba-") as d:
        p = Path(d) / (Path(name).name or "document.docm")
        p.write_bytes(data)
        try:
            vp = VBA_Parser(str(p))
            try:
                found = [(s, n, c) for _f, s, n, c in vp.extract_macros()] if vp.detect_vba_macros() else []
            finally:
                vp.close()
        except Exception:  # noqa: BLE001 - a file olevba cannot read has no macros for us
            return None
        # a module whose compiled code is not what its source shows runs as it was compiled (VBA stomping)
        from ..parsers.oletools_suite import from_pcode
        compiled = {m["stream"]: (m["vba_filename"], m["code"]) for m in from_pcode(p)} if found else {}
        mods = [(n, c) for s, n, c in found if (c or "").strip() and s not in compiled] + list(compiled.values())
        code = "\n".join(c if isinstance(c, str) else c.decode("latin-1") for _n, c in mods)
        if not code.strip():
            return None
        ctx = vba_context.context(p)
        if isinstance(ctx.get("cells"), dict):        # {(sheet, address): value} → JSON as [sheet, address, value]
            ctx["cells"] = [[s, a, v] for (s, a), v in ctx["cells"].items()]
        return {"code": code, "ctx": ctx, "modules": [n for n, _c in mods]}


EVAL_PARSERS = ("lnk_read.py", "script_encoder.py", "au3eval.py", "xlm_read.py", "xlm_eval.py", "xlm_functions.json")    # stdlib-only readers the evaluators use


CONTAINER_EXTS = {".zip", ".7z", ".rar", ".iso", ".img", ".cab", ".tar", ".one", ".vhd", ".vhdx"}
_DISK_EXTS = (".vhd", ".vhdx", ".ntfs", ".fat", ".img")
_CONTAINER_MAGIC = (b"PK\x03\x04", b"7z\xbc\xaf", b"Rar!", b"MSCF")
MAX_CONTAINER_FILES = 64
# what a victim double-clicks first in a mounted ISO / opened ZIP / OneNote page: shortcuts and scripts, then
# programs, then the other launchers; decoys (PDF, Office, images) last
_ENTRY_RANK = [(".lnk",), (".hta", ".wsf", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1"),
               (".exe", ".scr", ".com", ".pif"), (".msc", ".url", ".inf", ".wsh", ".reg", ".au3", ".ahk", ".py"),
               (".docm", ".xlsm", ".doc", ".xls", ".pptm"), (".dll", ".cpl", ".ocx")]


def is_container(data: bytes, name: str) -> bool:
    ext = Path(name or "").suffix.lower()
    if ext in OFFICE_EXTS or ext in NOT_CODE_EXTS:      # a .jar / .apk is a ZIP too, but not one to open here
        return False
    if ext in CONTAINER_EXTS or data[:4] in _CONTAINER_MAGIC or data[:8] == b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d":
        return True
    if data[:8] in (b"conectix", b"vhdxfile") or data[-512:-504] == b"conectix":       # VHD / VHDX
        return True
    if data[0x8001:0x8006] == b"CD001" or data[0x9001:0x9006] == b"CD001":             # ISO 9660
        return True
    return data[0x8001:0x8006] == b"BEA01" and data[0x8801:0x8805] == b"NSR0"          # UDF only (as unlock.detect)


def rel_name(name: str, base: str = "") -> str:
    """``name`` as a relative path with ``/`` (no drive, no ``..``), without the folders it shares with ``base``:
    a container's file keeps the sub-folder a program run from ``base`` will look for it in."""
    parts = [p for p in str(name).replace("\\", "/").split("/") if p not in ("", ".", "..") and not p.endswith(":")]
    top = [p for p in str(base).replace("\\", "/").split("/") if p not in ("", ".", "..") and not p.endswith(":")]
    while top and len(parts) > 1 and parts[0].lower() == top[0].lower():
        parts, top = parts[1:], top[1:]
    return "/".join(parts) or "file"


OPEN_ERRORS: dict[str, str] = {}                # container name → why its reader failed (said in the run)


def open_container(data: bytes, name: str) -> list[tuple[str, bytes]]:
    """:func:`_opened`, and why not in ``OPEN_ERRORS``."""
    files, why = _open(data, name)
    if why:
        OPEN_ERRORS[Path(name or "").name] = why
    return files


@aside.apart(timeout=1200, mem_mb=4096)
def _open(data: bytes, name: str) -> tuple[list[tuple[str, bytes]], str]:
    return _opened(data, name), OPEN_ERRORS.pop(Path(name or "").name, "")


def _opened(data: bytes, name: str, depth: int = 0) -> list[tuple[str, bytes]]:
    """The files an ISO / IMG / ZIP / 7z / RAR / CAB / TAR / OneNote holds (the usual passwords tried, an archive
    inside opened once more), as Explorer would show them. Extracted here, with the static analysis' bounds;
    nothing is run."""
    import tempfile
    from .. import unlock
    from ..parsers import onenote
    if onenote.is_onenote(data):
        return onenote.carve(data)[:MAX_CONTAINER_FILES]
    out: list[tuple[str, bytes]] = []
    disk = Path(name or "").suffix.lower() in _DISK_EXTS or data[:8] in (b"conectix", b"vhdxfile") \
        or data[-512:-504] == b"conectix"
    with tempfile.TemporaryDirectory(prefix="dtx-box-") as d:
        src = Path(d) / (Path(name).name or "container.bin")
        src.write_bytes(data)
        if disk and not data[0x8001:0x8006] == b"CD001":
            entries = sevenzip_entries(src, Path(d) / "x")     # a virtual disk: 7-Zip reads VHD / VHDX, FAT, NTFS
        else:
            try:
                rec = unlock.extract_archive(src, Path(d) / "x", unlock.candidates(kind="archive"), name=src.name)
            except Exception as exc:  # noqa: BLE001 - a container that cannot be opened has nothing to run
                rec = {"error": str(exc) or exc.__class__.__name__}
            entries = rec.get("entries") or []
            if not entries and not rec.get("encrypted"):
                # the reader failed (pycdlib missing or refusing the image, an odd CAB / TAR…): 7-Zip reads them too
                entries = sevenzip_entries(src, Path(d) / "y")
            if not entries and rec.get("error") and depth == 0:
                OPEN_ERRORS[Path(name or "").name] = str(rec["error"])[:300]
        if not entries and data[:4] == b"PK\x03\x04":
            entries = _zip_entries(src, Path(d) / "z")   # a small ZIP whose first file is a PDF can be taken for one
        for e in entries:
            if not e.get("file") or len(out) >= MAX_CONTAINER_FILES:
                continue
            p, inner = Path(e["file"]), str(e.get("name") or Path(e["file"]).name)
            blob = p.read_bytes()
            if depth < 2 and Path(inner).name.lower() not in ("library.zip", "base_library.zip") \
                    and (is_container(blob, inner) and kind_of(blob, inner) == "container"
                              or Path(inner).suffix.lower() in (".ntfs", ".fat")):   # the partition of a disk
                out += [(f"{Path(inner).name}/{n}", b) for n, b in _opened(blob, inner, depth + 1)]
                continue
            out.append((inner.replace("\\", "/"), blob))
    return out[:MAX_CONTAINER_FILES]


def sevenzip_entries(src: Path, dest: Path) -> list[dict]:
    """Files 7-Zip extracts from ``src`` (a VHD / VHDX, a partition, a CHM), bounded like the archives; [] without
    7-Zip (tools/7zip) or when it cannot open it."""
    from .. import unlock
    from ..parsers.unpack import sevenzip_exe
    if sevenzip_exe() is None:
        return []
    try:
        return unlock._sevenzip_generic_extract(src, dest, None)
    except Exception:  # noqa: BLE001
        return []


@aside.apart(timeout=600)
def chm_pages(data: bytes, name: str) -> list[list[str]]:
    """The HTML pages of a CHM ([name, text]), extracted here with 7-Zip; only they go to the sandbox."""
    import tempfile
    pages: list[list[str]] = []
    with tempfile.TemporaryDirectory(prefix="dtx-chm-") as d:
        src = Path(d) / "help.chm"
        src.write_bytes(data)
        for e in sevenzip_entries(src, Path(d) / "x"):
            n = str(e.get("name") or "")
            if e.get("file") and n.lower().endswith((".htm", ".html", ".hhc", ".hhk", ".js", ".vbs")):
                raw = Path(e["file"]).read_bytes()[:4 << 20]
                pages.append([n.lstrip("/"), raw.decode("utf-8", "replace")])
    return pages[:200]


def _zip_entries(src: Path, dest: Path) -> list[dict]:
    """A plain ZIP read directly (the usual archive passwords tried), bounded like the rest."""
    import zipfile
    from .. import unlock
    out: list[dict] = []
    try:
        with zipfile.ZipFile(src) as z:
            pwds = [None] + [c.get("password", "").encode() for c in unlock.candidates(kind="archive") if c.get("password")]
            for i, info in enumerate(z.infolist()[:MAX_CONTAINER_FILES]):
                if info.is_dir() or info.file_size > MAX_SET:
                    continue
                for pw in pwds:
                    try:
                        blob = z.read(info, pwd=pw)
                        break
                    except (RuntimeError, zipfile.BadZipFile, NotImplementedError):
                        blob = None
                if blob is None:
                    continue
                dest.mkdir(parents=True, exist_ok=True)
                p = dest / f"f{i}"
                p.write_bytes(blob)
                out.append({"file": str(p), "name": info.filename})
    except (zipfile.BadZipFile, OSError):
        return []
    return out


def entry_of(files: list[tuple[str, bytes]]) -> tuple[int, str] | None:
    """The file a victim would open: by type (shortcut, script, program…), at the top of the image before a
    sub-folder (where the payload usually hides)."""
    best = None
    for i, (n, b) in enumerate(files):
        ext = Path(n).suffix.lower()
        if b[:8] == LNK_MAGIC:
            ext = ".lnk"
        rank = next((r for r, exts in enumerate(_ENTRY_RANK) if ext in exts), None)
        if rank is None:
            continue
        key = (rank, n.count("/"), n.lower())
        if best is None or key < best[0]:
            best = (key, i, f"a {ext} file" + (" at the top of the container" if not n.count("/") else ""))
    return (best[1], best[2]) if best else None


_REROUTE = threading.local()
MAX_PY_MODULES = 1500
MAX_PY_BYTES = 32 << 20


def pyc_version(data: bytes) -> str:
    from ..parsers.python import _pyc_version
    try:
        return _pyc_version(data) or ""
    except Exception:  # noqa: BLE001
        return ""


def pyinstaller_parts(data: bytes, name: str) -> dict | None:
    """A PyInstaller executable: its entry script (.pyc), its modules and packages from the PYZ (not the standard
    library, the sandbox has it), the files bundled with it and its Python version. Nothing run."""
    from ..parsers import pyinstaller
    return _pyinstaller_parts(data, name) if pyinstaller.is_pyinstaller(data) else None


@aside.apart(timeout=600, mem_mb=4096)
def _pyinstaller_parts(data: bytes, name: str) -> dict | None:
    import sys as _sys
    import tempfile
    from ..parsers import pyinstaller
    with tempfile.TemporaryDirectory(prefix="dtx-pyi-") as d:
        src = Path(d) / (Path(name).name or "sample.exe")
        src.write_bytes(data)
        res = pyinstaller.extract(src, Path(d) / "x")
        if not res.get("is_pyinstaller"):
            return None
        files = {rel: Path(p) for p, rel in res.get("_files") or []}
        scripts = [e["name"] for e in res.get("entries") or [] if e.get("type") == "s"
                   and not e["name"].lower().startswith(("pyi_rth", "pyiboot", "pyi-", "pyimod"))]
        entry = scripts[-1] if scripts else ""
        safe = entry.replace("..", "_").replace("/", "_").replace("\\", "_").strip()
        if not entry or f"{safe}.pyc" not in files:
            return {"version": res.get("python_version") or "", "entry": "", "data": b"", "modules": [], "files": [], "left": 0}
        std = set(getattr(_sys, "stdlib_module_names", ()))
        names = {rel[4:-4] for rel in files if rel.startswith("PYZ/")}
        packages = {n.rpartition(".")[0] for n in names if "." in n}
        mods, total, left = [], 0, 0
        for rel, p in files.items():
            if not rel.startswith("PYZ/"):
                continue
            mod = rel[4:-4]
            if mod.split(".")[0] in std or mod.startswith(("pyimod", "_pyi")):
                continue                          # the standard library: the sandbox has it
            b = p.read_bytes()
            if len(mods) >= MAX_PY_MODULES or total + len(b) > MAX_PY_BYTES:
                left += 1
                continue
            mods.append((mod.replace(".", "/") + ("/__init__.pyc" if mod in packages else ".pyc"), b))
            total += len(b)
        # which modules it carries: any other one is missing on the victim's machine too (fewer than these: not all read)
        native = {re.split(r"[\\/.]", e["name"])[0] for e in res.get("entries") or [] if e["name"].lower().endswith((".pyd", ".dll", ".so"))}
        has = sorted({n.split(".")[0] for n in names} | native) if len(names) > 20 else []
        data_files = [(rel[5:], p.read_bytes()) for rel, p in files.items() if rel.startswith("DATA/")]
        return {"version": res.get("python_version") or "", "entry": f"{safe}.pyc",
                "data": files[f"{safe}.pyc"].read_bytes(), "modules": mods, "files": data_files, "has": has,
                "left": left + int(res.get("bundled_left_out") or 0)}


MEIPASS_ZIP = "dtx_meipass.zip"                       # the same name as in winmock.py / winmock27.py


def meipass_zip(exe: str, files: list[tuple[str, bytes]], modules: list[tuple[str, bytes]], itself: bytes = b"",
                has: list[str] | None = None) -> bytes:
    """What the program finds unpacked when it starts (``sys._MEIPASS``), and its modules, in one file for the sandbox."""
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("dtx.json", json.dumps({"exe": Path(exe).name, "has": has or []}))
        if 0 < len(itself) <= 64 << 20:
            z.writestr("dtx.exe", itself)              # it may read what is appended to itself, or copy itself
        for kind, items in (("data", files), ("pyz", modules)):
            for n, b in items:
                z.writestr(f"{kind}/{n}", b)
    return buf.getvalue()


_PY2EXE_RUN = """# DocuTraceX: a py2exe program's code (the PYTHONSCRIPT resource), run as py2exe's launcher does
import marshal, os, sys
here = os.path.dirname(os.path.abspath(__file__))
lib = os.path.join(here, "library.zip")
if os.path.isfile(lib):
    sys.path.insert(0, lib)
sys.frozen = "console_exe"
with open(os.path.join(here, "py2exe_code.bin"), "rb") as f:
    codes = marshal.loads(f.read())
for code in (codes[1:] if len(codes) > 1 else codes):      # the first is py2exe's own boot code
    exec(code, {"__name__": "__main__", "__file__": %r, "__builtins__": __builtins__})
"""
_PY2EXE_CODE = re.compile(b"P\0Y\0T\0H\0O\0N\0S\0C\0R\0I\0P\0T\0", re.I)
_CXFREEZE_RUN = """# DocuTraceX: a cx_Freeze program's main module (lib/library.zip), run as its launcher does
import os, runpy, sys
here = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [p for p in (os.path.join(here, "lib", "library.zip"), os.path.join(here, "library.zip"),
                            os.path.join(here, "lib")) if os.path.exists(p)]     # as in its folder, or given loose
sys.frozen = True
runpy.run_module(%r, run_name="__main__", alter_sys=True)
"""


@aside.apart(timeout=300)
def _frozen_parts(data: bytes, lib: bytes) -> tuple[dict | None, dict | None]:
    from ..parsers import py2exe
    p2 = py2exe.py2exe(data)
    return p2, py2exe.cx_freeze_main(lib) if lib and not p2 else None


def _frozen(data: bytes, name: str, companions: list[tuple[str, bytes]]) -> dict | None:
    """py2exe (code in the executable) or cx_Freeze (library.zip next to it): what to run with winmock."""
    if data[:2] != b"MZ":
        return None
    lib = next((b for n, b in companions if Path(n).name.lower() == "library.zip"), b"")
    if not lib and not _PY2EXE_CODE.search(data):       # its code is a resource with this name
        return None
    p2, cx = _frozen_parts(data, lib)
    if p2:
        lib = p2["library"] or lib
        files = [("py2exe_code.bin", p2["code"])] + ([("library.zip", lib)] if lib else [])
        return {"tool": "py2exe", "version": p2["version"], "entry": "PYTHONSCRIPT",
                "run": (_PY2EXE_RUN % (Path(name or "main").stem + ".py")).encode(), "files": files}
    if cx:
        return {"tool": "cx_Freeze", "version": cx["version"], "entry": cx["module"],
                "run": (_CXFREEZE_RUN % cx["module"]).encode(), "files": []}
    return None


def image_pythons(image: dict | None) -> dict[str, str]:
    """{"3.12": "" (the winmock Python, the runner's default) or "3.12" (its own CPython in /opt/dtx/py)}: the
    Python versions bytecode can run on in this image. An image from before several Pythons has only winmock's."""
    tools = (image or {}).get("tools") or {}
    out: dict[str, str] = {}
    for v in str(tools.get("Pythons") or "").replace(" ", "").split(","):
        mm = ".".join(v.split(".")[:2])
        if mm.count(".") == 1 and all(x.isdigit() for x in mm.split(".")):
            out[mm] = mm
    own = str(tools.get("Python") or "")
    if own:
        out[own] = ""                             # its own version: the runner's Python, nothing to choose
    return out


def _vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in v.split("."))


def _no_python(fname: str, what: str, ver: str, avail: dict[str, str], tail: str) -> str:
    """Why bytecode of version ``ver`` cannot run on this image, and what to do."""
    have = ", ".join(sorted(avail, key=_vkey)) or "unknown (create a new image)"
    if not ver or ver == "unknown" or ver.endswith("+"):
        why = ("its version is not one DocuTraceX knows (a newer Python?): update DocuTraceX, run prepare_dtx.sh "
               "again and create a new image")
    elif ver not in hardening.PY_PINNED and _vkey(ver) < (3, 8):
        why = f"Python {ver} is not in the image (it installs 2.7 and 3.8–3.14)"
    elif ver in hardening.PY_PINNED:
        why = (f"Python {ver} is not in this image (made before several Pythons, or without the 'python' part). "
               + hardening.add_part("python").rstrip("."))
    else:
        why = (f"Python {ver} is not in the image yet: update DocuTraceX, run prepare_dtx.sh again and create a new "
               "image")
    return f"{fname}: {what}, Python {ver or '?'} bytecode. The image has Python {have}; {why}. {tail}"


def _run_python_bytecode(data: bytes, name: str, image: dict | None, **kw) -> dict | None:
    """A .pyc or a PyInstaller / py2exe / cx_Freeze executable: the bytecode runs with winmock on the image's Python
    of its version (picked by its magic number), otherwise a clear not_supported. None: not Python bytecode."""
    avail = image_pythons(image)
    fz = _frozen(data, name, list(kw.get("companions") or []))
    if fz:
        if fz["version"] not in avail:
            return {"state": "not_supported", "kind": "py", "distro": "", "image": None, "result": None, "stderr": "",
                    "error": _no_python(Path(name or "").name, f"a {fz['tool']} program", fz["version"], avail,
                                        "Its code only runs on its own Python version; the static analysis covers "
                                        "the executable."),
                    "log": [f"not run: {fz['tool']} bytecode of a Python the image does not have"], "warnings": []}
        kw["companions"] = list(kw.get("companions") or []) + [(Path(n).name, b) for n, b in fz["files"]]
        kw["python"] = avail[fz["version"]]
        r = _execute(fz["run"], f"{Path(name or 'main').stem}_{fz['tool'].lower().replace('_', '')}.py", image=image, **kw)
        how = f"its bytecode runs as it is on the image's Python {fz['version']}"
        r.setdefault("warnings", []).insert(0, f"{fz['tool']} program: its code ({fz['entry']}) was taken from the "
                                               f"{'executable' if fz['tool'] == 'py2exe' else 'library.zip next to it'}"
                                               f" and {how} (winmock).")
        r["python"] = {"version": fz["version"], "entry": fz["entry"], "how": how, "frozen": fz["tool"]}
        return r
    pyi = pyinstaller_parts(data, name) if data[:2] == b"MZ" else None
    if pyi is None and not (Path(name or "").suffix.lower() == ".pyc"):
        return None
    if pyi is not None and not pyi["entry"]:
        return None                               # no entry script found: emulate the loader as before
    ver, code, entry, mods = ((pyi["version"], pyi["data"], pyi["entry"], pyi["modules"]) if pyi
                              else (pyc_version(data), data, Path(name).name, []))
    if ver not in avail:
        return {"state": "not_supported", "kind": "py", "distro": "", "image": None, "result": None, "stderr": "",
                "error": _no_python(Path(name or "").name, "PyInstaller entry " + entry if pyi else "a .pyc", ver,
                                    avail, "Its bytecode only runs on its own version. The static analysis has the "
                                    "recovered code."),
                "log": ["not run: Python bytecode of a version the image does not have"], "warnings": []}
    kw["python"] = avail[ver]
    how = f"its bytecode runs as it is on the image's Python {ver}"
    if pyi:
        kw["companions"] = list(kw.get("companions") or []) + [(MEIPASS_ZIP, meipass_zip(name, pyi["files"], mods, data, pyi.get("has")))]
    r = _execute(code, entry, image=image, **kw)
    with_ = " and ".join(x for x in (f"{len(mods)} of its own module(s)" if mods else "",
                                     f"the {len(pyi['files'])} file(s) bundled in it (sys._MEIPASS)" if pyi and pyi["files"] else "") if x)
    r.setdefault("warnings", []).insert(0, (f"PyInstaller executable: the entry script {entry} was extracted and "
                                           if pyi else f"{entry}: ") + how + (f", with {with_}" if with_ else "") + " (winmock)."
                                        + (f" {pyi['left']} more module(s) or file(s) were left out (limits)." if pyi and pyi["left"] else ""))
    r["python"] = {"version": ver, "entry": entry, "how": how, "modules": len(mods), "pyinstaller": bool(pyi),
                   "files": [n for n, _b in pyi["files"]][:200] if pyi else []}
    return r


def has_xlm(data: bytes) -> bool:
    """An Excel workbook with Excel 4.0 (XLM) macro sheets (as the static analysis reads it)."""
    try:
        return bool(_has_xlm(data))
    except (aside.Failed, TimeoutError):
        return False


@aside.apart(timeout=300)
def _has_xlm(data: bytes) -> bool:
    from ..parsers import xlm_read
    try:
        book = xlm_read.read(data)
    except Exception:  # noqa: BLE001 - a workbook the reader cannot open has no XLM for us
        return False
    return bool(book is not None and book.macro_sheets)


_ESPRIMA: list = []


def esprima_dir() -> Path | None:
    """esprima's package folder: from this process, or from the portable interpreter (where the analysis tools
    live: the web service may run on another Python that lacks it). None when neither has it."""
    if _ESPRIMA:
        return _ESPRIMA[0]
    found = None
    try:
        import esprima
        found = Path(esprima.__file__).parent
    except ImportError:
        from ..parsers.unpack import _portable
        py = _portable()
        try:
            r = subprocess.run([str(py), "-I", "-c", "import esprima, os; print(os.path.dirname(esprima.__file__))"],
                               capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL, check=False)
            d = Path(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip() else None
            found = d if d is not None and (d / "__init__.py").is_file() else None
        except (OSError, subprocess.SubprocessError):
            found = None
    if found is not None:
        _ESPRIMA.append(found)
    return found


def evaluators_zip() -> bytes:
    """The own evaluators for the sandbox: the resolve package (stdlib only) + the .lnk reader and the .vbe
    decoder, importable from the zip with nothing installed in the image."""
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        # as a bare docutracex package (empty __init__s): the evaluators' relative imports (resolve → parsers) work
        z.writestr("docutracex/__init__.py", "")
        z.writestr("docutracex/parsers/__init__.py", "")
        for p in sorted(RESOLVE.glob("*.py")):
            z.writestr(f"docutracex/resolve/{p.name}", p.read_bytes())
        for n in EVAL_PARSERS:
            z.writestr(f"docutracex/parsers/{n}", (PARSERS / n).read_bytes())
        try:                                          # olefile (BSD, pure Python): the XLM reader opens .xls with it
            import olefile
            for p in Path(olefile.__file__).parent.glob("*.py"):
                z.writestr(f"olefile/{p.name}", p.read_bytes())
            lic = Path(olefile.__file__).parent / "LICENSE.txt"
            if lic.is_file():
                z.writestr("olefile/LICENSE.txt", lic.read_bytes())
        except ImportError:
            pass
        # esprima (BSD, pure Python): the JScript evaluator parses with it; without it every JScript block (WSF,
        # HTA, MSC, MSI, VBA's ScriptControl) is skipped in the image
        root = esprima_dir()
        if root is not None:
            for p in sorted(root.glob("*.py")):
                z.writestr(f"esprima/{p.name}", p.read_bytes())
            for lic in root.parent.glob("esprima-*.dist-info/LICENSE*"):
                z.writestr("esprima/LICENSE", lic.read_bytes())
    return buf.getvalue()
# Each run: its own empty network namespace (no interface, not even the DNS tunnel), resource limits, then
# the non-root worker with no capabilities and no_new_privs. Generous limits: they stop a runaway, not the emulation.
RUNNING = {"running", "en ejecución", "en cours d'exécution", "wird ausgeführt", "in esecuzione", "em execução"}
LIMITS, WORKER, SETUP = sandbox.LIMITS, sandbox.WORKER, sandbox.SETUP


def command(exe: str, distro: str, kind: str) -> list[str]:
    """unshare (own network, mounts, PIDs, IPC, hostname) → Windows / shared mounts gone, read-only filesystem →
    limits → dtx without capabilities → the runner, which installs its seccomp filter before touching the sample."""
    return sandbox.chain(exe, distro, [PYTHON[kind], "-c", BOOT])


BOOT = "import sys;d=sys.stdin.buffer.read();n=int.from_bytes(d[:4]);exec(d[4:4+n],dict(D=d[4+n:]))#dtxboot"
INSIDE = Path(__file__).with_name("inside.py")

Popen = Callable[..., subprocess.Popen]


def is_dotnet(data: bytes) -> bool:
    """A PE with a CLR header (data directory 14): speakeasy runs its native stub only, not the .NET code."""
    try:
        e = int.from_bytes(data[0x3C:0x40], "little")
        if data[e:e + 4] != b"PE\0\0":
            return False
        opt = e + 24
        magic = int.from_bytes(data[opt:opt + 2], "little")
        dirs = opt + (96 if magic == 0x10B else 112)
        rva = int.from_bytes(data[dirs + 14 * 8:dirs + 14 * 8 + 4], "little")
        return rva != 0
    except (IndexError, ValueError):
        return False


SCRIPT_KINDS = {".js": "js", ".jse": "js", ".ps1": "ps", ".psm1": "ps", ".lua": "lua", ".py": "py", ".pyw": "py",
                ".vbs": "vbs", ".vbe": "vbs", ".bat": "bat", ".cmd": "bat", ".lnk": "lnk", ".hta": "hta",
                ".wsf": "wsf", ".au3": "au3", ".sh": "sh", ".bash": "sh", ".tcl": "tcl", ".applescript": "applescript",
                ".php": "php", ".phtml": "php", ".pl": "pl", ".pm": "pl", ".rb": "rb", ".ahk": "ahk", ".reg": "reg",
                ".url": "url", ".wsh": "wsh", ".inf": "inf", ".msc": "msc", ".chm": "chm", ".pyc": "py", ".jar": "java",
                ".msica": "msica"}      # .msica: an MSI's script custom action, prepared by _run_msi (msirun.py)
# run by DocuTraceX's own evaluators (evalrun.py + the resolve package) on the image's Python: no extra tool
EVAL_KINDS = ("vbs", "bat", "lnk", "hta", "wsf", "vba", "au3", "sh", "tcl", "applescript", "php", "pl", "rb", "ahk",
              "reg", "url", "wsh", "inf", "msc", "chm", "msica")
# Office files: their VBA project (read on this side with olevba, as the static analysis does) runs on the own VBA
# evaluator inside the sandbox, with the document's text, properties, cells and form controls
_EXCEL_EXTS = {".xls", ".xlsm", ".xlsx", ".xlsb", ".xla", ".xlam", ".xlt", ".xltm"}
OFFICE_EXTS = {".doc", ".docm", ".docx", ".dot", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlsb", ".xla", ".xlam", ".xlt",
               ".xltm", ".ppt", ".pptm", ".pptx", ".pps", ".ppsm", ".pot", ".potm"}
LNK_MAGIC = b"L\x00\x00\x00\x01\x14\x02\x00"


MACHO_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce")
SHELLCODE_EXTS = {".bin", ".sc", ".shellcode", ".raw", ".payload"}
NOT_CODE_EXTS = {".jar", ".class", ".doc", ".docx",
                 ".docm", ".xls", ".xlsx", ".xlsm", ".xlsb", ".ppt", ".pptx", ".pptm", ".rtf", ".pdf",
                 ".msi", ".msg", ".eml", ".html", ".htm", ".svg",
                 ".xml", ".txt", ".csv", ".json", ".gz", ".apk", ".dmg", ".pkg",
                 ".a3x"}
_NOT_CODE_MAGIC = (b"PK\x03\x04", b"\xd0\xcf\x11\xe0", b"%PDF", b"{\\rtf", b"Rar!", b"7z\xbc\xaf", b"L\x00\x00\x00",
                   b"\xca\xfe\xba\xbe", b"MSCF", b"\x1f\x8b", b"\xef\xbb\xbf", b"\xff\xfe")


def _texty(data: bytes) -> bool:
    """Mostly printable text (a script or a document), not machine code."""
    head = data[:4096]
    if not head:
        return False
    printable = sum(32 <= b < 127 or b in (9, 10, 13) for b in head)
    return printable / len(head) > 0.95


def kind_of(data: bytes, name: str = "") -> str:
    """pe / elf / shellcode for the emulators; js / ps / lua / py (extended mode: box-js / box-ps / winmock) by the
    script's extension."""
    ext = Path(name or "").suffix.lower()
    if ext in SCRIPT_KINDS and data[:2] != b"MZ" and data[:4] != b"\x7fELF":
        return SCRIPT_KINDS[ext]
    if data[:8] == LNK_MAGIC:
        return "lnk"                               # a shortcut, whatever its name
    if data[:4] == b"ITSF":
        return "chm"                               # compiled HTML help, whatever its name
    if ext in OFFICE_EXTS and data[:4] in (b"PK\x03\x04", b"\xd0\xcf\x11\xe0"):
        return "vba"                               # its macros, if it has any (vba_project)
    from . import msirun
    if msirun.is_msi(data, name):
        return "msi"                               # its custom actions, read here (msirun), run with their runners
    if data[:2] != b"MZ" and data[:4] != b"\x7fELF" and is_container(data, name):
        return "container"                         # opened, and what a victim would open in it is run
    if data[:2] == b"MZ":
        return "pe"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:4] in MACHO_MAGIC or (data[:4] == b"\xca\xfe\xba\xbe" and 0 < int.from_bytes(data[4:8], "big") < 20):
        return "unsupported"                       # Mach-O (macOS): no runner, see Not covered (not shellcode)
    if ext in SHELLCODE_EXTS:
        return "shellcode"
    # a document, archive, shortcut or script Dynamic has no runner for is not machine code: emulating it as
    # shellcode only gives a meaningless trace
    if data[:8].startswith(_NOT_CODE_MAGIC) or ext in NOT_CODE_EXTS or _texty(data):
        return "unsupported"
    return "shellcode"


MAX_SET = 256 << 20
MAX_ARGUMENTS = 1000


def payload(sample: bytes, cfg: dict, companions: list[tuple[str, bytes]] | None = None,
            responses: list[tuple[str, str, bytes]] | None = None) -> bytes:
    """Runner + config + sample (+ its companion files, listed in ``cfg["companions"]``, + the files that answer
    its downloads, ``(match, name, data)`` listed in ``cfg["responses"]``), for stdin."""
    code = INSIDE.read_bytes()
    if cfg.get("kind") in ("lua", "py", "ps", "js"):   # winmock goes with the runner (it has no file in the image):
        # Lua / Python always, PowerShell with P/Invoke and Node with an FFI package too
        code = b"WINMOCK_SRC = " + repr(WINMOCK.read_text(encoding="utf-8")).encode() + b"\n" + code
        if cfg["kind"] in ("lua", "py", "ps", "js"):
            code = b"PYCOMPAT_SRC = " + repr(PYCOMPAT.read_text(encoding="utf-8")).encode() + b"\n" + code
        if cfg["kind"] == "ps":
            code = b"PSMOCK_SRC = " + repr(PSMOCK.read_text(encoding="utf-8")).encode() + b"\n" + code
    if cfg.get("kind") == "py" and cfg.get("python") == "2.7":
        code = b"WINMOCK27_SRC = " + repr(WINMOCK27.read_text(encoding="utf-8")).encode() + b"\n" + code
    if cfg.get("kind") == "java":                 # the Java agent (compiled with javac in the sandbox)
        code = b"DTXAGENT_SRC = " + repr(DTXAGENT.read_text(encoding="utf-8")).encode() + b"\n" + code
    if cfg.get("kind") == "dotnet":               # the .NET host (compiled with mcs in the sandbox)
        code = b"DTXNET_SRC = " + repr(DTXNET.read_text(encoding="utf-8")).encode() + b"\n" + code
    if cfg.get("kind") in EVAL_KINDS:             # VBScript / batch / shortcut: the own evaluators
        code = (b"EVALRUN_SRC = " + repr(EVALRUN.read_text(encoding="utf-8")).encode() + b"\n"
                + b"EVAL_ZIP = " + repr(evaluators_zip()).encode() + b"\n" + code)
    if cfg.get("kind") == "js":                   # so does the own WSH / ActiveX model (STPyV8)
        code = b"JS_SANDBOX_SRC = " + repr(JS_SANDBOX.read_text(encoding="utf-8")).encode() + b"\n" + code
    companions = companions or []
    responses = responses or []
    if companions:
        cfg = dict(cfg, companions=[{"name": n, "size": len(b)} for n, b in companions])
    if responses:
        cfg = dict(cfg, responses=[{"match": m, "name": n, "size": len(b)} for m, n, b in responses])
    c = json.dumps(cfg).encode()
    return (len(code).to_bytes(4, "big") + code + len(c).to_bytes(4, "big") + c + sample
            + b"".join(b for _n, b in companions) + b"".join(b for _m, _n, b in responses))


MAX_RESPONSES = 16


def clean_responses(responses: list[tuple[str, str, bytes]] | None) -> list[tuple[str, str, bytes]]:
    """``(match, file name, data)``: the match is a part of the URL (``factura-sync.example.net/stage2``), an
    extension (``.bin``) or empty (any URL); one file per match (two for the same is an error, not a silent
    choice)."""
    out, seen = [], {}
    for m, n, b in responses or []:
        m = " ".join(str(m or "").split())[:300]
        if b is None:
            continue
        if m.lower() in seen:
            raise ValueError(f"Two simulated responses for {('URLs containing ' + repr(m)) if m else 'any URL'} "
                             f"({seen[m.lower()]} and {Path(str(n or 'response')).name}): give each one a different "
                             "'for URLs containing'.")
        seen[m.lower()] = Path(str(n or "response")).name
        out.append((m, Path(str(n or "response")).name[:100], bytes(b)))
    if len(out) > MAX_RESPONSES:
        raise ValueError(f"At most {MAX_RESPONSES} simulated responses.")
    return out


def _popen(args: list[str]) -> subprocess.Popen:
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            creationflags=flags)


def pick_image(sha: str | None = None) -> dict | None:
    present = [i for i in images.images() if i.get("present")]
    return next((i for i in present if not sha or i["sha256"] == sha), None)


def _destroy(distro: str, folder: Path, run: wsl.Runner, exe: str, log: list[str],
             warnings: list[str] | None = None, long_run: wsl.Runner | None = None) -> None:
    for args in (["--terminate", distro], ["--unregister", distro], ["--shutdown"]):
        try:
            code, _ = (long_run or run)([exe, *args])
            log.append(f"wsl {' '.join(args)} → {code}")
        except Exception as e:  # noqa: BLE001
            log.append(f"wsl {' '.join(args)} failed: {e}")
    shutil.rmtree(folder, ignore_errors=True)
    try:                                    # confirm the copy is really gone
        left = any(d["name"] == distro for d in wsl.distros(run, exe)["distros"])
    except Exception:  # noqa: BLE001
        left = False
    if left or folder.exists():
        msg = (f"The disposable copy {distro} could not be fully removed: run wsl --unregister {distro} "
               "(DocuTraceX also retries when it starts).")
        log.append(msg)
        if warnings is not None:
            warnings.append(msg)
    else:
        log.append(f"{distro} confirmed removed")


def cleanup_orphans(run: wsl.Runner | None = None, exe: str | None = None) -> list[str]:
    """Unregister every ``dtx-run-*`` distro left behind (a crash or a closed app mid-run)."""
    exe = exe or wsl.executable()
    if not exe:
        return []
    long_run = run if run is not None else images._run_long
    run = run or wsl._run
    gone = []
    for d in wsl.distros(run, exe)["distros"]:
        if d["name"].startswith(PREFIX):
            run([exe, "--terminate", d["name"]])
            long_run([exe, "--unregister", d["name"]])
            gone.append(d["name"])
    shutil.rmtree(images.images_dir() / "runs", ignore_errors=True)
    return gone


def execute(sample: bytes, name: str = "sample", *, image: dict | None = None, **kw) -> dict:
    """Run ``sample`` once (see ``_execute``); its image cannot be deleted while the run uses it."""
    image = image or pick_image()
    if not image:
        return _execute(sample, name, image=None, **kw)
    with images.in_use(image["path"]):
        return _execute(sample, name, image=image, **kw)


def _run_container(sample: bytes, name: str, **kw) -> dict:
    """An ISO / IMG / ZIP / 7z / RAR / CAB / TAR / OneNote: opened here, the file a victim would open in it is run
    (with its runner) and the rest of the container is placed around it, each file in its sub-folder, as on the
    mounted drive."""
    files = open_container(sample, name)
    pick = entry_of(files) if files else None
    if not files and Path(name or "").suffix.lower() in (".vhd", ".vhdx"):
        from ..parsers.unpack import sevenzip_exe
        if sevenzip_exe() is None:
            return {"state": "not_supported", "kind": "container", "distro": "", "image": None, "result": None,
                    "error": "A virtual disk (VHD / VHDX) is opened with 7-Zip, which is not in tools/7zip: press Retry on "
                             "7-Zip in Diagnostics (it downloads it) and "
                             "run again.", "stderr": "", "log": ["not run: 7-Zip missing for a VHD"], "warnings": []}
    if not pick:
        why = OPEN_ERRORS.pop(Path(name or "").name, "")
        what = (f"holds {len(files)} file(s), none a victim would run (shortcut, script, program, macro document)"
                if files else "could not be opened (or it is empty, or its password is not one of the usual ones)"
                + (f": {why}" if why else ""))
        return {"state": "not_supported", "kind": "container", "distro": "", "image": None, "result": None,
                "error": f"{Path(name or 'the file').name}: {what}. The static analysis covers the container.",
                "stderr": "", "log": [f"not run: container {what}"], "warnings": [], "container_files": [n for n, _b in files]}
    i, why = pick
    entry, data = files[i]
    folder = entry.replace("\\", "/").rpartition("/")[0]
    # those of its own folder first: a file outside it with the same path does not take their place
    rest = [(rel_name(n, folder), b) for j, (n, b) in sorted(
        enumerate(files), key=lambda x: not x[1][0].replace("\\", "/").startswith(folder + "/" if folder else ""))
        if j != i]
    kw["companions"] = list(kw.get("companions") or []) + rest
    r = _execute(data, Path(entry).name, **kw)
    # the rest of the container is placed next to the entry as on the mounted drive, whatever runs it
    r["warnings"] = [w for w in r.get("warnings") or [] if not w.startswith("Companion files are only used")]
    r["container"] = {"name": Path(name or "").name, "ran": entry, "why": why, "files": [n for n, _b in files]}
    r.setdefault("warnings", []).insert(0, f"{Path(name or '').name} opened as Explorer would show it: ran {entry} ({why}); "
                                           f"the other {len(rest)} file(s) placed next to it, in their folders. To run another one, extract "
                                           "it in the case and run it on its own.")
    r.setdefault("log", []).insert(0, f"container {Path(name or '').name}: {len(files)} file(s), ran {entry}")
    return r


def _run_msi(sample: bytes, name: str, **kw) -> dict:
    """A Windows Installer package: msiexec is not in the sandbox, so its custom actions are read here (msirun) and
    one runs with its runner — the riskiest, or the one named in the arguments; the package's files go next to a
    program. What msiexec itself does (copy files, the Registry table, services, nested installs) does not happen."""
    from . import msirun
    p = msirun.plan(sample, name)
    acts = p["actions"]
    wanted = " ".join(str(kw.get("arguments") or "").split())
    a = msirun.pick(acts, wanted)
    fname = Path(name or "").name or "package.msi"
    listing = "; ".join(f"{x['action']} ({x['what']}, {x['severity']})" for x in acts[:12]) or "none"
    base = {"state": "not_supported", "kind": "msi", "distro": "", "image": None, "result": None, "stderr": "",
            "warnings": [], "msi": {"name": fname, "ran": "", "actions": msirun.summary(acts)}}
    if p["error"] or a is None or not a["kind"] or not (a.get("code") or a["runs"] if a["kind"] in ("msica", "cmd")
                                                        else a.get("blob", b"")[:2] == b"MZ"):
        why = (p["error"] or (f"no custom action called {wanted!r} (its custom actions: {listing})" if wanted and a is None
               else f"its custom action {a['action']} is {a.get('why') or a['what']}: not something Dynamic runs, or "
                    "its code is not in the package" if a is not None else
               f"none of its custom actions runs code Dynamic can run (custom actions: {listing})"))
        return {**base, "error": f"{fname}: {why}. msiexec itself is not in the sandbox (see Not covered); the static "
                                 "analysis covers the package (its tables, files and custom actions).",
                "log": [f"not run: MSI, {why}"]}
    sample2, name2, extra = msirun.job(a, p["props"])
    kw = dict(kw, arguments=extra.get("arguments", ""), export=extra.get("export", kw.get("export") or ""))
    if a["kind"] in ("exe", "dll"):              # the package's other files next to the program, as installed
        kw["companions"] = list(kw.get("companions") or []) + [(Path(n).name, b) for n, b in p["files"].items()
                                                                if n.lower() != name2.lower() and b != a["blob"]]
    r = _execute(sample2, name2, **kw)
    r["msi"] = dict(base["msi"], ran=a["action"])
    others = [x for x in acts if x is not a and x["kind"]]
    r.setdefault("warnings", []).insert(0, (
        f"{fname}: Windows Installer package, opened here (msiexec is not in the sandbox). Ran its custom action "
        f"{a['action']} ({a['what']}" + (f", calls {a['entry']}" if a.get("entry") and a["kind"] == "msica" else "")
        + f"; {'with Session.Property answered from the package' if a['kind'] == 'msica' else 'its package files next to it' if a['kind'] in ('exe', 'dll') else 'as a command line'})"
        + (f". The other runnable custom action(s): {', '.join(x['action'] for x in others[:8])} — put a name in "
           "Arguments to run that one instead" if others else "")
        + ". What msiexec itself does (copying files, the Registry table, services, nested installs) does not happen."))
    r.setdefault("log", []).insert(0, f"MSI {fname}: {len(acts)} custom action(s), ran {a['action']}")
    return r


def _execute(sample: bytes, name: str = "sample", *, image: dict | None = None, timeout: int = DEFAULT_TIMEOUT,
            arch: str | None = None, cancel: threading.Event | None = None,
            on_progress: Callable[[dict], None] | None = None,
            run: wsl.Runner | None = None, popen: Popen | None = None, exe: str | None = None,
            long_run: wsl.Runner | None = None, memdump: bool = False, export: str = "",
            companions: list[tuple[str, bytes]] | None = None, arguments: str = "",
            responses: list[tuple[str, str, bytes]] | None = None, builtin_responses: bool = True,
            python: str = "") -> dict:
    """Run ``sample`` once. Returns {state, kind, distro, image, result, error, stderr, log}; state is
    done / stopped / timeout / failed / not_supported (a .NET assembly: nothing is imported or run).
    Never leaves the disposable distro behind."""
    exe = exe or wsl.executable()
    # --import / --unregister / --shutdown handle a multi-GB disk: no 30 s limit for them, but Stop works
    long_run = long_run or (run if run is not None else (lambda a: _run_cancellable(a, cancel)))
    run = run or wsl._run
    popen = popen or _popen
    timeout = max(60, min(int(timeout), MAX_TIMEOUT))
    kind = kind_of(sample, name)
    if kind in ("pe", "py") and not getattr(_REROUTE, "python", False):
        _REROUTE.python = True                    # the rerouted run is the plain .py / .pyc one
        try:
            r = _run_python_bytecode(sample, name, image, timeout=timeout, arch=arch, cancel=cancel,
                                     on_progress=on_progress, run=run, popen=popen, exe=exe, long_run=long_run,
                                     memdump=memdump, export=export, companions=companions, arguments=arguments,
                                     responses=responses, builtin_responses=builtin_responses)
        finally:
            _REROUTE.python = False
        if r is not None:
            return r
    if kind == "msi":
        return _run_msi(sample, name, image=image, timeout=timeout, arch=arch, cancel=cancel,
                        on_progress=on_progress, run=run, popen=popen, exe=exe, long_run=long_run,
                        memdump=memdump, export=export, companions=companions, arguments=arguments,
                        responses=responses, builtin_responses=builtin_responses)
    if kind == "container":
        return _run_container(sample, name, image=image, timeout=timeout, arch=arch, cancel=cancel,
                              on_progress=on_progress, run=run, popen=popen, exe=exe, long_run=long_run,
                              memdump=memdump, export=export, companions=companions, arguments=arguments,
                              responses=responses, builtin_responses=builtin_responses)
    out = {"state": "failed", "kind": kind, "distro": "", "image": None, "result": None, "error": "",
           "stderr": "", "log": [], "warnings": []}
    log = out["log"]
    if kind == "unsupported" and (sample[:4] in MACHO_MAGIC or sample[:4] == b"\xca\xfe\xba\xbe"
                                  and 0 < int.from_bytes(sample[4:8], "big") < 20):
        out["state"] = "not_supported"
        out["error"] = (f"{Path(name or 'the file').name}: a macOS program (Mach-O). Dynamic has no runner for it: "
                        "real macOS programs need dyld and Apple's system libraries, which cannot ship in the sandbox "
                        "(see Not covered). The static analysis covers it.")
        log.append("not run: Mach-O")
        return out
    if kind == "unsupported":
        out["state"] = "not_supported"
        out["error"] = (f"{Path(name or 'the file').name}: not a Windows / Linux program, shellcode or a script Dynamic runs "
                        "(JS, PowerShell, Lua, Python, .NET, Java, VBScript, batch, shortcut, HTA, WSF, Office macros, AutoIt, shell, PHP, Perl, Ruby, Tcl, AutoHotkey, AppleScript, .reg / .url / .wsh / .inf / .msc, MSI custom actions). Emulating it as machine code would only give a meaningless trace; "
                        "the static analysis covers it. Raw shellcode: name it .bin.")
        log.append("not run: no runner for this type")
        return out
    if kind == "chm":
        pages = chm_pages(sample, name)
        if not pages:
            from ..parsers.unpack import sevenzip_exe
            out["state"] = "not_supported"
            out["error"] = ("A compiled HTML help file is opened with 7-Zip, which is not in tools/7zip: press Retry on "
                            "7-Zip in Diagnostics (it downloads it) and run again." if sevenzip_exe() is None else
                            f"{Path(name or 'the file').name}: no HTML page could be read from it.")
            log.append("not run: no CHM page")
            return out
        sample = json.dumps({"pages": pages}).encode()
    if kind == "vba":
        proj = vba_project(sample, name)
        xlm = Path(name or "").suffix.lower() in _EXCEL_EXTS and has_xlm(sample)
        if xlm:                                   # Excel 4.0 macro sheets: the workbook itself goes to the evaluator
            import base64
            proj = dict(proj or {"code": "", "ctx": {}, "modules": []})
            proj["xlm_b64"] = base64.b64encode(sample).decode()
            proj["modules"] = list(proj["modules"]) + ["Excel 4.0 (XLM) macro sheets"]
        if not proj:
            out["state"] = "not_supported"
            out["error"] = (f"{Path(name or 'the file').name}: no VBA or Excel 4.0 (XLM) macros to run. Dynamic runs an Office file's macros "
                            "only; what Office itself does (DDE, OLE objects, remote templates, exploits) needs a real "
                            "Office (see Not covered). The static analysis covers the document.")
            log.append("not run: no VBA macros")
            return out
        out["vba_modules"] = proj["modules"]
        sample = json.dumps({"code": proj["code"], "ctx": proj["ctx"], "xlm_b64": proj.get("xlm_b64") or ""},
                            default=str).encode()
    if kind == "java":
        if image is not None and not (image.get("tools") or {}).get("Java"):
            out["state"] = "not_supported"
            out["error"] = ("Java (.jar): this image has no JDK (it was created before Java support, without the "
                            f"'java' part, or the check failed). {hardening.add_part('java')} "
                            "Meanwhile the static analysis covers it: the Java tab.")
            log.append("not run: .jar, no Java in the image")
            return out
        out["warnings"].append("The .jar runs on the JVM inside the isolated copy, with no network, under DocuTraceX's "
                               "agent: every class it loads (its own and those it builds in memory, which are kept) has "
                               "its calls (Runtime.exec, ProcessBuilder, URL, sockets, files, Thread.sleep, System.exit, "
                               "defineClass…) rewritten to recorders — recorded, never done.")
        if memdump or (export or "").strip():
            out["warnings"].append("Memory dump and export are only for Windows PE samples (speakeasy).")
    if kind == "pe" and is_dotnet(sample):
        # speakeasy refuses .NET assemblies (NotSupportedError: no CLR to run the IL): Mono runs them, with their
        # calls rewritten to the recorders (dtxnet.cs). An image without Mono: nothing is imported for a run that
        # cannot start
        if image is not None and not (image.get("tools") or {}).get("Mono"):
            out["state"] = "not_supported"
            out["error"] = (".NET assembly: this image has no Mono (it was created before .NET support, without the "
                            f"'dotnet' part, or the check failed). {hardening.add_part('dotnet')} "
                            "Meanwhile the static analysis covers it: the .NET tab and the C2 tab.")
            log.append("not run: .NET assembly, no Mono in the image")
            return out
        kind = out["kind"] = "dotnet"
        out["warnings"].append("The .NET assembly runs on Mono inside the isolated copy, with no network: before it runs "
                               "its calls (Assembly.Load, Process.Start, WebClient, files, registry, Sleep…) are rewritten "
                               "to DocuTraceX's recorders — recorded, never done — and every assembly it loads from memory "
                               "is kept and rewritten the same way. Calls into Windows (P/Invoke: VirtualAlloc, "
                               "CreateThread, WriteProcessMemory, CreateProcess…) go to DocuTraceX's model of the "
                               "Windows API: code they would run is kept as a dump, never run.")
        if memdump or (export or "").strip():
            out["warnings"].append("Memory dump and export are only for Windows PE samples (speakeasy).")
    if not exe:
        out["error"] = "WSL is not installed on this machine."
        return out
    if not image:
        out["error"] = "There is no image yet: create one in the Dynamic tab (Crear imagen)."
        return out
    if kind in ("pe", "shellcode", "elf") and image.get("tools"):
        need = "Qiling" if kind == "elf" else "speakeasy"
        if not image["tools"].get(need):         # an image made without the 'base' part
            out["state"] = "not_supported"
            out["error"] = (f"{'A Linux ELF' if kind == 'elf' else 'A Windows program / shellcode'} runs on {need}, "
                            f"which this image does not have. {hardening.add_part('base')} Meanwhile the static "
                            "analysis covers it.")
            log.append(f"not run: no {need} in the image")
            return out
    if kind in ("js", "ps", "lua", "py"):
        tools = image.get("tools") or {}
        need = {"js": ["WSH model"], "ps": ["PowerShell"]}.get(kind, ["winmock"])
        if kind == "js" and tools.get("box-js") and not tools.get("WSH model"):
            need = ["box-js"]                     # an image from before the own WSH model: box-js alone
        if not all(tools.get(t) for t in need):
            out["error"] = (f"This image has no {' / '.join(need)} (it was created before extended mode, or "
                            f"without the 'scripts' part). {hardening.add_part('scripts')}")
            return out
        how = {"js": "DocuTraceX's WSH / ActiveX model" + (", compared with box-js" if tools.get("box-js") else ""),
               "ps": "PowerShell with DocuTraceX's recorders" + (", compared with box-ps" if tools.get("box-ps") else "")
               }.get(kind, "winmock: its own interpreter, its calls into Windows "
                                                         "answered by a model, code it would run kept, never run")
        out["warnings"].append(f"Extended mode: the script really runs ({how}), "
                               f"inside the isolated copy, with no network; downloads are only pretended.")
        if memdump or (export or "").strip():
            out["warnings"].append("Memory dump and export are only for Windows PE samples (speakeasy).")
    if kind in EVAL_KINDS:
        what = {"vbs": "VBScript", "bat": "batch file", "lnk": "shortcut", "hta": "HTA", "wsf": "Windows Script File",
                "vba": "document's VBA project", "au3": "AutoIt script", "sh": "shell script", "tcl": "Tcl script",
                "applescript": "AppleScript", "php": "PHP script", "pl": "Perl script", "rb": "Ruby script",
                "ahk": "AutoHotkey script", "reg": "registry file (.reg)", "url": "Internet shortcut",
                "wsh": "WSH settings file", "inf": "setup INF", "msc": "console file (.msc)",
                "chm": "compiled HTML help (.chm)", "msica": "MSI custom action script"}[kind]
        out["warnings"].append(f"The {what} is run by DocuTraceX's own evaluator inside the isolated copy, with no "
                               "network: its commands, downloads, registry writes and files are recorded, never done"
                               + (" (the shortcut's target and arguments, as Explorer would start them)."
                                  if kind == "lnk" else " (its <script> blocks; the browser engine itself — the page's DOM, "
                                  "an mshta / IE exploit — is not there)." if kind == "hta" else
                                  " (its entry points — AutoOpen, Document_Open, Workbook_Open… — with the document's "
                                  "text, properties, cells and controls; Office itself is not there)." if kind == "vba"
                                  else "."))
        if kind in ("hta", "wsf", "vba", "msc", "chm", "msica") and esprima_dir() is None:
            out["warnings"].append("esprima is not installed in DocuTraceX's Python, so JScript (script blocks, "
                                   "javascript: links, ScriptControl) is not run, only VBScript: install it with "
                                   "scripts/setup_portable_python.py (or pip install esprima) and restart.")
        if memdump or (export or "").strip():
            out["warnings"].append("Memory dump and export are only for Windows PE samples (speakeasy).")
    out["image"] = {k: image.get(k) for k in ("file", "sha256", "distro", "created", "format")}
    tar = Path(image["path"])
    prep = _Prep(on_progress, cancel)
    try:
        prep.step("verifying the image")
        ok, how = images.verify(image, cancel)
    except images.Cancelled:
        prep.stop()
        out["state"], out["error"] = "stopped", "Stopped while preparing: the sample never ran."
        return out
    if not ok:
        prep.stop()
        out["error"] = f"The image {tar.name} is missing or its SHA-256 no longer matches the manifest: create it again."
        return out
    log.append(f"image {tar.name} verified ({how}, SHA-256 {image['sha256'][:16]}…)")
    companions = [(rel_name(n), b) for n, b in (companions or []) if b]
    try:
        responses = clean_responses(responses)
    except ValueError as e:
        out["error"] = str(e)
        return out
    if len(sample) + sum(len(b) for _n, b in companions) + sum(len(b) for _m, _n, b in responses) > MAX_SET:
        out["error"] = f"The sample and its files exceed {MAX_SET >> 20} MB."
        return out
    arguments = " ".join((arguments or "").split())[:MAX_ARGUMENTS]
    if arguments:
        try:
            shlex.split(arguments)                   # speakeasy splits the command line like this
        except ValueError:
            out["error"] = "The arguments have an unclosed quote or end in a backslash: fix them and run again."
            return out
        out["arguments"] = arguments
        if kind not in ("pe", "elf", "dotnet", "java"):
            out["warnings"].append("Arguments are only used with programs: Windows PE (speakeasy), .NET (Mono), Java "
                                   "and Linux ELF (Qiling).")
    if kind == "pe":
        companions, renamed, missing = setnames.fix(sample, companions, arguments)
        if renamed:
            out["renamed"] = renamed
            log.append("renamed for the program to find them: " + "; ".join(renamed))
        own = [m for m in missing if not setnames.RUNTIME.match(m)]
        rt = [m for m in missing if setnames.RUNTIME.match(m)]
        if own:
            out["warnings"].append(f"The sample imports {', '.join(own)}, not in the set and not part of Windows: "
                                   f"speakeasy gives it an empty stand-in, so the run may stop early. Add that DLL "
                                   f"to the set (run together).")
        if rt:
            out["warnings"].append(f"The sample uses the Visual C++ runtime ({', '.join(rt)}), which speakeasy only "
                                   f"partly emulates: if the run stops early, add the real DLL to the set.")
    if companions:
        out["companions"] = [{"name": n, "size": len(b)} for n, b in companions if n != MEIPASS_ZIP]
        if kind not in ("pe", "py"):              # a frozen Python program reads its library.zip
            out["warnings"].append("Companion files are only used with Windows PE samples (speakeasy).")
    if responses:
        out["responses"] = [{"match": m or "(any URL)", "file": n, "size": len(b)} for m, n, b in responses]
        if kind not in ("pe", "shellcode"):
            out["warnings"].append("Simulated network responses are only used with Windows PE samples and shellcode "
                                   "(speakeasy): box-js / box-ps only pretend their downloads.")
    try:
        prep.step("listing WSL distros")
    except _Stopped:
        prep.stop()
        out["state"], out["error"] = "stopped", "Stopped while preparing: the sample never ran."
        return out
    try:
        others = [d["name"] for d in wsl.distros(run, exe)["distros"]
                  if d["state"].lower() in RUNNING and not d["name"].startswith(PREFIX)]
    except Exception:  # noqa: BLE001
        others = []
    if others:
        out["warnings"].append(f"Other WSL distros were running and share the WSL VM and kernel with the sandbox: "
                               f"{', '.join(others)}. wsl --shutdown after the run closes them.")
    rid = uuid.uuid4().hex[:12]
    distro = out["distro"] = PREFIX + rid
    folder = images.images_dir() / "runs" / rid
    try:
        folder.mkdir(parents=True, exist_ok=True)
        prep.step("importing the disposable copy")
        vhd = tar.suffix.lower() == ".vhdx"
        code, raw = long_run([exe, "--import", distro, str(folder), str(tar), *(["--vhd"] if vhd else ["--version", "2"])])
        prep.check()
        if code != 0:
            raise RuntimeError("wsl --import failed: " + " ".join(wsl.decode(raw).split())[:300])
        log.append(f"disposable copy {distro} imported ({'virtual disk copied' if vhd else 'tar unpacked'})")
        prep.step("checking the copy")
        checks = hardening.check(distro, run, exe)
        prep.check()
        # the network is turned off by the boot command, which WSL does not wait for: when that is all that fails, look
        # again a little later, and a last time after starting the copy again. It never runs without passing.
        for again in (1, 2):
            bad = {c["id"] for c in hardening.blocking(checks["checks"])}
            if checks["ready"] or not bad or not bad <= hardening.BOOT_CHECKS:
                break
            log.append(f"check {again} of the copy failed: {hardening.failure(checks['checks'])}; "
                       + ("looking again" if again == 1 else "starting the copy again"))
            prep.step(f"checking the copy again ({again + 1} of 3)")
            if again == 2:
                run([exe, "--terminate", distro])
            time.sleep(RECHECK_WAIT)
            prep.check()
            checks = hardening.check(distro, run, exe)
            prep.check()
        if not checks["ready"]:
            raise RuntimeError(checks["error"] or "The copy does not pass the checks: " + hardening.failure(checks["checks"]))
        log.append("hardening checks passed on the copy")
        # only the global WSL ones (.wslconfig, WSL version): the VM-level ones (interop registration, /mnt/wsl…) are already shut out
        # of the run, as "Each run is isolated" verified just above
        out["warnings"] += [f"WSL (global): {c['label']}: {c['detail']}" for c in checks["checks"]
                            if c.get("warn") and not c["ok"] and c["id"].startswith("host:")]
        cfg = {"kind": kind, "name": Path(name).name[:100] or "sample", "timeout": timeout, "arch": arch,
               "max_api_calls": MAX_API_CALLS, "memdump": bool(memdump), "export": (export or "").strip()[:100]}
        if arguments and kind in ("pe", "elf", "dotnet", "java"):
            cfg["arguments"] = arguments
        if builtin_responses and kind in ("pe", "shellcode"):
            cfg["builtin_responses"] = True      # inert answers by file type for the downloads nobody answered
        cfg["rescue"] = max(1, min(RESCUE, GRACE - 20))
        if python and kind == "py":
            cfg["python"] = python               # bytecode: its own CPython in /opt/dtx/py/<version>
        if XTOOLS:
            cfg["xtools"] = dict(XTOOLS)
        prep.step("starting the emulator")
        prep.stop()
        proc = popen(command(exe, distro, kind))
        _talk(proc, payload(sample, cfg, companions, responses if kind in ("pe", "shellcode") else None), out,
              timeout, cancel, on_progress,
              # only the runner (the sandbox's user): its parent, unshare, is root's and has the same words in its command
              # line. The signal would end it, and wsl.exe with it, before the result is sent
              lambda: run([exe, "-d", distro, "-u", "root", "--exec", "pkill", "-USR1", "-u", sandbox.WORKER, "-f", "dtxboot"]),
              lambda: run([exe, "--terminate", distro]))
        from .trace import watch_split
        w = watch_split(out["result"].get("watch") or {})[0] if isinstance(out.get("result"), dict) else {}
        if w:
            out["warnings"].insert(0, "Possible escape attempt / activity outside the emulator: the run's own watch saw "
                                   + ", ".join(x for x in (f"{len(w.get('processes') or [])} unexpected process(es)"
                                                           if w.get("processes") else "",
                                                           f"{len(w.get('sockets') or [])} network socket(s)"
                                                           if w.get("sockets") else "") if x)
                                   + " (see Highlights). The isolated copy contained it and was destroyed; look at "
                                     "what the sample did right before.")
        if isinstance(out.get("result"), dict):
            out["result"]["builtin_responses"] = bool(builtin_responses and kind in ("pe", "shellcode"))
            for k in ("companions", "arguments", "renamed", "responses"):
                if out.get(k):
                    out["result"][k] = out[k]
    except _Stopped:
        out["state"], out["error"] = "stopped", "Stopped while preparing: the sample never ran."
    except Exception as e:  # noqa: BLE001
        out["state"], out["error"] = "failed", out["error"] or str(e)
    finally:
        prep.stop()
        log.extend(prep.timings())
        _destroy(distro, folder, run, exe, log, out["warnings"], long_run)
    return out


class _Stopped(Exception):
    pass


class _Prep:
    """The preparation's steps in the task's live counter ("importing the disposable copy · 1:42"), refreshed
    every 2 s, and Stop honoured between steps."""

    def __init__(self, on_progress, cancel) -> None:
        self.on_progress, self.cancel = on_progress, cancel
        self.phase, self.t0, self.t_step = "", time.monotonic(), time.monotonic()
        self.done: list[tuple[str, float]] = []
        self._stop = threading.Event()
        self._thread = None
        if on_progress:
            self._thread = threading.Thread(target=self._tick, daemon=True)
            self._thread.start()

    def _emit(self) -> None:
        if self.on_progress and self.phase:
            try:
                self.on_progress({"phase": self.phase, "elapsed": round(time.monotonic() - self.t_step, 1)})
            except Exception:  # noqa: BLE001, S110
                pass

    def _tick(self) -> None:
        while not self._stop.wait(2):
            self._emit()

    def step(self, name: str) -> None:
        self.check()
        now = time.monotonic()
        if self.phase:
            self.done.append((self.phase, now - self.t_step))
        self.phase, self.t_step = name, now
        self._emit()

    def check(self) -> None:
        if self.cancel is not None and self.cancel.is_set():
            raise _Stopped

    def stop(self) -> None:
        self._stop.set()

    def timings(self) -> list[str]:
        return [f"{p}: {s:.1f} s" for p, s in self.done]


def _run_cancellable(args: list[str], cancel: threading.Event | None) -> tuple[int, bytes]:
    """A long wsl.exe command (import / unregister / shutdown) that Stop can interrupt."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    p = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         creationflags=flags)
    deadline = time.monotonic() + images.EXPORT_TIMEOUT
    while p.poll() is None:
        if (cancel is not None and cancel.is_set() and "--import" in args) or time.monotonic() > deadline:
            p.kill()
            p.wait(30)
            return -1, b"stopped"
        time.sleep(0.5)
    return p.returncode, p.stdout.read() if p.stdout else b""


def _talk(proc, data: bytes, out: dict, timeout: int, cancel, on_progress, soft_stop, hard_stop) -> None:
    """Feed the payload, follow the progress lines and collect the result."""
    lines: list[bytes] = []

    def feed():
        try:
            proc.stdin.write(data)
            proc.stdin.close()
        except OSError:
            pass

    flood = threading.Event()
    seen = {"key": None, "since": time.monotonic(), "worst": 0.0, "calls": None, "quiet_since": time.monotonic(), "quiet": 0.0}

    def progress(p: dict) -> None:
        # "not responding": the same counters for STALL seconds while it runs (a loop the emulator does not
        # count, a hang); shown in the task, and noted in the run when it happened
        key = (p.get("phase"), p.get("calls"), p.get("instructions"), p.get("last"))
        now = time.monotonic()
        if key != seen["key"]:
            seen.update(key=key, since=now)
        if p.get("phase") == "running" and now - seen["since"] >= STALL:
            p = dict(p, stalled=round(now - seen["since"]))
            seen["worst"] = max(seen["worst"], now - seen["since"])
        # instructions go on but no API call comes: a busy loop (jmp $) looks like this, and so does a protector
        # decoding itself, so it is told apart from a hang
        calls = (p.get("phase"), p.get("calls"))
        if calls != seen["calls"]:
            seen.update(calls=calls, quiet_since=now)
        elif p.get("phase") == "running" and p.get("instructions") and now - seen["quiet_since"] >= STALL:
            seen["quiet"] = max(seen["quiet"], now - seen["quiet_since"])
            if not p.get("stalled"):
                p = dict(p, quiet=round(now - seen["quiet_since"]))
        if on_progress:
            on_progress(p)

    feed_state = {"last": time.monotonic(), "result": False, "bytes": 0}

    def read():
        total, buf = 0, b""
        while True:
            chunk = proc.stdout.read1(1 << 20) if hasattr(proc.stdout, "read1") else proc.stdout.read(1 << 20)
            if not chunk:
                break
            total += len(chunk)
            feed_state["last"] = time.monotonic()
            feed_state["bytes"] = total
            if total > MAX_OUTPUT:
                flood.set()
                break
            buf += chunk
            if not feed_state["result"] and (b"@@DTX result " in buf or b"@@DTX error " in buf):
                feed_state["result"] = True          # the final line has started: do not cut it off
            *done, buf = buf.split(b"\n")
            for line in done:
                if line.startswith(b"@@DTX progress "):
                    try:
                        progress(json.loads(line[15:]))
                    except ValueError:
                        pass
                else:
                    lines.append(line)
        if buf and not flood.is_set():
            lines.append(buf)

    threads = [threading.Thread(target=feed, daemon=True), threading.Thread(target=read, daemon=True)]
    for t in threads:
        t.start()
    start = time.monotonic()
    asked = None
    why = ""
    while proc.poll() is None:
        now = time.monotonic()
        if asked is None and cancel is not None and cancel.is_set():
            asked, why = now, "stopped"
            soft_stop()
        elif asked is None and now - start > timeout + 30:
            asked, why = now, "timeout"
            soft_stop()
        elif flood.is_set():
            why = "failed"
            hard_stop()
            proc.kill()
            out["error"] = f"the run wrote more than {MAX_OUTPUT >> 20} MB: killed"
            break
        elif asked is not None and now - asked > GRACE:
            # the result is still arriving (a big one through WSL's pipe is slow): let it finish
            if feed_state["result"] and now - feed_state["last"] < RESULT_IDLE and now - asked < GRACE + RESULT_WAIT:
                time.sleep(0.5)
                continue
            hard_stop()
            proc.kill()
            break
        time.sleep(0.5)
    threads[1].join(timeout=RESULT_WAIT if feed_state["result"] else 10)
    try:
        out["stderr"] = proc.stderr.read().decode("utf-8", "replace")[-4000:]
    except Exception:  # noqa: BLE001, S110
        pass
    if seen["worst"]:
        out.setdefault("warnings", []).append(
            f"No visible progress for {round(seen['worst'] / 60, 1)} min while it ran (no new API call or instruction): "
            f"the sample may loop in code the emulator does not count, or the emulator hung.")
    elif seen["quiet"]:
        out.setdefault("warnings", []).append(
            f"No new API call for {round(seen['quiet'] / 60, 1)} min while it kept executing: a busy loop (anti-emulation "
            f"stall) or a long decoding routine (a protector's loader).")
    for line in lines:
        if line.startswith(b"@@DTX result "):
            try:
                out["result"] = json.loads(line[13:])
            except ValueError:
                out["state"] = why or "failed"
                out["error"] = (f"the run's result arrived incomplete ({len(line) / 1048576:.1f} MB received"
                                + (f", the run was {why}" if why else "") + "): it was cut off while being sent. "
                                "A big memory dump or many written files make it large; run it again, without the "
                                "memory dump if it is not needed.")
                return
            if out["result"].get("rescued"):
                out.setdefault("warnings", []).append("Partial result: " + str(out["result"]["rescued"]) + ".")
            stopped = out["result"].get("stopped")
            out["state"] = why or ("stopped" if stopped else "done")
            return
        if line.startswith(b"@@DTX error "):
            try:
                err = json.loads(line[12:])
            except ValueError:
                err = {"error": "the runner's error report arrived incomplete"}
            out["error"], out["stderr"] = err.get("error", ""), err.get("trace", "") or out["stderr"]
            return
    out["state"] = why or "failed"
    out["error"] = out["error"] or ("no result: the emulation was killed" if why else "the runner exited without a result")
