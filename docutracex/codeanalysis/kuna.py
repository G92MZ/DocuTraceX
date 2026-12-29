"""Kuna (Noelo Lab, Apache-2.0): the decompiler the code analysis prefers when it is in tools/kuna/.

Rizin still finds the functions, the calls, the strings and the APIs; Kuna only writes the pseudocode of the
functions the analysis picks (``kuna decompile-all --json --addr …``), in one process per batch. A function
Kuna cannot write (an error, its time limit) is left to rz-ghidra, so having Kuna never costs a function.

Its releases are checked for a newer one (GitHub's latest release, at most once a day): Diagnostics says so,
and Update there installs it, verified against the SHA-256 GitHub publishes for the asset. Releases that bring
a deobfuscation plane (``kuna catalog`` lists a ``deobfuscate`` option: ``devirtualize`` recovers functions
protected by a VM — VMProtect, Themida, Tigress) are run with ``--deobfuscate <techniques>``; the code analysis
says which. A build that refuses the option decompiles without it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from .. import isolation
from ..logging_config import get_logger

log = get_logger(__name__)

REPO = "Noelo-Lab/kuna"
BATCH = 10
CHECK_EVERY_S = 24 * 3600


def _dir() -> Path:
    from ..config import settings
    return settings.tools_dir / "kuna"


def executable() -> Path | None:
    """tools/kuna/kuna(.exe), or DOCUTRACEX_KUNA; None when absent. DOCUTRACEX_KUNA=off disables it."""
    env = os.environ.get("DOCUTRACEX_KUNA", "")
    if env.lower() in ("off", "0", "no"):
        return None
    if env and Path(env).is_file():
        return Path(env)
    exe = _dir() / ("kuna.exe" if sys.platform.startswith("win") else "kuna")
    return exe if exe.is_file() else None


# what an isolated analysis may ask outside for (isolation.Desk): these two commands, these options, these forms
_ALLOWED = {
    "decompile-all": {"--json": None, "--omit": r"[a-z_,]{1,80}", "--max-fn-seconds": r"\d{1,4}", "--addr": r"0x[0-9a-f]{1,16}",
                      "--deobfuscate": r"[a-z0-9,_-]{1,80}"},
    "decompile-project": {"--max-fn-seconds": r"\d{1,4}", "--deobfuscate": r"[a-z0-9,_-]{1,80}"},
}
MEM_MB, MAX_OUT = 3072, 64 * 1024 * 1024


def _valid(args: Any) -> bool:
    """``args`` (the command and its options, without the file nor ``-o``) is something :data:`_ALLOWED` has."""
    if not isinstance(args, list) or not 1 <= len(args) <= 100 or not all(isinstance(a, str) for a in args) or args[0] not in _ALLOWED:
        return False
    rest, opts = list(args[1:]), _ALLOWED[args[0]]
    while rest:
        o = rest.pop(0)
        if o not in opts or (opts[o] and not (rest and re.fullmatch(opts[o], rest.pop(0)))):
            return False
    return True


def _ask_outside(args: list[str], timeout: float) -> subprocess.CompletedProcess | None:
    """Inside a container, where Kuna cannot resolve the path of its file."""
    rest, out = args[2:], None
    if "-o" in rest:
        i = rest.index("-o")
        out = Path(rest[i + 1])
        del rest[i:i + 2]
    r = isolation.ask("kuna", timeout + 30, file=str(Path(args[1]).resolve()), args=[args[0], *rest], seconds=timeout)
    if not r or r.get("rc") is None:
        return None
    for name, text in (r.get("files") or {}).items() if out else ():
        out.mkdir(parents=True, exist_ok=True)
        (out / Path(str(name)).name).write_text(str(text), encoding="utf-8")
    return subprocess.CompletedProcess(args, int(r["rc"]), str(r.get("out") or ""), str(r.get("err") or ""))


def for_container(path: Path, args: Any, timeout: Any, cancel: Any) -> dict[str, Any] | None:
    """Outside: the answer to :func:`_ask_outside`. What it asks is not trusted."""
    import tempfile
    from ..limits import Limits
    from ..proctools import run_bounded
    exe = executable()
    if exe is None or not _valid(args) or not isinstance(timeout, (int, float)):
        return None
    env = dict(os.environ, XDG_CACHE_HOME=str(_dir() / "cache"), LOCALAPPDATA=str(_dir() / "cache"))
    with tempfile.TemporaryDirectory(prefix="dtx-kuna-") as d:
        cmd = [str(exe), args[0], str(path), *args[1:], *(["-o", d] if args[0] == "decompile-project" else [])]
        r = run_bounded(cmd, int(min(max(timeout, 1), 7200)), cwd=_dir(), env=env, cancel=cancel, limits=Limits(mem_mb=MEM_MB))
        files = {}
        for f in sorted(Path(d).iterdir()):
            if f.suffix in (".c", ".h") and f.is_file() and f.stat().st_size <= MAX_OUT:
                files[f.name] = f.read_text(encoding="utf-8", errors="replace")
    return {"rc": r.get("rc"), "out": r.get("out") or "", "err": r.get("err") or "", "files": files}


def _run(args: list[str], timeout: float) -> subprocess.CompletedProcess | None:
    exe = executable()
    if exe is None:
        return None
    if isolation.inside() and args[:1] and args[0] in _ALLOWED:
        return _ask_outside(args, timeout)
    try:
        # its own cache for the SLEIGH tree it unpacks once, inside tools/kuna (portable: nothing in the profile)
        # (in the analysis container tools/ is only to read, and it would wait minutes for its lock: in its temporary folder)
        cache = Path(os.environ["DOCUTRACEX_ISOLATED_TMP"], "kuna") if isolation.inside() else _dir() / "cache"
        env = dict(os.environ, XDG_CACHE_HOME=str(cache), LOCALAPPDATA=str(cache))
        return subprocess.run([str(exe), *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              timeout=timeout, stdin=subprocess.DEVNULL, env=env, cwd=str(_dir() if _dir().is_dir() else exe.parent), check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        log.warning("kuna %s failed: %s", args[:1], exc)
        return None


def version() -> str:
    r = _run(["--version"], 30)
    out = (r.stdout or "").strip() if r is not None and r.returncode == 0 else ""
    return out.split()[-1] if out else ""


def _find_option(node: Any, name: str) -> dict[str, Any] | None:
    """The catalog entry for option ``name``, wherever the catalog's JSON keeps it (key ``option`` or ``name``)."""
    if isinstance(node, dict):
        if node.get("option") == name or node.get("name") == name:
            return node
        node = list(node.values())
    if isinstance(node, list):
        for x in node:
            hit = _find_option(x, name)
            if hit:
                return hit
    return None


_DEOBF: dict[str, str] = {}


def deobfuscation() -> str:
    """The deobfuscation techniques this Kuna runs, as ``--deobfuscate`` takes them ("devirtualize" in the
    first releases that have it: VMProtect / Themida / Tigress devirtualisation), or "" when it has none.
    Read from ``kuna catalog --json`` once per installed binary."""
    exe = executable()
    if exe is None:
        return ""
    key = f"{exe}:{exe.stat().st_mtime_ns}"
    if key in _DEOBF:
        return _DEOBF[key]
    r = _run(["catalog", "--json"], 60)
    found = ""
    if r is not None and r.returncode == 0:
        try:
            entry = _find_option(json.loads(r.stdout), "deobfuscate")
        except ValueError:
            entry = None
        if entry is not None:
            ex = str(entry.get("example") or "").split()      # "option deobfuscate devirtualize"
            tail = ex[ex.index("deobfuscate") + 1:] if "deobfuscate" in ex else []
            found = ",".join(t for t in tail if re.fullmatch(r"[a-z][a-z0-9_-]*", t)) or "devirtualize"
    _DEOBF[key] = found
    return found


def _rejected(r: subprocess.CompletedProcess) -> bool:
    """Kuna refused the command line itself (an option this build does not know), not a function."""
    err = (r.stderr or "").lower()
    return r.returncode != 0 and "{" not in (r.stdout or "") and ("deobfuscate" in err or "argument" in err)


_LOCK_PAIR = re.compile(r"^[ \t]*LOCK\(\);[ \t]*\n[ \t]*UNLOCK\(\);[ \t]*\n", re.M)


def tidy(code: str) -> str:
    """Drop the empty ``LOCK(); UNLOCK();`` pairs Kuna writes for each ``xchg [rsp], reg`` (an exchange with
    memory is atomic): obfuscators that shuffle values through the stack (es3n1n's constant hiding) leave
    dozens per function. A real locked operation has its statement between the two and stays. Then MBA /
    opaque expressions are simplified (``mba``), with a first line saying how many."""
    code = _LOCK_PAIR.sub("", code)
    try:
        from . import mba
        code2, n = mba.simplify_code(code)
    except Exception:  # noqa: BLE001  (never lose the pseudocode over it)
        return code
    if n:
        code2 = (f"// DocuTraceX: {n} mixed boolean-arithmetic / opaque expression(s) simplified "
                 "(each checked equal on random and corner values)\n") + code2
    return code2


def decompile(path: Path, addrs: list[int], *, per_fn_s: int, deadline: float,
              batch: int = BATCH) -> dict[int, dict[str, Any]]:
    """{addr: {status ok, code, gotos} | {status failed, detail}} for ``addrs``, in batches until ``deadline``."""
    out: dict[int, dict[str, Any]] = {}
    deobf = deobfuscation()
    for i in range(0, len(addrs), batch):
        left = deadline - time.monotonic()
        if left < 10:
            break
        chunk = addrs[i:i + batch]
        args = ["decompile-all", str(path), "--json", "--omit", "line_mappings,variables,types",
                "--max-fn-seconds", str(per_fn_s)]
        for a in chunk:
            args += ["--addr", hex(a)]
        r = _run(args + (["--deobfuscate", deobf] if deobf else []), min(left, per_fn_s * len(chunk) + 60))
        if deobf and r is not None and _rejected(r):         # this build spells it otherwise: decompile without
            deobf = ""
            r = _run(args, min(deadline - time.monotonic(), per_fn_s * len(chunk) + 60))
        if r is None:
            for a in chunk:
                out[a] = {"status": "failed", "detail": "kuna did not finish (time limit)"}
            continue
        try:
            data = json.loads(r.stdout[r.stdout.find("{"):]) if "{" in r.stdout else {}
        except ValueError:
            data = {}
        got = {int(f.get("address") or 0): f for f in data.get("functions") or [] if isinstance(f, dict)}
        for a in chunk:
            f = got.get(a)
            if f and f.get("code") and not f.get("error"):
                out[a] = {"status": "ok", "code": tidy(f["code"]), "gotos": f.get("unstructured_gotos") or 0,
                          "name": f.get("name") or ""}
            else:
                out[a] = {"status": "failed", "detail": str((f or {}).get("error") or data.get("error")
                                                             or (r.stderr or "")[-300:] or "no output")[:300]}
    return out


def java_source(path: Path, timeout: float = 60) -> str:
    """A ``.class`` as Java source, written by Kuna's own JVM engine (it needs no Java); "" when it cannot. The classes
    inside it (``Outer$Inner.class`` next to it) come within."""
    r = _run(["decompile-all", str(path)], timeout)
    out = (r.stdout or "").strip() if r is not None and r.returncode == 0 else ""
    return out if re.search(r"\b(?:class|interface|enum|record)\b", out) else ""


def project(path: Path, out_dir: Path, *, per_fn_s: int = 30, timeout: float = 1800) -> Path | None:
    """The whole program as one C file (``kuna decompile-project``: every function, with its header of
    types and globals): the source an LLM reads in one go. Returns the .c (the .h inlined at its top)."""
    import tempfile
    with tempfile.TemporaryDirectory(prefix="dtx-kuna-") as d:
        args = ["decompile-project", str(path), "-o", d, "--max-fn-seconds", str(per_fn_s)]
        deobf = deobfuscation()
        r = _run(args + (["--deobfuscate", deobf] if deobf else []), timeout)
        if deobf and r is not None and _rejected(r):
            r = _run(args, timeout)
        if r is None or r.returncode != 0:
            return None
        c = next(iter(sorted(Path(d).glob("*.c"))), None)
        if c is None:
            return None
        h = next(iter(sorted(Path(d).glob("*.h"))), None)
        out_dir.mkdir(parents=True, exist_ok=True)
        dest = out_dir / (path.name + ".kuna.c")
        with dest.open("w", encoding="utf-8") as fh:
            if h is not None:
                fh.write(f"/* ---- {h.name} ---- */\n" + h.read_text(encoding="utf-8", errors="replace") + "\n")
            fh.write(f"/* ---- {c.name} ---- */\n")
            fh.write(tidy(c.read_text(encoding="utf-8", errors="replace")))
        return dest


# ---------------------------------------------------------------- newer release

def _state() -> Path:
    return _dir() / "latest.json"


def latest_release(force: bool = False) -> str:
    """The newest release's version ('' when unknown), from GitHub at most once a day (cached in tools/kuna)."""
    st = _state()
    try:
        cached = json.loads(st.read_text())
        if not force and time.time() - float(cached.get("checked", 0)) < CHECK_EVERY_S:
            return str(cached.get("version") or "")
    except (OSError, ValueError):
        cached = {}
    import urllib.request
    try:
        req = urllib.request.Request(f"https://api.github.com/repos/{REPO}/releases/latest",
                                     headers={"User-Agent": "DocuTraceX", "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            ver = str(json.loads(resp.read()).get("tag_name") or "").lstrip("v")
    except Exception:  # noqa: BLE001 - offline: say nothing new
        return str(cached.get("version") or "")
    try:
        st.parent.mkdir(parents=True, exist_ok=True)
        st.write_text(json.dumps({"version": ver, "checked": time.time()}))
    except OSError:
        pass
    return ver


def _key(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        return ()


def newer(installed: str, latest: str) -> bool:
    return bool(installed and latest and _key(latest) > _key(installed))
