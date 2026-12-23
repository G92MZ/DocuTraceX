"""Temporary: a drive for the app, the capabilities of the drives' roots, and Rizin's plugins."""
import ctypes, json, os, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

INSIDE = r'''
import sys, time, os
sys.path.insert(0, sys.argv[1])
import subprocess, tempfile, ctypes
from pathlib import Path
import docutracex.analyze
def t(name, f):
    a = time.time()
    try: r = f()
    except Exception as e: r = f"{type(e).__name__}: {e}"
    print(f"{name}: {time.time() - a:.2f} s :: {str(r)[-1500:]!r}", flush=True)
from docutracex.codeanalysis import rz
from docutracex.config import settings
def r(*a, **k):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL, env=k.get("env"), cwd=k.get("cwd"))
    return p.returncode, p.stdout[-900:], p.stderr[-900:]
def st(*ps):
    out = []
    for q in ps:
        try: os.lstat(q); s = "ok"
        except OSError as e: s = f"{e.winerror}"
        out.append((str(q), s))
    return out
t("lstat", lambda: st("C:\\", "C:\\Users", "C:\\Users\\runneradmin", "D:\\", "Q:\\", "Q:\\tools", "Q:\\tools\\pwsh\\pwsh.exe", "Q:\\config", "Q:\\cases"))
q = Path("Q:\\")
pw = settings.pwsh_executable()
t("pwsh date", lambda: r(pw, "-NoProfile", "-Command", "Get-Date; Get-PSDrive | Out-String"))
t("pwsh Q", lambda: r(q / "tools/pwsh/pwsh.exe", "-NoProfile", "-Command", "Get-Date; $PSHOME; Get-PSDrive | Out-String; $pwd", cwd="Q:\\"))
from docutracex.parsers import boxps
class S:
    def pwsh_executable(self): return q / "tools/pwsh/pwsh.exe"
    def boxps_script(self): return q / "tools/boxps" / settings.boxps_script().name
if sys.argv[2] == "drive":
    boxps.settings = S()
t("box-ps", lambda: {k: str(v)[-900:] for k, v in boxps.analyze("Invoke-WebRequest https://descargas.example/f.txt -OutFile f.txt").items()})
exe = rz.executable()
e = rz.env(exe)
t("rizin -H", lambda: r(exe, "-H", env=e))
plug = [p for p in exe.parent.parent.rglob("*.dll") if "plugin" in str(p).lower()]
t("plugins", lambda: [str(p.relative_to(exe.parent.parent)) for p in plug][:20])
def load(p):
    with os.add_dll_directory(str(exe.parent)):
        return ctypes.WinDLL(str(p))
for p in plug:
    if "ghidra" in p.name: t("load " + p.name, lambda: load(p))
for d in {str(p.parent) for p in plug}:
    t("RZ_LIB_PLUGINS " + d, lambda: r(exe, "-q", "-c", "e ghidra.sleighhome;Lc", "--", env={**e, "RZ_LIB_PLUGINS": d, "RZ_PLUGIN_PATH": d}))
    t("L " + d, lambda: r(exe, "-q", "-e", "dir.plugins=" + d, "-c", "L " + next(str(p).replace("\\", "/") for p in plug if "ghidra" in p.name) + ";Lc;e ghidra.sleighhome", "--", env=e))
'''


def main() -> None:
    from docutracex import isolation
    from docutracex import isolate_launch as L
    from docutracex.config import settings
    import io
    from docutracex.cases import create_case
    work = Path(tempfile.mkdtemp(prefix="dtx-probe-")).resolve()
    settings.cases_dir = work
    case = work / create_case(io.BytesIO(b"x"), "a.txt", cases_dir=work)["analysis_id"]
    py = str(settings.portable_python())

    def go(name, how, caps=()):
        print("=====", name, flush=True)
        run = isolation.Run([py, "-c", INSIDE, str(ROOT), how], case, {**os.environ})
        f = run.dir / "spec.json"
        spec = json.loads(f.read_text())
        spec["capabilities"] += list(caps)
        f.write_text(json.dumps(spec))
        r = subprocess.run(run.cmd, env=run.env, cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=900, encoding="utf-8")
        print(r.stdout, r.stderr[-1500:], "rc", r.returncode, flush=True)
        run.close()
    go("the roots' capabilities", "no", ["S-1-15-3-65536-1888954469-739942743-1668119174-2468466756-4239452838-1296943325-355587736-700089176",
                                   "S-1-15-3-65536-4045685566-1323397456-4055816110-285687253-194181-4019357623-1925838800-191844675",
                                   "S-1-15-3-65536-599108337-2355189375-1353122160-3480128286-3345335107-485756383-4087318168-230526575"])
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    print("DefineDosDevice", k.DefineDosDeviceW(ctypes.c_uint32(9), "Q:", "\\??\\" + str(ROOT)), ctypes.get_last_error(), os.path.exists("Q:\\VERSION"))
    try:
        go("a drive for the app", "drive")
    finally:
        print("removed", k.DefineDosDeviceW(ctypes.c_uint32(1 | 2 | 4 | 8), "Q:", "\\??\\" + str(ROOT)), os.path.exists("Q:\\"))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
