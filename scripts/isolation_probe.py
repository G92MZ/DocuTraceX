"""Temporary: what the programs need of the folders above theirs."""
import os, subprocess, sys, tempfile, time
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
    print(f"{name}: {time.time() - a:.2f} s :: {str(r)[-900:]!r}", flush=True)
from docutracex.codeanalysis import rz, kuna
from docutracex.config import settings
def r(*a, **k):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, errors="replace", timeout=60, stdin=subprocess.DEVNULL, env=k.get("env"), cwd=k.get("cwd"))
    return p.returncode, p.stdout[-400:], p.stderr[-600:]
target = Path(sys.argv[2])
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = ctypes.c_void_p
k.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
k.GetFinalPathNameByHandleW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
def final(p):
    out = {}
    h = k.CreateFileW(str(p), 0, 7, None, 3, 0x02000000, None)
    if h in (None, ctypes.c_void_p(-1).value): return "open", ctypes.get_last_error()
    for n, f in (("dos", 0), ("guid", 1), ("nt", 2), ("none", 4), ("dos-opened", 8), ("nt-opened", 10), ("none-opened", 12)):
        b = ctypes.create_unicode_buffer(1000)
        g = k.GetFinalPathNameByHandleW(h, b, 999, f)
        out[n] = b.value if g else ctypes.get_last_error()
    return out
t("final target", lambda: final(target))
t("final tool", lambda: final(kuna.executable()))
def up(p):
    out = []
    for q in [p, *p.parents]:
        try: os.lstat(q); s = "ok"
        except OSError as e: s = f"{e.winerror}"
        out.append((str(q), s))
    return out
t("lstat target", lambda: up(target))
t("lstat tools", lambda: up(settings.tools_dir))
t("lstat system", lambda: [up(Path(x)) for x in (r"C:\Users\Public", r"C:\Windows\System32", r"C:\ProgramData")])
exe = rz.executable()
t("rizin plugins", lambda: r(exe, "-q", "-c", "e ghidra.sleighhome;Lc", "--", env=rz.env(exe)))
own = tempfile.mkdtemp()
e = dict(os.environ, XDG_CACHE_HOME=own, LOCALAPPDATA=own)
t("kuna", lambda: r(kuna.executable(), "decompile-project", target, "-o", tempfile.mkdtemp(), env=e, cwd=own))
pw = settings.pwsh_executable()
t("pwsh date", lambda: r(pw, "-NoProfile", "-Command", "Get-Date"))
t("pwsh import", lambda: r(pw, "-NoProfile", "-Command", "$PSHOME; $env:PSModulePath; $e=$null; try { Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Utility/Microsoft.PowerShell.Utility.psd1') -ErrorAction Stop } catch { $_.Exception.ToString() }"))
t("pwsh drives", lambda: r(pw, "-NoProfile", "-Command", "[System.IO.DriveInfo]::GetDrives() | % { $_.Name + $_.IsReady }; $ExecutionContext.SessionState.Drive.GetAll() | % { $_.Name + ' ' + $_.Root }; [IO.File]::Exists($PSHOME + '/pwsh.dll')"))
t("pwsh workaround", lambda: r(pw, "-NoProfile", "-Command", "New-PSDrive"))
from docutracex.netcheck import _shot
f = Path(tempfile.mkdtemp()) / "a.html"; f.write_text("<h1>hola</h1>")
t("shot", lambda: _shot("offline", f.as_uri(), f.with_suffix(".png")))
node = settings.tools_dir / "node" / "node.exe"
js = Path(own) / "a.js"; js.write_text("console.log(require('fs').realpathSync.native ? 1 : 0)")
t("node", lambda: r(node, js))
t("box-js", lambda: r(node, next((settings.tools_dir / "boxjs").rglob("box-js/run.js")), "--help"))
from docutracex.parsers import javascript, boxps
t("js sandbox", lambda: javascript.sandbox("WScript.Echo(1)"))
t("box-ps", lambda: {k: str(v)[-700:] for k, v in boxps.analyze("Invoke-WebRequest https://descargas.example/f.txt -OutFile f.txt").items()})
'''


def main() -> None:
    from docutracex import isolation
    from docutracex import isolate_launch as L
    from docutracex.config import settings
    import io, zipfile
    from docutracex.cases import create_case
    work = Path(tempfile.mkdtemp(prefix="dtx-probe-")).resolve()
    settings.cases_dir = work
    z = zipfile.ZipFile(ROOT / "samples" / "samples.zip")
    n = next(x for x in z.namelist() if x.endswith("sample_cs_artifact_kit.exe"))
    case = work / create_case(io.BytesIO(z.read(n, pwd=b"infected")), "a.exe", cases_dir=work)["analysis_id"]
    target = next((case / "original").iterdir())
    for p in ("C:\\", "C:\\Users", "C:\\Users\\runneradmin", "D:\\", "C:\\Windows"):
        print(subprocess.run(["icacls", p], capture_output=True, text=True).stdout)
    py = str(settings.portable_python())
    cap = L.capability_sid(isolation.APP_READ)

    def go(name):
        print("=====", name, flush=True)
        run = isolation.Run([py, "-c", INSIDE, str(ROOT), str(target)], case, {**os.environ})
        r = subprocess.run(run.cmd, env=run.env, cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=900, encoding="utf-8")
        print(r.stdout, r.stderr[-1500:], "rc", r.returncode, flush=True)
        run.close()
    s1 = isolation._signature(); isolation.open_app_folders(); print("signature stable:", s1 == isolation._signature(), flush=True)
    go("as it is")
    own = [p for q in (case, settings.tools_dir, Path(tempfile.gettempdir()).resolve()) for p in q.parents if p.parent != p and str(p).lower() != "c:\\users"]
    for p in dict.fromkeys(own):
        print(p, subprocess.run(["icacls", str(p), "/grant", f"*{cap}:(RA,X,S)", "/Q"], capture_output=True, text=True).returncode)
    go("attributes of the folders above, but the drives and C:\\Users")
    for p in ("C:\\", "C:\\Users", "D:\\"):
        print(p, subprocess.run(["icacls", p, "/grant", f"*{cap}:(RA,X,S)", "/Q"], capture_output=True, text=True).returncode)
    go("attributes of all of them")
    for p in dict.fromkeys([*own, Path("C:\\"), Path("C:\\Users"), Path("D:\\")]):
        print(p, subprocess.run(["icacls", str(p), "/grant", f"*{cap}:(RX)", "/Q"], capture_output=True, text=True).returncode)
    go("read all of them")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
