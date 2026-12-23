"""Temporary: what takes long inside the container."""
import json, os, subprocess, sys, tempfile, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

INSIDE = r'''
import sys, time, os
T0 = time.time()
print("python up", round(T0 - float(sys.argv[2]), 2), flush=True)
sys.path.insert(0, sys.argv[1])
import subprocess, tempfile, json
from pathlib import Path
import docutracex.analyze
print("import analyze", round(time.time() - T0, 2), flush=True)
def t(name, f):
    a = time.time()
    try: r = f()
    except Exception as e: r = f"{type(e).__name__}: {e}"
    print(f"{name}: {time.time() - a:.2f} s :: {str(r)[-700:]!r}", flush=True)
from docutracex.codeanalysis import rz, kuna
exe = rz.executable()
def r(*a, **k):
    p = subprocess.run([str(x) for x in a], capture_output=True, text=True, errors="replace", timeout=250, stdin=subprocess.DEVNULL, env=k.get("env"), cwd=k.get("cwd"))
    return p.returncode, p.stdout[-300:], p.stderr[-400:]
target = Path(sys.argv[3])
t("rizin -v", lambda: r(exe, "-v", env=rz.env(exe)))
t("rizin aflj", lambda: {k: str(v)[:200] for k, v in rz.run(target, [("a", "aa;afl")], 250, 3000).items()})
t("rizin pdg", lambda: {k: str(v)[:300] for k, v in rz.run(target, [("a", "aa;pdg @ entry0")], 250, 3000).items()})
kd = kuna._dir()
t("kuna dir", lambda: [str(p.relative_to(kd)) for p in list(kd.rglob("*"))[:25]])
e = dict(os.environ, XDG_CACHE_HOME=str(kd / "cache"), LOCALAPPDATA=str(kd / "cache"))
t("kuna --version", lambda: r(kuna.executable(), "--version", env=e, cwd=kd))
t("kuna help", lambda: r(kuna.executable(), "--help", env=e, cwd=kd))
t("kuna project, cache in tools", lambda: r(kuna.executable(), "decompile-project", target, "-o", tempfile.mkdtemp(), "--max-fn-seconds", "20", env=e, cwd=kd))
own = tempfile.mkdtemp()
e = dict(os.environ, XDG_CACHE_HOME=own, LOCALAPPDATA=own)
for i in (1, 2):
    t(f"kuna project, own cache {i}", lambda: r(kuna.executable(), "decompile-project", target, "-o", tempfile.mkdtemp(), "--max-fn-seconds", "20", env=e, cwd=own))
t("own cache", lambda: (sum(p.stat().st_size for p in Path(own).rglob("*") if p.is_file()), [str(p.relative_to(own)) for p in list(Path(own).rglob("*"))[:10]]))
from docutracex.config import settings
pw = settings.pwsh_executable()
t("pwsh", lambda: r(pw, "-NoProfile", "-Command", "Get-Date; 'x' > $null"))
t("cmd nul", lambda: r("cmd", "/c", "echo a > nul & echo b"))
from docutracex.netcheck import _shot
f = Path(tempfile.mkdtemp()) / "a.html"; f.write_text("<h1>hola</h1>")
t("shot", lambda: _shot("offline", str(f), f.with_suffix(".png")))
from docutracex.parsers import boxps
t("box-ps", lambda: {k: str(v)[:400] for k, v in boxps.analyze("Invoke-WebRequest https://descargas.example/f.txt -OutFile f.txt").items()})
from docutracex.parsers import authenticode
t("node", lambda: r(settings.tools_dir / "node" / "node.exe", "-e", "console.log(1)"))
from docutracex.parsers import javascript
t("js sandbox", lambda: javascript.sandbox("WScript.Echo(1)"))
t("signature", lambda: authenticode.verify(target))
t("end", lambda: 0)
'''


def main() -> None:
    from docutracex import isolation
    from docutracex.config import settings
    import io, zipfile
    from docutracex.cases import create_case
    work = Path(tempfile.mkdtemp(prefix="dtx-probe-")).resolve()
    settings.cases_dir = work
    z = zipfile.ZipFile(ROOT / "samples" / "samples.zip")
    n = next(x for x in z.namelist() if x.endswith("sample_cs_artifact_kit.exe"))
    case = work / create_case(io.BytesIO(z.read(n, pwd=b"infected")), "a.exe", cases_dir=work)["analysis_id"]
    target = next((case / "original").iterdir())
    for name in ("open_app_folders", "open_case", "seed", "_profile", "_config_copy", "_icacls"):
        def timed(*a, _f=getattr(isolation, name), _n=name, **k):
            t = time.time()
            try:
                return _f(*a, **k)
            finally:
                print(f"  {_n}: {time.time() - t:.2f} s {[str(x)[-40:] for x in a]}", flush=True)
        setattr(isolation, name, timed)
    py = str(settings.portable_python())
    for turn in ("normal", "isolated", "isolated again"):
        print("=====", turn, flush=True)
        t = time.time()
        env = {**os.environ}
        run = isolation.Run([py, "-c", INSIDE, str(ROOT), str(t), str(target)], case, env) if turn != "normal" else None
        print("prepared", round(time.time() - t, 2), flush=True)
        cmd = run.cmd if run else [py, "-c", INSIDE, str(ROOT), str(time.time()), str(target)]
        r = subprocess.run(cmd, env=run.env if run else env, cwd=ROOT, capture_output=True, text=True, errors="replace", timeout=1500, encoding="utf-8")
        print(r.stdout, r.stderr[-1500:], "rc", r.returncode, round(time.time() - t, 2), flush=True)
        t = time.time()
        if run:
            run.close()
        print("closed", round(time.time() - t, 2), flush=True)


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    main()
