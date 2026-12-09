"""Extended mode for scripts that bring their own interpreter: winmock runs Lua (LuaJIT via lupa) and Python with
their calls into Windows answered by one model; code they would run and bytes they write into other processes
become dumps, nothing native runs."""
from __future__ import annotations

import base64
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_runs import Wsl
from test_dynamic_scripts import env  # noqa: F401 - the fixture

from docutracex.dynamic import hardening, runs, trace

ROOT = Path(__file__).resolve().parent.parent


def _sample(name: str) -> bytes:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        return z.read(name, pwd=b"infected")


@pytest.fixture()
def wm(env, monkeypatch):  # noqa: F811 - pytest fixture imported above
    m = env / "images" / "dtx-sandbox-1.json"
    info = json.loads(m.read_text())
    info["tools"]["winmock"] = "2.8"
    m.write_text(json.dumps(info))
    monkeypatch.setitem(runs.PYTHON, "lua", sys.executable)
    monkeypatch.setitem(runs.PYTHON, "py", sys.executable)
    return env


def _run(env, data: bytes, name: str, **kw):  # noqa: F811 - the fixture's folder
    w = Wsl()
    r = runs.execute(data, name, run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe", **kw)
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    zipped = base64.b64decode(r["result"].get("dropped_zip_b64") or "")
    return r, trace.build(r["result"], env / "t", zipped)


def test_kinds() -> None:
    assert runs.kind_of(b"local x = 1", "visor.lua") == "lua" and runs.kind_of(b"import os", "x.py") == "py"


def test_lua_hollowing_loader(wm) -> None:
    pytest.importorskip("lupa")
    r, t = _run(wm, _sample("other-scripts/sample_lua_ffi_hollow.lua"), "visor.lua")
    assert r["result"]["tool"] == "winmock" and any("winmock" in w for w in r["warnings"])
    apis = [c["api"] for c in t["calls"]]
    for a in ("c.GetConsoleWindow", "c.ShowWindow", "ffi.copy", "kernel32.CreateProcessW", "kernel32.VirtualAllocEx",
              "kernel32.WriteProcessMemory", "kernel32.ResumeThread"):
        assert a in apis, (a, apis)
    assert t["processes"][0]["command_line"].endswith("RegAsm.exe")
    pe = next(d for d in t["dumps"] if d["pe"])
    assert b"inert DocuTraceX hollowing payload" in (wm / "t" / "dumps" / pe["name"]).read_bytes()
    assert any("into another process (RegAsm.exe)" in h["text"] for h in t["highlights"])


def test_python_ctypes_loader(wm) -> None:
    _r, t = _run(wm, _sample("python/sample_py_ctypes_loader.py"), "sync.py")
    calls = {c["api"]: c for c in t["calls"]}
    assert calls["kernel32.CreateThread"]["note"] == "would run 4 bytes of code"
    assert calls["kernel32.WriteProcessMemory"]["args"][0] == "RegAsm.exe"
    srcs = {d["source"] for d in t["dumps"]}
    assert "code the script runs through kernel32.CreateThread" in srcs
    assert "bytes written into RegAsm.exe (WriteProcessMemory)" in srcs


def test_scripts_cannot_reach_the_system(tmp_path) -> None:
    """subprocess / os.system / sockets / files and Lua's os.execute / io.popen are recorded, not done."""
    import subprocess
    pytest.importorskip("lupa")
    wmpy = runs.WINMOCK
    (tmp_path / "o1").mkdir()
    (tmp_path / "s.py").write_text("import os, subprocess, socket\nos.system('calc.exe')\n"
                                   "try:\n    subprocess.run(['cmd', '/c', 'echo'])\nexcept PermissionError:\n    pass\n"
                                   "open(r'C:\\\\Users\\\\Public\\\\a.txt', 'w').write('factura')\n"
                                   "try:\n    socket.socket().connect(('192.0.2.1', 443))\nexcept OSError:\n    pass\n")
    subprocess.run([sys.executable, "-I", str(wmpy), "py", str(tmp_path / "s.py"), str(tmp_path / "o1")], check=True,
                   capture_output=True)
    ev = json.loads((tmp_path / "o1" / "events.json").read_text())["events"]
    ops = [(e["api"], e.get("op")) for e in ev]
    assert ("os.system", "process_create") in ops and ("subprocess", "process_create") in ops
    assert ("open/write", "file_write") in ops and ("socket.connect", "connect") in ops
    assert not Path(r"C:\Users\Public\a.txt").exists()
    (tmp_path / "o2").mkdir()
    (tmp_path / "s.lua").write_text("os.execute('calc.exe')\nlocal f = io.popen('whoami')\n"
                                    "local h = io.open('C:/x.vbs', 'w') h:write('WScript.Echo 1') h:close()\n")
    subprocess.run([sys.executable, "-I", str(wmpy), "lua", str(tmp_path / "s.lua"), str(tmp_path / "o2")], check=True,
                   capture_output=True)
    ev = json.loads((tmp_path / "o2" / "events.json").read_text())
    assert [e["api"] for e in ev["events"]][:3] == ["os.execute", "io.popen", "io.open"]
    assert ev["files"][0]["origin"] == "file written by the script: C:/x.vbs"


def test_checks_report_winmock() -> None:
    from test_dynamic_hardening import HARDENED
    c = {x["id"]: x for x in hardening.judge(HARDENED + "\n@@xtools\nlupa 2.8\n")}
    assert c["tool:winmock"]["ok"] and c["tool:winmock"]["detail"] == "2.8"
