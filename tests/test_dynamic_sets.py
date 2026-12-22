"""An EXE run together with its DLLs / data files (side-loading): payload, runner, upload as a set."""

from __future__ import annotations

import io
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import binkit as bk
from test_dynamic_queue import _fake

from docutracex.app import create_app
from docutracex.config import settings
from docutracex.dynamic import queue, runs, trace
from docutracex.tasks import manager

OK = b"\xb8\x01\x00\x00\x00\xc2\x0c\x00"                     # DllMain: return TRUE
EXE = bk.pe(gui=False, imports={"version.dll": ["GetFileVersionInfoW"], "kernel32.dll": ["ExitProcess"]})
DLL = bk.pe(dll=True, gui=False, exports=["GetFileVersionInfoW"], code=OK, reloc=True)

PROBE = r'''
import sys
src = open(sys.argv[1]).read()
D = sys.stdin.buffer.read()
n = int.from_bytes(D[:4], "big")
code = D[4:4 + n].decode()
g = {"D": D[4 + n:]}
exec(compile(code[:code.index("T0 = ")], "inside", "exec"), g)
print(len(g["SAMPLE"]), [(a, len(b)) for a, b in g["COMPANIONS"]])
'''


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_payload_carries_the_set() -> None:
    cfg = {"kind": "pe", "name": "app.exe", "timeout": 60, "max_api_calls": 10}
    data = runs.payload(EXE, cfg, [("version.dll", DLL), ("factura.dat", b"DTXDATA")])
    p = subprocess.run([sys.executable, "-c", PROBE, str(runs.INSIDE)], input=data, capture_output=True, check=False)
    assert p.stdout.decode().strip() == f"{len(EXE)} [('version.dll', {len(DLL)}), ('factura.dat', 7)]", p.stderr


def test_write_set_finds_the_dlls(tmp_path) -> None:
    src = runs.INSIDE.read_text()
    block = src[src.index("import re as _re"):src.index("# ---- exports plan (end)")] + \
        src[src.index("# ---- set of files (begin)"):src.index("# ---- set of files (end)")]
    g: dict = {}
    exec(compile(block, "inside-set", "exec"), g)  # noqa: S102  (the runner's own block, as shipped)
    main, dlls = g["write_set"]("app.exe", EXE, [("Version.DLL", DLL), ("../factura.dat", b"x")], str(tmp_path))
    assert Path(main).read_bytes() == EXE and set(dlls) == {"version.dll"[:-4]} and (tmp_path / "_factura.dat").exists()


def test_trace_marks_loaded_companions(tmp_path) -> None:
    t = trace.build({"tool": "speakeasy", "companions": [{"name": "version.dll", "size": 9}, {"name": "factura.dat", "size": 7}],
                     "report": {"runs": [{"type": "dependency_dll_entry", "name": "version", "events": []}]}}, tmp_path)
    assert [c["loaded"] for c in t["companions"]] == [True, False]
    assert any("version.dll loaded from the sample's own folder" in h["text"] for h in t["highlights"])


def test_trace_marks_companions_the_sample_read(tmp_path) -> None:
    own = "C:\\Users\\Public\\Downloads\\"
    ev = [{"event": "file_read", "path": own + "factura.cfg", "size": 75, "pos": {}},
          {"event": "file_read", "path": "C:\\Windows\\other.dat", "size": 3, "pos": {}}]
    t = trace.build({"tool": "speakeasy", "companions": [{"name": "factura.cfg", "size": 75}, {"name": "other.dat", "size": 3}],
                     "report": {"processes": [{"pid": 1, "path": own + "app.exe"}],
                                "runs": [{"type": "module_entry", "events": ev}]}}, tmp_path)
    assert [c["read"] for c in t["companions"]] == [True, False]        # the other one is not in its folder
    assert [h["text"] for h in t["highlights"]] == ["factura.cfg read by the sample from its own folder (75 bytes)"]


@pytest.mark.parametrize(("api", "cat"), [
    ("msvcrt.fopen", "file"), ("msvcrt._wfopen", "file"), ("ucrtbase.fread", "file"), ("msvcr100._unlink", "file"),
    ("msvcrt.system", "process"), ("msvcrt._wsystem", "process"), ("msvcrt._sleep", "anti-analysis"),
    ("msvcrt._register_onexit_function", "other"), ("msvcrt.memcpy", "other"),
    ("kernel32.ReadFile", "file"), ("advapi32.RegOpenKeyExW", "registry")])
def test_c_runtime_calls_have_their_category(api: str, cat: str) -> None:
    assert trace.category(api) == cat


def test_box_ps_line_and_values_are_not_one_command(tmp_path) -> None:
    exe = "/C_DRIVE/Users/victim/AppData/Local/Temp/factura_update.exe"
    acts = [{"Behaviors": ["network"], "Actor": "Invoke-WebRequest", "BehaviorProps": {"uri": "https://factura-sync.example.net/pago.php"},
             "Line": "try { Invoke-WebRequest -Uri $u -UseBasicParsing | Out-Null } catch { }"},
            {"Behaviors": ["file_exec"], "SubBehaviors": ["start_process"], "Actor": "Start-Process", "BehaviorProps": {"files": [exe]},
             "Parameters": {"FilePath": exe, "ArgumentList": ["FACTURA20260187"]},
             "Line": "Start-Process -FilePath $p -ArgumentList 'FACTURA20260187'"}]
    t = trace.build({"tool": "box-ps", "report": {"Actions": acts}}, tmp_path)
    got = {(i["type"], i["value"]) for i in t["iocs"]}
    assert ("url", "https://factura-sync.example.net/pago.php") in got and not [v for k, v in got if k == "command"]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    c = TestClient(create_app())
    c.put("/api/dynamic/enabled", json={"on": True})
    return c


def _zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, b in files.items():
            z.writestr(n, b)
    return buf.getvalue()


def test_upload_a_set_runs_the_exe_with_its_files(client, monkeypatch) -> None:
    seen = {}

    def execute(data, name, *, timeout, arch, cancel, on_progress, companions=None, **kw):
        seen.update(name=name, companions=[(n, len(b)) for n, b in companions or []])
        return _fake()(data, name, timeout=timeout, arch=arch, cancel=cancel, on_progress=on_progress)
    real = queue.start
    monkeypatch.setattr(queue, "start", lambda *a, **k: real(*a, **{**k, "execute": execute}))
    r = client.post("/api/dynamic/upload", data={"together": "true", "unwrap": "true", "static": "false"},
                    files={"file": ("set.zip", _zip({"factura_viewer.exe": EXE, "version.dll": DLL, "factura.dat": b"DTX"}))})
    assert r.status_code == 200, r.text
    (case,) = r.json()["cases"]
    assert case["original"]["filename"] == "factura_viewer.exe"
    assert sorted(case["unwrapped_from"]["companions"]) == ["factura.dat", "version.dll"]
    for _ in range(200):
        if manager.get(case["task"]["id"])["state"] == "completed":
            break
        time.sleep(0.05)
    assert seen["name"] == "factura_viewer.exe" and sorted(seen["companions"]) == [("factura.dat", 3), ("version.dll", len(DLL))]
    (run,) = client.get(f"/api/dynamic/runs/{case['analysis_id']}").json()["runs"]
    assert (settings.cases_dir / case["analysis_id"] / "companions" / "version.dll").read_bytes() == DLL
    assert run["state"] == "done"


def test_set_needs_a_main_when_ambiguous(client) -> None:
    r = client.post("/api/dynamic/upload", data={"together": "true", "unwrap": "true", "static": "false"},
                    files={"file": ("set.zip", _zip({"a.exe": EXE, "b.exe": EXE + b"x", "version.dll": DLL}))})
    assert r.status_code == 400 and "a.exe" in r.json()["detail"] and "main" in r.json()["detail"]
    r = client.post("/api/dynamic/upload", data={"together": "true", "unwrap": "true", "static": "false", "main": "b.exe"},
                    files={"file": ("set.zip", _zip({"a.exe": EXE, "b.exe": EXE + b"x", "version.dll": DLL}))})
    assert r.status_code == 200 and r.json()["cases"][0]["original"]["filename"] == "b.exe"


def test_case_files_with_traversal_refused(client) -> None:
    r = client.post("/api/cases", files={"file": ("factura.exe", EXE)}).json()
    bad = client.post("/api/dynamic/runs", json={"analysis_id": r["analysis_id"], "with_files": ["../../x"]})
    assert bad.status_code == 400
