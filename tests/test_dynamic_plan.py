"""The Dynamic tab proposes the run the way a dropper script does it: the program it launches, the files it
wrote next to it under the names it gave them, and the command line."""

from __future__ import annotations

import io
import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import binkit as bk
from test_dynamic_queue import _fake
from test_js_techniques import _ms

from docutracex import analyze, cases
from docutracex.app import create_app
from docutracex.config import settings
from docutracex.dynamic import plan, queue
from docutracex.storage import CasePaths, write_json
from docutracex.tasks import manager

EXE = bk.pe(gui=False, imports={"kernel32.dll": ["ExitProcess"]})
DLL = bk.pe(dll=True, gui=False, exports=["Start"], code=b"\xb8\x01\x00\x00\x00\xc2\x0c\x00", reloc=True)


def _case(tmp_path, monkeypatch, files: dict[str, bytes], log: list[dict]) -> CasePaths:
    """A case whose script 'wrote' ``files`` (Nested children) and logged ``log`` in its sandbox."""
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(b"// factura 2026-0187\r\n"), "factura_2026_0187.js")
    paths = CasePaths(m["analysis_id"])
    st = paths.root / "extracted" / "stages"
    st.mkdir(parents=True, exist_ok=True)
    tree = []
    for i, (name, data) in enumerate(files.items()):
        fn = f"0f0f0f{i:02d}_{name}"
        (st / fn).write_bytes(data)
        tree.append({"filename": fn, "stored_path": f"extracted/stages/{fn}", "source": "decrypted",
                     "decrypted_from": f"JavaScript file:x.js: wrote C:\\Users\\user\\AppData\\Local\\Temp\\{name}"
                                       + (" → EXE" if data[:2] == b"MZ" else "")})
    write_json(paths.subresult("nested"), {"tree": tree})
    write_json(paths.subresult("javascript"), {"scripts": [{"sandbox": {"log": log}}]})
    return paths


def _run(cmd):
    return [{"kind": "call", "name": "WScript.Shell.Run", "args": [cmd, "0", "False"]}]


def test_the_launched_program_with_its_arguments(tmp_path, monkeypatch) -> None:
    paths = _case(tmp_path, monkeypatch, {"tool.exe": EXE, "helper.dll": DLL, "FACTURA20260187": b"-- script"},
                  _run('"C:\\Users\\user\\AppData\\Local\\Temp\\tool.exe" "C:\\Users\\user\\AppData\\Local\\Temp\\FACTURA20260187" /q'))
    p = plan.propose(paths)
    assert p["main"].endswith("_tool.exe") and len(p["with"]) == 2
    assert p["arguments"] == "FACTURA20260187 /q" and not p["export"] and "launches it" in p["why"]
    assert sorted(p["names"].values()) == ["FACTURA20260187", "helper.dll", "tool.exe"]


def test_rundll32_and_regsvr32_run_the_dll(tmp_path, monkeypatch) -> None:
    paths = _case(tmp_path, monkeypatch, {"helper.dll": DLL},
                  _run('cmd /c start "" rundll32.exe C:\\Users\\user\\AppData\\Local\\Temp\\helper.dll,Start 42'))
    p = plan.propose(paths)
    assert p["main"].endswith("_helper.dll") and p["export"] == "Start" and p["arguments"] == "42"
    write_json(paths.subresult("javascript"), {"scripts": [{"sandbox": {"log": _run("regsvr32 /s helper.dll")}}]})
    assert plan.propose(paths)["export"] == "DllRegisterServer"


def test_without_a_launch_the_only_program(tmp_path, monkeypatch) -> None:
    paths = _case(tmp_path, monkeypatch, {"tool.exe": EXE, "data.bin": b"x" * 10}, [])
    p = plan.propose(paths)
    assert p["main"].endswith("_tool.exe") and p["arguments"] == "" and "not seen" in p["why"]
    none = _case(tmp_path / "b", monkeypatch, {"notes.txt": b"hola"}, [])
    assert plan.propose(none) is None


def test_launcher_sample_end_to_end(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(_ms().js_drop_launcher_js()), "factura_2026_0187_launcher.js")
    paths = CasePaths(m["analysis_id"])
    analyze.run_analysis(paths.root)
    p = plan.propose(paths)
    assert p and p["names"][p["main"]] == "factura_runner.exe" and p["arguments"] == "FACTURA20260187"
    assert sorted(p["names"].values()) == ["FACTURA20260187", "factlib.dll", "factura_runner.exe"]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    c = TestClient(create_app())
    c.put("/api/dynamic/enabled", json={"on": True})
    return c


def test_the_run_uses_the_names_of_the_plan(client, tmp_path, monkeypatch) -> None:
    paths = _case(tmp_path / "cases", monkeypatch, {"tool.exe": EXE, "helper.dll": DLL},
                  _run("tool.exe helper.dll"))
    aid = paths.root.name
    p = client.get(f"/api/dynamic/plan/{aid}").json()["plan"]
    assert p["arguments"] == "helper.dll"
    seen = {}

    def execute(data, name, *, timeout, arch, cancel, on_progress, companions=None, **kw):
        seen.update(name=name, companions=[n for n, _b in companions or []], arguments=kw.get("arguments"))
        return _fake()(data, name, timeout=timeout, arch=arch, cancel=cancel, on_progress=on_progress)
    real = queue.start
    monkeypatch.setattr(queue, "start", lambda *a, **k: real(*a, **{**k, "execute": execute}))
    r = client.post("/api/dynamic/runs", json={"analysis_id": aid, "path": p["main"], "with_files": p["with"],
                                                "arguments": p["arguments"], "names": p["names"]})
    assert r.status_code == 200, r.text
    for _ in range(200):
        if manager.get(r.json()["task"]["id"])["state"] == "completed":
            break
        time.sleep(0.05)
    assert seen == {"name": "tool.exe", "companions": ["helper.dll"], "arguments": "helper.dll"}
    assert client.get("/api/dynamic/plan/nope").status_code == 404
    assert json.dumps(p)                                       # plain JSON for the UI
