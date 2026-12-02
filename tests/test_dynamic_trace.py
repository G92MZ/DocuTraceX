"""Results of a dynamic run: the trace, dumps, IOCs seen in emulation, the report and the AI tool.

The fixture is speakeasy 2.1.0's real report of samples/windows-pe/sample_dynamic_inert.exe (trimmed to the
run, its events and the data they reference)."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms

from docutracex import ai_tools, mdreport, report
from docutracex.app import create_app
from docutracex.config import settings
from docutracex.dynamic import queue, trace
from docutracex.storage import CasePaths

RESULT = json.loads((Path(__file__).parent / "data" / "dynamic" / "speakeasy_inert_exe.json").read_text())


def test_trace_of_the_inert_pe(tmp_path) -> None:
    t = trace.build(RESULT, tmp_path)
    assert [c["api"] for c in t["calls"]][:3] == ["kernel32.CreateFileA", "kernel32.WriteFile", "kernel32.CloseHandle"]
    assert t["summary"]["calls"] == 10 and t["categories"]["registry"] >= 3
    hl = {h["cat"] for h in t["highlights"]}
    assert {"file", "persistence", "anti-analysis", "loading"} <= hl
    (rv,) = [r for r in t["registry"] if r["op"] == "reg_write_value"]
    assert rv["value_name"] == "FacturaSync" and rv["data"] == "C:\\Users\\Public\\factura-sync.exe"
    assert t["resolved"] == ["WinExec"]
    (fw,) = [f for f in t["files"] if f["op"] == "file_write"]
    assert fw["sample"].startswith("Factura 2026-0187")
    (dump,) = t["dumps"]
    assert dump["name"] == "factura-2026-0187.txt" and (tmp_path / "dumps" / dump["name"]).read_bytes().startswith(b"Factura")
    iocs = {(i["type"], i["value"]) for i in t["iocs"]}
    assert ("url", "http://factura-sync.example.net/pago.php") in iocs and all(i["seen_in_emulation"] for i in t["iocs"])
    assert not any("speakeasy_user" in v or v.endswith("inert.exe") for _t, v in iocs)   # the emulator's own environment
    assert not any(t_ == "hash_like" for t_, _v in iocs)


def test_categories_of_api_names() -> None:
    assert trace.category("kernel32.WriteProcessMemory") == "injection"
    assert trace.category("ws2_32.connect") == "network" and trace.category("wininet.InternetOpenUrlA") == "network"
    assert trace.category("advapi32.RegSetValueExW") == "registry" and trace.category("kernel32.IsDebuggerPresent") == "anti-analysis"
    assert trace.category("kernel32.ExitProcess") == "other"


@pytest.fixture()
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    c = TestClient(create_app())
    m = c.post("/api/cases", files={"file": ("factura.exe", _ms().dynamic_inert_exe())}).json()
    out = {"state": "done", "kind": "pe", "distro": "dtx-run-x", "image": {"sha256": "ab" * 32}, "error": "",
           "stderr": "", "log": [], "result": dict(RESULT, dropped_zip_b64=base64.b64encode(b"").decode())}
    queue.save(CasePaths(m["analysis_id"]), "task-0001", m["original"]["stored_path"], out)
    return c, m["analysis_id"]


def test_results_reach_iocs_report_ai_and_api(case) -> None:
    c, aid = case
    (run,) = queue.listing(aid)
    assert run["summary"]["calls"] == 10 and run["state"] == "done"
    doc = queue.with_dynamic_iocs(CasePaths(aid), {"iocs": []})
    url = next(i for i in doc["iocs"] if i["value"] == "http://factura-sync.example.net/pago.php")
    assert url["seen_in_emulation"] and url["occurrences"][0]["location"] == "seen in emulation (run task-0001)"
    md = mdreport.full(aid)
    assert "# Dynamic analysis — WSL emulation (1 runs)" in md and "FacturaSync" in md and "seen in emulation" in md
    html = report.build_report_html(aid, all_iocs=True)
    assert "Dynamic analysis — WSL emulation" in html and "nothing ran on the analysis machine itself" in html
    d = ai_tools.get_dynamic(aid, "task-0001", category="registry")
    assert {x["api"] for x in d["calls"]} == {"advapi32.RegCreateKeyA", "advapi32.RegSetValueExA", "advapi32.RegCloseKey"}
    assert "get_dynamic" in ai_tools.TOOLS and any(s["function"]["name"] == "get_dynamic" for s in ai_tools.SCHEMAS)
    t = c.get(f"/api/dynamic/runs/{aid}/task-0001/trace").json()
    assert t["resolved"] == ["WinExec"]
    f = c.get(f"/api/cases/{aid}/file", params={"path": "dynamic/task-0001/dumps/factura-2026-0187.txt"})
    assert f.status_code == 200 and f.content.startswith(b"Factura 2026-0187")


def test_inert_sample_imports() -> None:
    import pefile
    pe = pefile.PE(data=_ms().dynamic_inert_exe())
    imp = {e.dll.decode(): [i.name.decode() for i in e.imports] for e in pe.DIRECTORY_ENTRY_IMPORT}
    assert "RegSetValueExA" in imp["advapi32.dll"] and "GetProcAddress" in imp["kernel32.dll"]
    assert "WinExec" not in imp["kernel32.dll"]                       # only resolved, never imported nor called
