"""Process memory dump of a dynamic run and the dumps reaching Nested.

The fixture is speakeasy 2.1.0's real result for samples/windows-pe/sample_dynamic_unpack.exe run with the memory
dump on: it VirtualAllocs an RWX region, XOR-decodes an inert blob (stub + fake config) into it and calls it."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms  # noqa: E402

from docutracex import analyze, mdreport  # noqa: E402
from docutracex.app import create_app  # noqa: E402
from docutracex.config import settings  # noqa: E402
from docutracex.dynamic import queue, trace  # noqa: E402
from docutracex.storage import CasePaths, read_json  # noqa: E402

RESULT = json.loads((Path(__file__).parent / "data" / "dynamic" / "speakeasy_unpack_exe.json").read_text())


def test_trace_with_memory_dump(tmp_path) -> None:
    r = dict(RESULT)
    mz = base64.b64decode(r.pop("memdump_zip_b64"))
    t = trace.build(r, tmp_path, b"", mz)
    regions = {x["origin"]: x for x in t["memdump"]["regions"]}
    assert set(regions) == {"image", "allocation", "stack"}
    assert regions["allocation"]["perms"] == "rwx" and regions["allocation"]["tag"].startswith("api.VirtualAlloc")
    assert b"DTXCFG|C2=factura-sync.example.net" in (tmp_path / "memdump" / regions["allocation"]["file"]).read_bytes()
    assert any(d["name"].startswith("dyncode_0x50000") for d in t["dumps"])
    assert any("code generated at run time" in h["text"] for h in t["highlights"])
    (dom,) = [i for i in t["iocs"] if i["value"] == "factura-sync.example.net"]
    assert dom["occurrences"][0]["location"] == "seen in emulation (process memory dump)"
    assert not any("speakeasy" in s for s in t["strings"]["ansi"] + t["strings"]["unicode"])
    assert t["summary"]["memdump_regions"] == 3


def test_emulator_strings_filter() -> None:
    assert trace._emulator_string("username=speakeasy_user") and trace._emulator_string("PATH=C:\\Windows")
    assert not trace._emulator_string("DTXCFG|C2=factura-sync.example.net:8443")
    assert not trace._emulator_string("key=Factura2026-0187")


@pytest.fixture()
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    c = TestClient(create_app())
    m = c.post("/api/cases", files={"file": ("factura.exe", _ms().dynamic_unpack_exe())}).json()
    for _ in range(600):
        t = {x["id"]: x for x in c.get("/api/tasks").json()["tasks"]}[m["task"]["id"]]
        if t["state"] in ("completed", "failed"):
            break
        __import__("time").sleep(0.1)
    out = {"state": "done", "kind": "pe", "distro": "dtx-run-x", "image": {"sha256": "cd" * 32}, "error": "",
           "stderr": "", "log": [], "warnings": [], "result": dict(RESULT)}
    queue.save(CasePaths(m["analysis_id"]), "task-0042", m["original"]["stored_path"], out)
    return c, m["analysis_id"]


def test_dumps_and_regions_become_nested_children(case) -> None:
    c, aid = case
    paths = CasePaths(aid)
    items = queue.nested_items(paths)
    names = sorted(i["filename"] for i in items)
    assert any(n.startswith("task-0042_dyncode_0x50000") for n in names)
    assert any(n.endswith("_allocation.bin") for n in names) and not any("stack" in n for n in names)
    assert all(i["source"] == "dynamic" and "image cdcdcdcdcdcd" in i["origin"] for i in items)
    (run,) = queue.listing(aid)
    assert run["memdump_zip"] == "memdump.zip" and (paths.root / "dynamic" / "task-0042" / "memdump.zip").is_file()
    analyze.run_analysis(paths.root)                         # what the re-analysis after the run does
    tree = read_json(paths.subresult("nested"))["tree"]
    dyn = [n for n in tree if n.get("source") == "dynamic"]
    assert len(dyn) == len(items) and all("run task-0042" in n["decrypted_from"] for n in dyn)
    comp = c.get(f"/api/cases/{aid}/components").json()
    vals = {i["value"] for i in (comp.get("iocs") or {}).get("iocs") or []}
    assert "factura-sync.example.net" in vals
    md = mdreport.full(aid)
    assert "plus dynamic runs" in md and "### Process memory dump (3 regions" in md and "speakeasy_user" not in md
    analyze.run_analysis(paths.root)                         # a second re-analysis does not duplicate them
    assert len([n for n in read_json(paths.subresult("nested"))["tree"] if n.get("source") == "dynamic"]) == len(items)
