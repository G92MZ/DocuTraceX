"""Everything a case keeps can be read by some MCP tool.

``test_nothing_kept_is_out_of_reach`` walks the case folder as the analyses leave it and looks for every
string in what the tools answer: a new kind of result with no tool for it fails here. Give it a way out in
``ai_tools`` (and ``mcp_server``), or add it to ``INTERNAL`` with the reason."""

from __future__ import annotations

import asyncio
import base64
import inspect
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_js_techniques import _ms

from docutracex import ai_tools, analyze, cases
from docutracex.config import settings
from docutracex.dynamic import queue
from docutracex.storage import CasePaths

TRACE = json.loads((Path(__file__).parent / "data" / "dynamic" / "speakeasy_inert_exe.json").read_text())

# The app's own bookkeeping: nothing an analyst would ask about.
INTERNAL = {
    "case.json": "the manifest: case_summary gives what matters",
    "engines.json": "which engines are pending",
    "hex_extracts.json": "selections to extract again; the files are in extracted/hex",
}


def _case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, data: bytes, name: str) -> tuple[str, Path]:
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    m = cases.create_case(io.BytesIO(data), name, cases_dir=settings.cases_dir)
    root = settings.cases_dir / m["analysis_id"]
    analyze.analyze_case(root)
    return m["analysis_id"], root


def _run(cid: str, run_id: str = "task-0001", **extra: Any) -> dict[str, Any]:
    """A dynamic run (a real report of an inert program) saved in the case; returns its trace."""
    paths = CasePaths(cid)
    rel = json.loads(paths.manifest.read_text(encoding="utf-8"))["original"]["stored_path"]
    queue.save(paths, run_id, rel, {"state": "done", "kind": "pe", "distro": "x", "image": {"sha256": "ab" * 32}, "error": "",
                                    "stderr": "", "log": [], "result": dict(TRACE, dropped_zip_b64=base64.b64encode(b"").decode())})
    f = paths.root / "dynamic" / run_id / "trace.json"
    tr = {**json.loads(f.read_text(encoding="utf-8")), **extra}
    f.write_text(json.dumps(tr), encoding="utf-8")
    return tr


def _pages(name: str, *a: Any, **kw: Any) -> list[dict[str, Any]]:
    fn, out, off = ai_tools.TOOLS[name], [], 0
    with ai_tools.paged():
        while off is not None:
            r = fn(*a, **kw, **({"offset": off} if "offset" in inspect.signature(fn).parameters else {}))
            assert "error" not in r, (name, a, kw, r["error"])
            out.append(r)
            off = r.get("next_offset")
            assert len(out) < 2000
    return out


def _strings(o: Any) -> list[str]:
    if isinstance(o, dict):
        return [s for v in o.values() for s in _strings(v)]
    if isinstance(o, list):
        return [s for v in o for s in _strings(v)]
    return [o] if isinstance(o, str) else []


def _told(cid: str) -> str:
    """Every string the MCP tools give for the case, following every page, object, run, child and file."""
    said: list[str] = []

    def ask(name: str, *a: Any, **kw: Any) -> list[dict[str, Any]]:
        got = _pages(name, *a, **kw)
        whole = "".join(p["json"] for p in got if isinstance(p.get("json"), str))
        said.extend(_strings(json.loads(whole)) if whole else [])
        for key in ("text", "source", "code"):
            said.append("".join(p[key] for p in got if isinstance(p.get(key), str)))
        said.extend(_strings([{k: v for k, v in p.items() if k not in ("json", "text", "source", "code")} for p in got]))
        return got

    for name in ("case_summary", "get_findings", "get_iocs", "get_decrypted"):
        ask(name, cid)
    has = ask("list_modules", cid)[0]
    for m in has["modules"]:
        ask("get_module", cid, m["module"])
    for page in ask("get_nested_tree", cid):
        for n in page["nodes"]:
            if n.get("view_id"):
                for mod in [*n["view_modules"], "findings", "iocs"]:
                    ask("get_module", cid, mod, child=n["view_id"])
    for o in ask("list_code_objects", cid)[0]["objects"]:
        for part in ask("get_code_overview", cid, o["object"])[0]["parts"]:
            ask("get_code_overview", cid, o["object"], part=part)
        for page in ask("list_functions", cid, o["object"]):
            for f in page["functions"]:
                ask("get_function", cid, o["object"], f.get("addr") or f["name"])
        if o["engine"].startswith(".NET") and ask("get_dotnet_source", cid, o["object"])[0]["decompiled"]:
            ask("get_dotnet_source", cid, o["object"], method="all")
    for rid in has["dynamic_runs"]:
        first = ask("get_dynamic", cid, rid)[0]
        for part in first.get("more") or {}:
            ask("get_dynamic", cid, rid, part=part)
    for run in has["c2_runs"]:
        for page in ask("get_c2_raw", cid, run_id=run):
            for x in page["objects"]:
                ask("get_c2_raw", cid, object=x["index"], run_id=run)
    for page in ask("read_case_text", cid):
        for f in page["files"]:
            if f["path"].endswith(".json"):
                continue                                         # must come out of its own tool, not as a raw file
            try:
                ask("read_case_text", cid, f["path"])
            except ValueError:                                   # a binary
                ask("read_case_bytes", cid, f["path"], info=True)
    return "\n".join(said)


def _out_of_reach(cid: str, root: Path) -> dict[str, list[str]]:
    told = _told(cid)
    missing: dict[str, list[str]] = {}
    for f in sorted(root.rglob("*")):
        rel = f.relative_to(root).as_posix()
        if not f.is_file() or rel in INTERNAL or rel.endswith("/run.json"):    # run.json: the raw report behind trace.json
            continue
        raw = f.read_bytes()
        if f.suffix == ".json":
            doc = json.loads(raw)
            for ops in (doc.get("disasm") or {}).values() if rel.startswith("code/") else []:
                for o in ops:                                    # an instruction's bytes: read_case_bytes has them
                    o.pop("bytes", None)
            want = [s for s in _strings(doc) if len(s) >= 12]
        else:
            text = ai_tools._decoded(raw)
            want = [text] if text and (text.strip()) else []
        gone = [s[:120] for s in want if s not in told]
        if gone:
            missing[rel] = gone[:5]
    return missing


@pytest.mark.parametrize("sample", ["archives/dropper_bundle.zip", "word/sample_long_macro.docm",
                                    "windows-pe/sample_pyinstaller_meipass.exe", "go/sample_go_code.exe",
                                    "dotnet/sample_dotnet_decompile.exe"])
def test_nothing_kept_is_out_of_reach(sample: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    src = Path(__file__).resolve().parent.parent / "samples" / sample
    if not src.is_file():
        pytest.skip("samples not unpacked")
    cid, root = _case(tmp_path, monkeypatch, src.read_bytes(), src.name)
    _run(cid, strings={"ansi": ["cadena de la memoria de la muestra"], "unicode": ["otra cadena, en UTF-16"]})
    for o in (json.loads((root / "results" / "dotnet.json").read_text(encoding="utf-8")) if
              (root / "results" / "dotnet.json").is_file() else {}).get("objects") or []:
        from docutracex.dotnet import decompile as dn
        if o.get("result"):
            dn._save(root, o["sha256"], {"tool": "ILSpy CLI (ilspycmd)", "source": "own clean-up output", "methods": {
                m: {"status": "ok", "code": f"void M() {{ /* {m} */ }}", "renamed": ""} for m in dn.priority_methods(o)}})
    assert _out_of_reach(cid, root) == {}


def test_a_result_with_no_tool_is_noticed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The check itself: a new folder nobody exposed is reported."""
    cid, root = _case(tmp_path, monkeypatch, b"Factura 2026-0187: pago pendiente\n", "nota.txt")
    assert _out_of_reach(cid, root) == {}
    (root / "novedad").mkdir()
    (root / "novedad" / "x.json").write_text(json.dumps({"detalle": "un resultado que ninguna tool devuelve"}))
    assert list(_out_of_reach(cid, root)) == ["novedad/x.json"]


def test_a_long_dynamic_run_comes_in_bounded_pages(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cid, _root = _case(tmp_path, monkeypatch, _ms().dynamic_inert_exe(), "factura.exe")
    reg = [{"op": "reg_write_value", "path": f"HKCU\\Software\\Factura\\{n}", "data": "x" * 80} for n in range(3000)]
    tr = _run(cid, registry=reg, strings={"ansi": [f"cadena {n}" for n in range(4000)], "unicode": ["cadena 1", "única"]})
    pages = _pages("get_dynamic", cid, "task-0001")
    assert all(len(json.dumps(p, ensure_ascii=False)) < ai_tools.PAGE_CHARS * 1.2 for p in pages)
    assert [c["i"] for p in pages for c in p["calls"]] == [c["i"] for c in tr["calls"]]
    assert pages[0]["highlights"] == tr["highlights"] and pages[0]["more"]["registry"]["total"] == 3000
    got = _pages("get_dynamic", cid, "task-0001", part="registry")
    assert len(got) > 1 and [x for p in got for x in p["items"]] == reg
    strs = [x for p in _pages("get_dynamic", cid, "task-0001", part="strings") for x in p["items"]]
    assert len(strs) == 4001 and "única" in strs
    chat = ai_tools.run_tool("get_dynamic", {"case_id": cid, "run_id": "task-0001"})      # the chat cuts at 24,000
    assert chat["highlights"] and len(json.dumps(chat, ensure_ascii=False)) < 24000
    assert "available" in ai_tools.run_tool("get_dynamic", {"case_id": cid, "run_id": "task-0001", "part": "nope"})


def test_search_finds_what_only_a_dynamic_run_saw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cid, _root = _case(tmp_path, monkeypatch, b"Factura 2026-0187\n", "nota.txt")
    assert not ai_tools.search_case(cid, "WinExec")["hits"]
    _run(cid)
    assert {h["module"] for h in ai_tools.search_case(cid, "WinExec")["hits"]} == {"dynamic/task-0001"}
    assert ai_tools.search_case(cid, "C:\\Users\\Public\\factura-sync.exe")["hits"]       # backslashes, as typed


def test_files_are_read_only_inside_the_evidence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cid, root = _case(tmp_path, monkeypatch, b"Factura 2026-0187: importe 1.250 EUR\n", "nota.txt")
    (root / "password.json").write_text('{"password": "infected"}')
    (tmp_path / "fuera.txt").write_text("fuera del caso")
    listed = [f["path"] for p in _pages("read_case_text", cid) for f in p["files"]]
    assert f"original/{next((root / 'original').iterdir()).name}" in listed
    assert all(p.split("/")[0] in ("original", "extracted") for p in listed)
    bad = ["password.json", "case.json", "results/marks.json", "original/../password.json", "../../fuera.txt",
           str(tmp_path / "fuera.txt"), "original", ""]
    try:
        (root / "extracted").mkdir(exist_ok=True)
        (root / "extracted" / "enlace.txt").symlink_to(tmp_path / "fuera.txt")
        bad.append("extracted/enlace.txt")
    except OSError:                                              # Windows without the privilege
        pass
    for rel in bad:
        for tool in ("read_case_bytes", "read_case_text"):
            if rel or tool == "read_case_bytes":                 # no path lists the files
                assert "no such file" in ai_tools.run_tool(tool, {"case_id": cid, "path": rel})["error"], rel


def test_bytes_search_and_decoding(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    hidden = bytes(c ^ 0x41 for c in b"https://pagos.example/sync")
    cid, root = _case(tmp_path, monkeypatch, b"\x00\x01\x02\x03" * 8 + hidden + b"\xff" * 40, "datos.bin")
    rel = f"original/{next((root / 'original').iterdir()).name}"
    r = ai_tools.read_case_bytes(cid, rel, length=16)
    assert r["hex"].startswith("00000000  00 01 02 03") and r["next_offset"] == 16
    assert "binary" in ai_tools.run_tool("read_case_text", {"case_id": cid, "path": rel})["error"]
    hit = ai_tools.read_case_bytes(cid, rel, find=hidden[:4].hex(" "), mode="hex")["hits"][0]
    dec = ai_tools.read_case_bytes(cid, rel, offset=hit["offset"], length=len(hidden), decode="xor 41")
    assert dec["text"] == "https://pagos.example/sync"
    assert ai_tools.read_case_bytes(cid, rel, info=True)["entropy"]


def test_call_graph_and_overview_of_a_program(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import codeanalysis
    if not codeanalysis.available():
        pytest.skip("Rizin + rz-ghidra not provisioned")
    cid, _root = _case(tmp_path, monkeypatch, _ms().code_loader_exe(), "loader.exe")
    obj = ai_tools.list_code_objects(cid)["objects"][0]["object"]
    assert any("InternetOpenUrl" in a["name"] for p in _pages("get_code_overview", cid, obj, part="apis") for a in p["items"])
    way = next(w for p in _pages("get_call_graph", cid, obj) for w in p["paths"] if w["path"] and "network" in w["categories"])
    near = ai_tools.get_call_graph(cid, obj, function=way["path"][-1])
    assert any(e["to"] == way["path"][-1] for e in near["edges"])


def test_own_indicators(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import reputation
    monkeypatch.setattr(settings, "tools_dir", tmp_path / "tools")
    assert ai_tools.get_own_reputation()["state"] == "never"
    reputation._write(None, {"state": "done", "items": [
        {"kind": "domain", "value": "limpio.example", "verdict": "clean", "manual": True, "results": {}},
        {"kind": "domain", "value": "pagos.example", "verdict": "malicious", "manual": True, "results": {}}]})
    assert [i["value"] for i in ai_tools.get_own_reputation()["items"]] == ["pagos.example", "limpio.example"]


def test_the_chat_gives_the_case_only_to_tools_that_take_one() -> None:
    assert ai_tools.needs_case("get_findings") and not ai_tools.needs_case("list_cases")
    assert not ai_tools.needs_case("list_yara_rules") and not ai_tools.needs_case("get_own_reputation")


def test_the_server_guide_and_signatures_keep_up() -> None:
    """Every tool is in the guide the model reads, and each MCP signature offers what the function takes."""
    pytest.importorskip("mcp")
    from docutracex import mcp_server
    tools = {t.name: t for t in asyncio.run(mcp_server.build_server().list_tools())}
    assert set(tools) == set(ai_tools.TOOLS)
    assert [n for n in tools if n not in mcp_server.INSTRUCTIONS] == []
    for name, t in tools.items():
        schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", None) or {}
        takes = set(inspect.signature(ai_tools.TOOLS[name]).parameters) - {"limit", "max_chars", "max_depth"}
        assert takes <= set(schema.get("properties") or {}), name


def test_a_failing_tool_says_why_and_odd_bytes_do_not_break_an_answer(tmp_path: Path,
                                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("mcp")
    from docutracex import mcp_server
    cid, root = _case(tmp_path, monkeypatch, b"Factura 2026-0187\n", "nota.txt")
    (root / "results" / "raro.json").write_text('{"x": "byte suelto \\udc80 y e\\u00f1e"}')
    server = mcp_server.build_server()

    def ask(name: str, **kw: Any) -> str:
        r = asyncio.run(server.call_tool(name, kw))
        return str(r).encode("utf-8").decode("utf-8")            # strict: a lone surrogate would raise
    assert "no such file in the case" in ask("read_case_text", case_id=cid, path="password.json")
    assert "case not found" in ask("case_summary", case_id="no-existe")
    assert "byte suelto" in ask("get_module", case_id=cid, module="raro")
