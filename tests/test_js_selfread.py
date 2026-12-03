"""A JScript that reads its own source with ADODB.Stream (Charset utf-8) to pull out payloads stored as
characters far from ASCII; an AutoIt script that runs a Lua script through a Lua DLL; a DLL named like a
runtime whose export table says it is another library."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms

from docutracex import analyze, cases
from docutracex.config import settings
from docutracex.parsers import genscript, pe
from docutracex.storage import CasePaths, read_json


def _tree(paths: CasePaths) -> list[dict]:
    out, stack = [], list(read_json(paths.subresult("nested"))["tree"])
    while stack:
        n = stack.pop(0)
        out.append(n)
        stack.extend(n.get("children") or [])
    return out


def test_payloads_hidden_in_its_own_source_come_out_whole(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(_ms().js_selfread_lua_host_js()), "factura_2026_0187_setup.js")
    paths = CasePaths(m["analysis_id"])
    analyze.run_analysis(paths.root)
    nodes = {n["filename"].split("_", 1)[-1]: n for n in _tree(paths)}
    exe, zp, ini = nodes["FacturaSync.exe"], nodes["FacturaSync.zip"], nodes["FacturaSync.ini"]
    assert (paths.root / exe["stored_path"]).read_bytes()[:2] == b"MZ"           # not "??" / 0x0F garbage
    assert zipfile.ZipFile(paths.root / zp["stored_path"]).namelist() == ["vcruntime140.dll", "environment.ini"]
    assert any(f["rule"] == "pe_masquerade" and "lua51.dll" in f["detail"] and f["severity"] == "high"
               for f in nodes["vcruntime140.dll"]["findings"])
    lua = next(f for f in ini["findings"] if f["rule"] == "script_lua_host")
    assert "luaL_loadfile" in lua["detail"] and "vcruntime140.dll" in lua["detail"] and "environment.ini" in lua["detail"]


def test_lua_host_needs_a_load_and_a_dll_call() -> None:
    assert genscript._lua_host('DllCall($h, "int:cdecl", "luaL_loadfile", "ptr", $L, "str", "x.dat")', ["x.dat"])
    assert not genscript._lua_host('ConsoleWrite("luaL_loadfile")', [])
    assert not genscript._lua_host('DllCall($h, "ptr:cdecl", "luaL_newstate")', [])


def test_real_runtime_names_are_not_a_masquerade(tmp_path) -> None:
    sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
    import binkit as bk
    ok = bk.pe(dll=True, gui=False, exports=["memset"], export_name="VCRUNTIME140.dll", reloc=True)
    bad = bk.pe(dll=True, gui=False, exports=["luaL_newstate"], export_name="lua51.dll", reloc=True)
    mine = bk.pe(dll=True, gui=False, exports=["Start"], export_name="factlib.dll", reloc=True)
    for name, data, flagged in (("vcruntime140.dll", ok, False), ("vcruntime140.dll", bad, True),
                                ("0f0f0f0f_version.dll", bad, True), ("helper.dll", mine, False)):
        p = tmp_path / name
        p.write_bytes(data)
        r = pe.analyze(p, f"x/{name}", run_tools=False)
        assert any(f["rule"] == "pe_masquerade" and "export table" in f["detail"] for f in r["findings"]) is flagged, name
