"""Lua semantics the static evaluator needs for decoders written in the script's own code (no load()):
block-scoped locals, 0 / "" are true, s:sub, varargs, select, require aliases, the bit library, pcall running
its function, table.insert on {} — and an inert process-hollowing loader that decodes its PE that way."""
from __future__ import annotations

import base64
import zipfile
from pathlib import Path

import pytest

from docutracex.parsers import genscript
from docutracex.resolve import dyn_eval

ROOT = Path(__file__).resolve().parent.parent
LUA = dyn_eval.resolver("Lua")


def _r(code: str) -> str:
    s = LUA(code + '\nload("R=" .. tostring(R))', "t")
    assert not s.errors, s.errors
    got = [x["value"] for x in s.steps if "R=" in str(x["value"])]
    return got[-1].strip("'")[2:]


@pytest.mark.parametrize(("code", "want"), [
    ("local function f(D) for U = 1, 2 do local D = 5 end return D end R = f(1)", "1"),       # block locals
    ("local function f(D) if true then local D = 5 end return D end R = f(1)", "1"),
    ("local function f() X = 7 end f() R = X", "7"),                                          # globals
    ('local m = {} m["A"] = 0 if m["A"] then R = "yes" else R = "no" end', "yes"),           # 0 is true
    ('local s = "|Mab" R = s:sub(3) .. s:sub(1, 1)', "ab|"),
    ('local t = {} table.insert(t, "x") table.insert(t, "y") R = table.concat(t) .. #t', "xy2"),
    ("local function f(...) local t = {...} return select('#', ...) .. t[2] .. select(3, ...) end R = f(4, 5, 6)",
     "356"),
    ('local K = require("bit") R = K.band(K.rshift(K.lshift(5, 6) + 3, 2), 255)', "80"),
    ("local ok, v = pcall(function() local a, b = {}, nil return 9 end) R = tostring(ok) .. v", "true9"),
    ('local function fmt(f, ...) return string.format(f, ...) end R = fmt("%d-%s", 3, "z")', "3-z"),
])
def test_semantics(code: str, want: str) -> None:
    assert _r(code) == want


def test_big_scripts_get_a_bigger_budget() -> None:
    it = dyn_eval.Interp(dyn_eval.Sinks("lua"), "x" * dyn_eval.BIG_SOURCE, dyn_eval.Lua)
    assert it.max_steps == dyn_eval.MAX_STEPS_BIG and it.max_seconds == dyn_eval.MAX_SECONDS_BIG
    it = dyn_eval.Interp(dyn_eval.Sinks("lua"), "x = 1", dyn_eval.Lua)
    assert it.max_steps == dyn_eval.MAX_STEPS


def test_hollowing_loader_sample(tmp_path: Path) -> None:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        data = z.read("other-scripts/sample_lua_ffi_hollow.lua", pwd=b"infected")
    p = tmp_path / "visor.lua"
    p.write_bytes(data)
    r = genscript.analyze(p)
    rules = {f["rule"] for f in r["findings"]}
    assert {"script_process_injection", "lua_resolved_stages", "lua_decoy_code"} <= rules
    decoy = next(f for f in r["findings"] if f["rule"] == "lua_decoy_code")
    assert "8 embedded Lua bytecode interpreter(s)" in decoy["detail"]
    st = [s for s in r["scripts"][0]["decoded_stages"] if s.get("sink") == "ffi.copy (a PE image into memory)"]
    pe = base64.b64decode(st[0]["data_b64"])
    assert pe[:2] == b"MZ" and b"inert DocuTraceX hollowing payload" in pe


def test_library_of_functions_is_not_filler() -> None:
    from docutracex.resolve import report
    code = "\n".join(f"local function helper{i}(a, b)\n  local t = {{}}\n  for k = 1, 10 do t[k] = a + b * k end\n"
                     f"  return t\nend" for i in range(400))
    got = report.run(LUA, code, "t", "lua")
    assert not any(f["rule"] == "lua_decoy_code" for f in got["findings"])       # nothing done: no verdict
    got = report.run(LUA, code + '\nos.execute("calc.exe")', "t", "lua")
    assert any(f["rule"] == "lua_decoy_code" for f in got["findings"])
