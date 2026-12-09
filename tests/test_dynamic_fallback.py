"""A run that gets nowhere inside a script interpreter (LuaJIT, Python, AutoIt, Node…): its script is resolved
statically instead, and what it decodes becomes dumps of the run."""
from __future__ import annotations

import zipfile
from pathlib import Path

from docutracex.dynamic import fallback, trace

ROOT = Path(__file__).resolve().parent.parent


def _lua() -> bytes:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        return z.read("other-scripts/sample_lua_ffi_hollow.lua", pwd=b"infected")


def test_interpreter_and_script_choice() -> None:
    files = [("visor.exe", b"MZ..."), ("lua51.dll", b"MZ..."), ("datos.bin", b"\x00\x01"), ("3.txt", b"local x = 1")]
    assert fallback.interpreter({}, files)[0] == "Lua"
    assert fallback.script(files, (".lua",), "")[0] == "3.txt"                     # the text that is not a program
    assert fallback.script(files + [("a.lua", b"print(1)")], (".lua",), "")[0] == "a.lua"
    assert fallback.script(files + [("a.lua", b"x")], (".lua",), "visor.exe 3.txt")[0] == "3.txt"
    t = {"calls": [{"api": "kernel32.LoadLibraryW", "args": ["C:\\\\apps\\\\python312.dll"]}]}
    assert fallback.interpreter(t, [("x.exe", b"MZ")])[0] == "Python"
    assert fallback.interpreter({}, [("x.exe", b"MZ"), ("y.dll", b"MZ")]) is None


def test_timeout_in_luajit_gives_the_payload(tmp_path: Path) -> None:
    files = [("visor.exe", b"MZ inert host"), ("lua51.dll", b"MZ inert runtime"), ("script.vbs", _lua())]
    res = {"tool": "speakeasy", "report": {}, "stopped": True, "arguments": "script.vbs"}
    t = trace.build(res, tmp_path, files=files, state="timeout")
    fb = t["static_fallback"]
    assert fb["interpreter"] == "Lua" and fb["script"] == "script.vbs" and fb["stages"] >= 1
    assert "script_process_injection" in fb["findings"]
    pe = next(d for d in t["dumps"] if d["source"].startswith("static analysis of script.vbs"))
    assert pe["pe"] and (tmp_path / "dumps" / pe["name"]).read_bytes().startswith(b"MZ")
    assert "ffi.copy (a PE image into memory)" in pe["source"]
    assert any("ran out of time inside the Lua interpreter" in h["text"] for h in t["highlights"])


def test_a_run_that_finished_is_left_alone(tmp_path: Path) -> None:
    files = [("visor.exe", b"MZ"), ("lua51.dll", b"MZ"), ("s.lua", _lua())]
    t = trace.build({"tool": "speakeasy", "report": {}}, tmp_path, files=files, state="done")
    assert "static_fallback" not in t
    t = trace.build({"tool": "speakeasy", "report": {}, "stuck": {"api": "kernel32.Sleep", "calls": 2000,
                                                                     "return_address": "0x1", "emulated": True}},
                    tmp_path / "b", files=files, state="done")
    assert t["static_fallback"]["stages"] >= 1                                     # a loop stop counts


def test_host_set_end_to_end(tmp_path, monkeypatch) -> None:
    import io
    import sys

    import pytest
    if sys.platform != "linux":
        pytest.skip("the runner prefix installs seccomp (Linux)")
    sys.path.insert(0, str(Path(__file__).parent))
    from test_dynamic_crt import _real
    from test_dynamic_runs import Wsl
    from test_js_techniques import _ms
    runs = _real(tmp_path, monkeypatch)
    z = zipfile.ZipFile(io.BytesIO(_ms().dynamic_lua_host_set_zip()))
    files = [(n, z.read(n)) for n in ("visor.exe", "lua51.dll", "script.txt")]
    w = Wsl()
    r = runs.execute(files[0][1], "visor.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe",
                     companions=files[1:], timeout=120)
    assert r["state"] == "done" and r["result"]["stuck"]["api"] == "kernel32.Sleep", (r["error"], r["stderr"][-800:])
    t = trace.build(r["result"], tmp_path / "t", static=[d for _, d in files], files=files, state=r["state"])
    assert t["static_fallback"]["script"] == "script.txt"
    assert any(d["pe"] and "ffi.copy (a PE image into memory)" in d["source"] for d in t["dumps"])
    assert any("stopped on a loop inside the Lua interpreter" in h["text"] for h in t["highlights"])
