"""A program going round the same call with the same arguments: an API with no emulation is answered a failure
and the program moves on; still no progress, the run stops with the loop named instead of waiting for the time
limit. ntdll's Nt* / Zw* with no emulation answer STATUS_NOT_IMPLEMENTED."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_crt import _real
from test_js_techniques import _ms

from docutracex.dynamic import trace


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_loops_unstuck_then_stopped(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    exe = _ms().dynamic_loop_exe()
    w = Wsl()
    r = runs.execute(exe, "factura_loop.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe",
                     timeout=120)
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    res = r["result"]
    u = res["unstuck"]
    assert [(x["api"], x["after"], x["answer"]) for x in u] == [("kernel32.GetSystemCpuSetInformation", 2000, "0x0")]
    assert res["stuck"]["api"] == "kernel32.Sleep" and res["stuck"]["emulated"] is True
    assert res["elapsed"] < 60                                   # well before the time limit
    t = trace.build(res, tmp_path / "t", static=[exe])
    assert not any(c["api"].endswith("ExitProcess") for c in t["calls"])   # not 0xB2: it moved on
    texts = " | ".join(h["text"] for h in t["highlights"])
    assert "went round kernel32.GetSystemCpuSetInformation" in texts
    assert "run stopped: no progress — kernel32.Sleep called 2000 times" in texts


def test_answers_unit() -> None:
    from docutracex.dynamic import runs
    src = runs.INSIDE.read_text()
    block = src[src.index("LOOP_SAME = 2000"):src.index("def note_stubs(se):")]
    g: dict = {"STUBBED": {"ntdll.NtFoo": 1, "kernel32.Bar": 1}, "STATE": {}}
    exec(compile(block, "inside-loops", "exec"), g)  # noqa: S102
    assert g["_stub_answer"]("ntdll.NtFoo") == 0xC0000002 and g["_stub_answer"]("kernel32.Bar") == 1
    assert g["_failure_for"]("ntdll.NtFoo") == 0xC0000002 and g["_failure_for"]("kernel32.Bar") == 0
    g["SIGNED"].update({"ntdll.NtSig": 0, "kernel32.Ok": 1, "kernel32.Count": 0})
    assert g["_failure_for"]("ntdll.NtSig") == 0xC0000002 and g["_failure_for"]("kernel32.Ok") == 0
    assert g["_failure_for"]("kernel32.Count") is None and g["_failure_for"]("kernel32.Real") is None
