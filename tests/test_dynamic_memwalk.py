"""NtQueryVirtualMemory answered from the emulator's memory map: a program that walks memory region by region
(the way loaders look for what to patch) finishes instead of asking about address 0 until the run times out."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_crt import _real
from test_js_techniques import _ms

from docutracex.dynamic import trace


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_memory_walk_finds_its_marker(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    exe = _ms().dynamic_memwalk_exe()
    w = Wsl()
    r = runs.execute(exe, "factura_walk.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe")
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    t = trace.build(r["result"], tmp_path / "t", static=[exe])
    q = [c for c in t["calls"] if c["api"].endswith("NtQueryVirtualMemory")]
    assert len(q) >= 2 and len({c["args"][1] for c in q}) == len(q)          # every call a new address
    assert next(c for c in t["calls"] if c["api"].endswith("ExitProcess"))["args"] == ["0x2a"]
    assert "ntdll.NtQueryVirtualMemory" not in (r["result"].get("stubbed") or {})


def test_registers_on_speakeasy() -> None:
    pytest.importorskip("speakeasy")
    from docutracex.dynamic import runs
    src = runs.INSIDE.read_text()
    block = src[src.index("STATUS = {"):src.index("def note_stubs(se):")]
    g: dict = {}
    exec(compile(block, "inside-ntdll", "exec"), g)  # noqa: S102
    g["patch_ntdll"]()
    g["patch_ntdll"]()                                  # twice: no duplicate registration
    from speakeasy.winenv.api.usermode import ntdll
    names = {getattr(getattr(ntdll.Ntdll, a, None), "__apihook__", (None,))[0] for a in dir(ntdll.Ntdll)}
    assert {"NtQueryVirtualMemory", "ZwQueryVirtualMemory"} <= names
