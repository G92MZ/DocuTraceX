"""The emulator counts instructions by block and leaves out the per-instruction hooks the trace does not use."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_crt import _real
from test_js_techniques import _ms

from docutracex.dynamic import trace


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_busy_loop_runs_fast_and_counts_right(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    exe = _ms().dynamic_busy_exe()
    w = Wsl()
    r = runs.execute(exe, "factura_busy.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe", timeout=120)
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    t = trace.build(r["result"], tmp_path / "t", static=[exe])
    assert next(c for c in t["calls"] if c["api"].endswith("ExitProcess"))["args"] == ["0x2a"]
    assert 80_000_000 <= t["summary"]["instructions"] <= 80_000_100          # 4 per round + prologue, exact
    assert r["result"]["elapsed"] < 60                                        # ~90 s with every instruction hooked
