"""x64 unwinding (RtlAddFunctionTable, RtlCaptureContext, RtlLookupFunctionEntry, RtlUnwindEx…) in the emulator:
a program that unwinds by itself — LuaJIT on every Lua error — resumes where it asked instead of carrying on in the
wrong place. speakeasy 2.1.0 implements these on its SEH engine; this guards it with an end-to-end sample."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_crt import _real
from test_js_techniques import _ms

from docutracex.dynamic import trace


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_unwind_resumes_at_target(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    exe = _ms().dynamic_unwind_exe()
    w = Wsl()
    r = runs.execute(exe, "factura_unwind.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe")
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    t = trace.build(r["result"], tmp_path / "t", static=[exe])
    apis = [c["api"] for c in t["calls"]]
    assert "kernel32.RtlUnwindEx" in apis and "kernel32.RtlCaptureContext" in apis
    dbg = [c for c in t["calls"] if c["api"].endswith("OutputDebugStringA")]
    assert dbg and "recovered after the unwind" in " ".join(map(str, dbg[0]["args"])), apis
    assert next(c for c in t["calls"] if c["api"].endswith("ExitProcess"))["args"] == ["0x187"]
    assert "kernel32.RtlUnwindEx" not in (r["result"].get("stubbed") or {})
    assert not any("NOT unwound" in " ".join(map(str, c.get("args") or [])) for c in dbg)


def test_speakeasy_has_the_unwind_apis() -> None:
    """speakeasy (2.1.0, the version the image pins) hooks these on its own SEH engine; if a future version
    dropped one, the sample above would fall through to "NOT unwound"."""
    pytest.importorskip("speakeasy")
    from speakeasy.winenv.api.usermode import kernel32, ntdll
    for cls in (kernel32.Kernel32, ntdll.Ntdll):
        names = {getattr(getattr(cls, a, None), "__apihook__", (None,))[0] for a in dir(cls)}
        assert {"RtlUnwindEx", "RtlCaptureContext", "RtlLookupFunctionEntry", "RtlVirtualUnwind",
                "RtlAddFunctionTable"} <= names, sorted(n for n in names if n and n.startswith("Rtl"))
