"""DLL exports in a dynamic run: the export the analyst picks, or the likely ones first; .NET flagged."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from docutracex.dynamic import runs, trace

INSIDE = Path(runs.__file__).with_name("inside.py").read_text()
_src = INSIDE[INSIDE.index("# ---- exports plan (begin)"):INSIDE.index("# ---- exports plan (end)")]
G: dict = {}
exec(compile(_src, "inside-exports", "exec"), G)                       # the block the runner uses, as is


def _exp(names):
    return [NS(name=n, ordinal=i + 1, kind="function", forwarder=None) for i, n in enumerate(names)]


def test_likely_exports_first_and_limit() -> None:
    names = [f"VerFunc{i:02d}" for i in range(34)] + ["DllRegisterServer", "ServiceMain", "Zeta"]
    exports = _exp(names) + [NS(name="Fwd", ordinal=99, kind="function", forwarder="kernel32.Sleep"),
                             NS(name="DllMain", ordinal=100, kind="function", forwarder=None)]
    ordered, info = G["plan_exports"](exports)
    assert [e.name for e in ordered[:2]] == ["DllRegisterServer", "ServiceMain"] and len(ordered) == G["EXPORT_LIMIT"]
    assert info["functions"] == 37 and info["not_run"] == 17 and info["forwarded_or_data"] == 2


def test_requested_export_by_name_or_ordinal() -> None:
    exports = _exp(["Alpha", "Beta", "Gamma"])
    assert G["plan_exports"](exports, "beta")[1]["ran"] == ["Beta"]
    assert G["plan_exports"](exports, "#3")[1]["ran"] == ["Gamma"]
    with pytest.raises(LookupError, match="Alpha, Beta, Gamma"):
        G["plan_exports"](exports, "Nope")


def test_exports_in_trace_and_dotnet_flag(tmp_path) -> None:
    t = trace.build({"tool": "speakeasy", "report": {"runs": []},
                     "exports": {"functions": 40, "requested": "", "ran": ["DllRegisterServer"], "not_run": 20}}, tmp_path)
    assert t["exports"]["not_run"] == 20 and any("20 not run" in h["text"] for h in t["highlights"])
    sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
    import binkit as bk
    assert not runs.is_dotnet(bk.pe(dll=True, exports=["X"])) and not runs.is_dotnet(b"MZ" + b"\0" * 100)
    assert runs.is_dotnet(bk.pe(dotnet={"assembly": "Factura", "strings": [], "user_strings": []}))


def test_dotnet_needs_mono_in_the_image(tmp_path) -> None:  # noqa: ANN001
    """An image without Mono cannot run .NET (speakeasy refuses it): the run stops before importing a copy."""
    sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
    import binkit as bk
    called = []
    sample = bk.pe(dotnet={"assembly": "Factura", "strings": [], "user_strings": []})
    out = runs._execute(sample, "factura.exe", image={"path": str(tmp_path / "x.vhdx"), "tools": {}}, exe="wsl.exe",
                        run=lambda a: called.append(a) or (0, b""), long_run=lambda a: called.append(a) or (0, b""))
    assert out["state"] == "not_supported" and "no Mono" in out["error"] and ".NET tab" in out["error"] and not called


def test_speakeasy_runs_the_exports_it_is_given() -> None:
    """Whatever module of speakeasy keeps the limit: win32, or winemu since 2.2."""
    pytest.importorskip("speakeasy")
    import speakeasy.windows.win32 as w32
    import speakeasy.windows.winemu as we
    src = INSIDE[INSIDE.index("def run_exports("):INSIDE.index("def _before_run(")]
    g: dict = {}
    exec(compile(src, "inside-run-exports", "exec"), g)  # noqa: S102
    old = we.MAX_EXPORTS_TO_EMULATE
    exports = _exp([f"F{i}" for i in range(45)])
    try:
        g["run_exports"](NS(get_exports=lambda: exports), exports[::-1][:40])
        assert w32.MAX_EXPORTS_TO_EMULATE == we.MAX_EXPORTS_TO_EMULATE == 40 and exports[0].name == "F44"
    finally:
        we.MAX_EXPORTS_TO_EMULATE = w32.MAX_EXPORTS_TO_EMULATE = old
