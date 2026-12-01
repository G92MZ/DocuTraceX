"""validate_samples.py's coverage columns: how far a sample was followed and why it stops."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import validate_samples as vs  # noqa: E402


def _paths(tmp: Path) -> SimpleNamespace:
    (tmp / "results").mkdir(parents=True, exist_ok=True)
    (tmp / "results" / "powershell.json").write_text(
        '{"scripts": [{"resolution": {"unresolved": [{"why": "the content of the file C:\\\\x on the victim\'s machine"}]}}]}',
        encoding="utf-8")
    return SimpleNamespace(root=tmp)


def test_reach_and_reason(tmp_path: Path) -> None:
    p = _paths(tmp_path)
    r = vs.coverage(p, "factura.ps1", {"configs": [{"family": "XWorm", "kind": "config", "c2": ["cdn.example"]}]})
    assert r["reach"] == "configuration read" and r["stop_reason"] == ""
    r = vs.coverage(p, "factura.ps1", {"configs": [], "dynamic": [{"role": "loader", "why": "Go loader: encrypted"}]})
    assert r["reach"] == "loader: payload still encrypted" and r["stop_reason"] == "Go loader: encrypted"
    r = vs.coverage(p, "factura.ps1", {"configs": []})
    assert r["reach"] == "stops at layer 1" and "victim's machine" in r["stop_reason"]
