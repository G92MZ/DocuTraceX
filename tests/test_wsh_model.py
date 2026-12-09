"""The STPyV8 sandbox's own WSH / ActiveX model (box-js replacement, step 1)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from docutracex.parsers import javascript

pytest.importorskip("STPyV8")


def _ms():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import make_samples
    return make_samples


def _log() -> list[dict]:
    res = javascript.sandbox(_ms().wsh_activex_dropper_js().decode())
    return res.get("log") or []


def test_activex_objects_record_the_behaviour() -> None:
    log = _log()
    names = [(e["kind"], e["name"]) for e in log]
    url = next(e for e in log if e["kind"] == "url")
    assert url["args"][1] == "http://cdn-update.example.net/invoice/factura-2026-0187.bin"
    drop = next(e for e in log if e["kind"] == "drop")
    assert drop["name"].endswith("\\Temp\\factura.exe") and "simulated download" in drop["args"][0]
    assert any(n.endswith("Win32_Process).Create") for _, n in names)
    assert ("call", "Shell.Application.ShellExecute") in names
    reg = next(e for e in log if e["name"] == "WScript.Shell.RegWrite")
    assert "CurrentVersion\\Run\\FacturaSync" in reg["args"][0]
    task = next(e for e in log if e["name"] == "Schedule.Service.RegisterTaskDefinition")
    assert task["args"] == ["FacturaUpdate", "C:\\Users\\user\\AppData\\Local\\Temp\\factura.exe /daily"]
    lnk = next(e for e in log if e["name"] == "WScript.Shell.CreateShortcut.Save")
    assert lnk["args"][0].endswith("\\Startup\\Factura.lnk")
    assert any(e["name"] == "WScript.Echo" and e["args"] == ["DESKTOP-DTX01 0"] for e in log)
    assert not any(e["name"] == "WScript.Quit" for e in log), "the empty AV query must not stop the script"


def test_findings_and_comparison() -> None:
    out: list[dict] = []
    javascript._sandbox_findings({"log": _log()}, "x.js", out)
    rules = {f["rule"] for f in out}
    assert {"js_sandbox_command", "js_sandbox_network", "js_sandbox_drop", "js_sandbox_persistence"} <= rules
    boxjs_events = [
        {"kind": "network", "detail": "http://cdn-update.example.net/invoice/factura-2026-0187.bin"},
        {"kind": "command", "detail": "cmd.exe /c start C:\\Users\\user\\AppData\\Local\\Temp\\factura.exe"},
        {"kind": "command", "detail": "powershell -nop -c only-box-js"},
    ]
    c = javascript._compare_wsh(boxjs_events, _log())
    assert "powershell -nop -c only-box-js" in c["only_boxjs"]
    assert "http://cdn-update.example.net/invoice/factura-2026-0187.bin" in c["both"]
    assert any("win32_process" not in x and "factura.exe /invoice" in x for x in c["only_docutracex"])
