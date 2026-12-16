"""An MSI in Dynamic: msiexec is not in the sandbox, so its custom actions are read on the host and one runs with
the runner it needs (a script on the evaluators with Session standing in, a command on the batch evaluator…)."""
from __future__ import annotations

import base64
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_runs import Wsl
from test_dynamic_scripts import env  # noqa: F401 - the fixture

from docutracex.dynamic import msirun, runs, trace

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
ROOT = Path(__file__).resolve().parent.parent
NO_WSL = {"exe": "wsl.exe", "run": lambda a: (_ for _ in ()).throw(AssertionError("no WSL")),
          "long_run": lambda a: (_ for _ in ()).throw(AssertionError("no WSL"))}


def _sample(name: str) -> bytes:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        return z.read(name, pwd=b"infected")


MSI = "installers/sample_dynamic_msi_customaction.msi"


def _run(env, data: bytes, name: str, **kw):  # noqa: F811
    w = Wsl()
    r = runs.execute(data, name, run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe", **kw)
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    return r, trace.build(r["result"], env / "t", base64.b64decode(r["result"].get("dropped_zip_b64") or ""))


def test_the_plan_reads_the_custom_actions() -> None:
    data = _sample(MSI)
    assert runs.kind_of(data, "factura.msi") == "msi"
    p = msirun.plan(data, "factura.msi")
    acts = {a["action"]: a for a in p["actions"]}
    assert acts["FacturaSync"]["kind"] == "msica" and acts["FacturaSync"]["entry"] == "FacturaSync"
    assert acts["FacturaNote"]["kind"] == "cmd" and acts["SetPayUrl"]["kind"] == ""
    assert p["props"]["FacturaSync"] == "http://cdn-update.example.net/factura-2026-0187.bin"     # set by type 51
    assert msirun.pick(p["actions"])["action"] == "FacturaSync"
    assert msirun.pick(p["actions"], "facturanote")["action"] == "FacturaNote"


def test_a_vbscript_custom_action_runs_with_session(env) -> None:  # noqa: F811
    r, t = _run(env, _sample(MSI), "factura.msi")
    assert r["kind"] == "msica" and r["msi"]["ran"] == "FacturaSync" and r["result"]["tool"] == "evaluator"
    assert "msiexec is not in the sandbox" in r["warnings"][0] and "FacturaNote" in r["warnings"][0]
    assert any(n["url"] == "http://cdn-update.example.net/factura-2026-0187.bin" for n in t["network"]), t["network"]
    assert any("echo Factura 2026-0187 >" in str(p["command_line"]) for p in t["processes"])
    assert {a["action"] for a in r["msi"]["actions"]} == {"FacturaSync", "FacturaNote", "SetPayUrl"}


def test_another_custom_action_by_name(env) -> None:  # noqa: F811
    r, t = _run(env, _sample(MSI), "factura.msi", arguments="FacturaNote")
    assert r["kind"] == "msica" and r["msi"]["ran"] == "FacturaNote"
    assert any("echo Factura 2026-0187 instalada" in str(p["command_line"]) for p in t["processes"]), t["processes"]


def test_nothing_runnable_or_a_wrong_name() -> None:
    img = {"path": "/nonexistent.tar", "tools": {"speakeasy": "2.1.0"}}
    out = runs._execute(_sample(MSI), "factura.msi", image=img, arguments="Nope", **NO_WSL)
    assert out["state"] == "not_supported" and "no custom action called 'Nope'" in out["error"]
    out = runs._execute(_sample("installers/sample_installer.msi"), "setup.msi", image=img, **NO_WSL)
    assert out["state"] == "not_supported" and "msiexec itself is not in the sandbox" in out["error"]
    assert json.dumps(out["msi"])
