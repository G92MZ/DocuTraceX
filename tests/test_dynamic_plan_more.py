"""'As the dropper runs it' beyond JS / VBS / PS / batch: the generic resolver's languages (Python, AutoIt…), a
shortcut in a container launching a file shipped next to it, and an Office macro emulated by ViperMonkey."""
from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest

from docutracex import analyze, cases
from docutracex.config import settings
from docutracex.dynamic import plan
from docutracex.storage import CasePaths, write_json

ROOT = Path(__file__).resolve().parent.parent


def _sample(name: str) -> bytes:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        return z.read(name, pwd=b"infected")


def _analysed(tmp_path, monkeypatch, data: bytes, name: str) -> CasePaths:
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(data), name)
    paths = CasePaths(m["analysis_id"])
    analyze.run_analysis(paths.root)
    return paths


def _names(p: dict) -> dict[str, bool]:
    return {v: k == p["main"] for k, v in p["names"].items()}


@pytest.mark.parametrize(("sample", "as_name"), [("python/sample_py_drop_launch.py", "factura.py"),
                                                 ("other-scripts/sample_au3_drop_launch.au3", "factura.au3")])
def test_generic_resolver_droppers(tmp_path, monkeypatch, sample, as_name) -> None:
    paths = _analysed(tmp_path, monkeypatch, _sample(sample), as_name)
    p = plan.propose(paths)
    assert p and p["why"].startswith("the script launches it: ")
    assert _names(p) == {"factura_viewer.exe": True, "factlib.dll": False}
    assert p["arguments"] == "FACTURA20260187"


def test_shortcut_in_an_iso_runs_the_dll_next_to_it(tmp_path, monkeypatch) -> None:
    paths = _analysed(tmp_path, monkeypatch, _sample("disk-images/sample_lnk_rundll32.iso"), "factura.iso")
    p = plan.propose(paths)
    assert p and p["why"].startswith("the shortcut factura.pdf.lnk launches it: ")
    assert p["names"][p["main"]] == "factlib.dll" and p["export"] == "Start" and p["arguments"] == ""
    assert "leeme.txt" in p["names"].values()


def test_macro_emulated_by_vipermonkey(tmp_path, monkeypatch) -> None:
    sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
    import binkit as bk
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(_sample("word/sample_macro_drop_launch.docm")), "factura.docm")
    paths = CasePaths(m["analysis_id"])
    art = paths.root / "extracted" / "vipermonkey" / "factura_viewer.exe"
    art.parent.mkdir(parents=True)
    art.write_bytes(bk.pe(gui=False, imports={"kernel32.dll": ["ExitProcess"]}))
    write_json(paths.subresult("vipermonkey"), {
        "actions": [{"action": "Write File", "parameters": "C:\\Users\\Public\\factura_viewer.exe", "description": ""},
                    {"action": "Execute Command", "parameters": "C:\\Users\\Public\\factura_viewer.exe FACTURA20260187",
                     "description": "Shell function"}],
        "artifacts": ["extracted/vipermonkey/factura_viewer.exe"]})
    p = plan.propose(paths)
    assert p and p["names"][p["main"]] == "factura_viewer.exe" and p["arguments"] == "FACTURA20260187"


def test_lnk_target_from_the_idlist(tmp_path) -> None:
    from docutracex.parsers import shortcut
    iso = _sample("disk-images/sample_lnk_rundll32.iso")
    import pycdlib
    c = pycdlib.PyCdlib()
    c.open_fp(io.BytesIO(iso))
    b = io.BytesIO()
    c.get_file_from_iso_fp(b, joliet_path="/factura.pdf.lnk")
    p = tmp_path / "factura.pdf.lnk"
    p.write_bytes(b.getvalue())
    it = shortcut.analyze_lnk(p, p.name)
    assert it["target"] == "C:\\Windows\\System32\\rundll32.exe"
    assert it["command"] == "C:\\Windows\\System32\\rundll32.exe factlib.dll,Start"
