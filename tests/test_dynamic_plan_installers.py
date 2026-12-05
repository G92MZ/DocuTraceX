"""'As the dropper runs it' for installers unpacked statically (Inno Setup [Run], NSIS Exec) and for a shell
script that writes a Linux program and runs it."""
from __future__ import annotations

import io
import zipfile
from pathlib import Path

from docutracex import analyze, cases
from docutracex.config import settings
from docutracex.dynamic import plan
from docutracex.storage import CasePaths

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


def test_inno_and_nsis_script_lines() -> None:
    assert plan.inno_runs('[Run]\nFilename: "{app}\\a b.exe"; Parameters: "-x ""{tmp}\\c.dat"""; Flags: nowait\n'
                          '[Code]\nFilename: "x.exe"\n') == ['"{app}\\a b.exe" -x "{tmp}\\c.dat"']
    assert plan.nsis_runs("  nsExec::Exec /TIMEOUT=500 '\"$INSTDIR\\a.exe\" -q'\n"
                          '  ExecShell "open" "$INSTDIR\\b.exe" "--id 7"\n') == ['"$INSTDIR\\a.exe" -q',
                                                                              "$INSTDIR\\b.exe --id 7"]


def test_inno_run_set(tmp_path, monkeypatch) -> None:
    paths = _analysed(tmp_path, monkeypatch, _sample("archives/sample_inno_run_set.zip"), "setup_parts.zip")
    p = plan.propose(paths)
    assert p and p["why"].startswith("the installer (install_script.iss) runs it: ")
    assert p["names"][p["main"]] == "factura_viewer.exe" and p["arguments"] == "FACTURA20260187"
    assert {"factlib.dll", "leeme.txt"} <= set(p["names"].values())


def test_nsis_exec_set(tmp_path, monkeypatch) -> None:
    paths = _analysed(tmp_path, monkeypatch, _sample("archives/sample_nsis_exec_set.zip"), "setup_parts.zip")
    p = plan.propose(paths)
    assert p and p["why"].startswith("the installer ([NSIS].nsi) runs it: ")
    assert p["names"][p["main"]] == "factlib.dll" and p["export"] == "Start" and p["arguments"] == ""


def test_shell_script_writes_and_runs_an_elf(tmp_path, monkeypatch) -> None:
    paths = _analysed(tmp_path, monkeypatch, _sample("other-scripts/sample_sh_drop_run_elf.sh"), "sync.sh")
    p = plan.propose(paths)
    assert p and p["why"].startswith("the script launches it: /tmp/.factura_sync")
    assert p["names"][p["main"]] == "factura_sync" and p["files"][0]["pe"] == "elf"
    assert p["arguments"] == "--id FACTURA20260187"


def test_qiling_gets_the_arguments(monkeypatch) -> None:
    """An ELF run passes the command line to Qiling as argv (as the dropper runs it)."""
    import sys
    import types

    from docutracex.dynamic import runs
    seen: dict = {}

    class Q:
        def __init__(self, argv, rootfs, verbose=None) -> None:
            seen["argv"], seen["rootfs"] = argv, rootfs
            self.log = types.SimpleNamespace(addHandler=lambda h: None)

        def emu_stop(self) -> None: ...

        def run(self, timeout=0) -> None: ...
    monkeypatch.setitem(sys.modules, "qiling", types.SimpleNamespace(Qiling=Q))
    monkeypatch.setitem(sys.modules, "qiling.const", types.SimpleNamespace(QL_VERBOSE=types.SimpleNamespace(DEFAULT=0)))
    src = runs.INSIDE.read_text()
    block = src[src.index("def run_qiling():"):src.index("# ---- extended mode")]
    elf = b"\x7fELF\x02" + b"\x00" * 13 + b"\x3e\x00"
    g: dict = {"SAMPLE": elf, "ROOTFS": {(0x3E, 2): "x8664_linux"}, "STATE": {}, "STOPPERS": [],
               "CFG": {"name": "factura_sync", "timeout": 1, "max_api_calls": 10,
                       "arguments": '--id "FACTURA 20260187"'}}
    exec(compile(block, "inside-qiling", "exec"), g)  # noqa: S102
    assert g["run_qiling"]()["tool"] == "qiling"
    assert seen["argv"][0].endswith("factura_sync") and seen["argv"][1:] == ["--id", "FACTURA 20260187"]
