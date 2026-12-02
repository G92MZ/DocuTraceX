"""A program run with its command line, and the files of a set given back the names the program asks for."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
import binkit as bk
from test_dynamic_runs import Wsl

from docutracex.dynamic import images, runs, setnames, trace

OK = b"\xb8\x01\x00\x00\x00\xc2\x0c\x00"
EXE = bk.pe(gui=False, imports={"factlib.dll": ["RunScript"], "vcruntime140.dll": ["memset"],
                                "kernel32.dll": ["ExitProcess"]})
LIB = bk.pe(dll=True, gui=False, exports=["RunScript"], export_name="factlib.dll", code=OK, reloc=True)
SCRIPT = b"-- inert factura 2026-0187\n"


def test_internal_name_and_imports() -> None:
    assert setnames.internal_name(LIB) == "factlib.dll"
    assert setnames.internal_name(EXE) == "" and setnames.internal_name(b"MZ junk") == ""
    assert [i.lower() for i in setnames.imports(EXE)] == ["factlib.dll", "vcruntime140.dll", "kernel32.dll"]


def test_names_come_back_from_the_files_and_the_command_line() -> None:
    comps, notes, missing = setnames.fix(EXE, [("drop_5ca1ab1e.exe", LIB), ("5ca1ab1e_FACTURA20260187", SCRIPT)],
                                         '"FACTURA20260187" /quiet')
    assert [n for n, _b in comps] == ["factlib.dll", "FACTURA20260187"]
    assert len(notes) == 2 and "internal name" in notes[0] and "command line" in notes[1]
    assert missing == ["vcruntime140.dll"]                      # kernel32 is Windows'; the runtime is not
    # a hash prefix alone is enough when the main file imports that name
    comps, _n, missing = setnames.fix(EXE, [("0f0f0f0f_factlib.dll", LIB)])
    assert comps[0][0] == "factlib.dll" and "factlib.dll" not in missing


def test_a_fitting_name_is_never_changed() -> None:
    # side-loading: a DLL called version.dll whose internal name is another one keeps the name it was given
    side = bk.pe(dll=True, gui=False, exports=["GetFileVersionInfoW"], export_name="evil.dll", code=OK, reloc=True)
    host = bk.pe(gui=False, imports={"version.dll": ["GetFileVersionInfoW"]})
    comps, notes, missing = setnames.fix(host, [("version.dll", side)])
    assert comps[0][0] == "version.dll" and not notes and not missing
    # no clash: a second copy does not take a name already in the set
    comps, _n, _m = setnames.fix(EXE, [("factlib.dll", LIB), ("copy.exe", LIB)])
    assert [n for n, _b in comps] == ["factlib.dll", "copy.exe"]


def test_command_line_is_the_sample_in_its_folder() -> None:
    src = runs.INSIDE.read_text()
    block = "import re as _re\n" + src[src.index("# ---- set of files (begin)"):src.index("# ---- set of files (end)")]
    g: dict = {}
    exec(compile(block, "inside-set", "exec"), g)  # noqa: S102
    assert g["command_line"]("CUSTOM name?.exe", "FACTURA20260187 /q") == \
        '"C:\\Users\\Public\\Downloads\\CUSTOM name_.exe" FACTURA20260187 /q'


STUB = '''
import json
class _Mod:
    def get_exports(self):
        return []
class Speakeasy:
    def __init__(self, config=None, exit_event=None):
        self.config = config
    def load_module(self, data=None, filename=None, path=None):
        return _Mod()
    def run_module(self, m):
        pass
    def get_json_report(self):
        return json.dumps({"runs": [{"events": []}], "process": self.config.get("process")})
    def create_file_archive(self):
        return b""
'''


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    images.set_images_dir(str(tmp_path / "images"))
    stub = tmp_path / "stub" / "speakeasy"
    stub.mkdir(parents=True)
    (stub / "__init__.py").write_text(STUB)
    (stub / "config.py").write_text("def get_default_config_dict():\n    return {'limits': {}, 'modules': {'user': []}}\n")
    tar = tmp_path / "images" / "dtx-sandbox-1.tar"
    tar.write_bytes(b"image")
    tar.with_suffix(".json").write_text(json.dumps({"distro": "dtx-sandbox", "file": tar.name, "path": str(tar),
                                                    "sha256": hashlib.sha256(b"image").hexdigest(),
                                                    "created": "2026-12-02T00:00:00Z"}))
    return tmp_path


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_run_uses_the_arguments(env) -> None:
    w = Wsl()
    r = runs.execute(EXE, "factura_runner.exe", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe",
                     arguments="  FACTURA20260187   /quiet ")
    assert r["state"] == "done", (r["error"], r["stderr"][-800:])
    assert r["result"]["report"]["process"] == {
        "command_line": '"C:\\Users\\Public\\Downloads\\factura_runner.exe" FACTURA20260187 /quiet',
        "current_dir": "C:\\Users\\Public\\Downloads"}
    assert r["result"]["arguments"] == "FACTURA20260187 /quiet"
    assert any("factlib.dll" in x and "not in the set" in x for x in r["warnings"])
    assert any("vcruntime140.dll" in x and "Visual C++ runtime" in x for x in r["warnings"])
    t = trace.build(r["result"], env / "t")
    assert t["arguments"] == "FACTURA20260187 /quiet"


def test_unclosed_quote_is_refused(env) -> None:
    w = Wsl()
    r = runs.execute(EXE, "factura_runner.exe", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe",
                     arguments='"FACTURA2026')
    assert r["state"] == "failed" and "quote" in r["error"] and not any(c[0] == "--import" for c in w.calls)
