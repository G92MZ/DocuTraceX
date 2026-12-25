"""XLMMacroDeobfuscator without distutils (Python 3.12+), and ViperMonkey runs that end without a result."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def test_xlm_imports_without_distutils() -> None:
    """Hide distutils (as on Python 3.12+ without setuptools' shim) and import the tool through the parser."""
    pytest.importorskip("XLMMacroDeobfuscator")
    code = textwrap.dedent('''
        import sys, importlib.abc
        class Block(importlib.abc.MetaPathFinder):
            def find_spec(self, name, path=None, target=None):
                if name == "distutils" or name.startswith("distutils.") or name == "_distutils_hack":
                    raise ModuleNotFoundError("No module named 'distutils'")
                return None
        for k in [k for k in sys.modules if k.startswith("distutils")]:
            del sys.modules[k]
        sys.meta_path.insert(0, Block())
        from docutracex.parsers import xlm
        r = xlm.analyze(__import__("pathlib").Path("nonexistent.xlsm"))
        print("AVAILABLE", r["available"], r.get("error"))
        from distutils.util import strtobool
        assert strtobool("yes") == 1 and strtobool("off") == 0
    ''')
    r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert "AVAILABLE True" in r.stdout, r.stdout + r.stderr


def test_vmonkey_no_result_reason() -> None:
    from docutracex.parsers import vipermonkey as vm
    assert vm._no_result_reason({"stdout": "...\nNo VBA macros found.\n"}) == "no VBA macros found"
    rec = {"stdout": "FILE: x.doc\n", "stderr": "INFO  start\nERROR    VBA looks corrupted. Not analyzing.\n"}
    assert vm._no_result_reason(rec).startswith("the VBA looks corrupted")
    assert vm._no_result_reason({}) == "ViperMonkey stopped without a result"
    # the macro echoed in the output is not a reason ("On Error GoTo 0" was shown as one)
    rec = {"output": "TRACING VBA CODE\n  On Error GoTo 0\n  Err.Raise 5\n", "stderr": "",
           "returncode": 0}
    assert vm._no_result_reason(rec) == "ViperMonkey stopped without a result"
    rec = {"output": "  On Error GoTo 0\n", "stderr": "ERROR    Emulation time exceeded.\n"
           "ERROR    The ViperMonkey emulation time limit was exceeded. Aborting analysis.\n"}
    assert vm._no_result_reason(rec).startswith(f"time limit ({vm.EMULATION_MINUTES} min) reached") and vm.EMULATION_MINUTES == 5
    rec = {"stderr": "ERROR    Something odd happened\n"}
    assert vm._no_result_reason(rec) == "Something odd happened"
    rec = {"stderr": "Traceback (most recent call last):\n  File x\nKeyError: 'foo'\n", "returncode": 1}
    assert vm._no_result_reason(rec) == "KeyError: 'foo'"


def test_vmonkey_failed_emulation_is_not_an_ioerror(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex.config import settings
    from docutracex.parsers import vipermonkey as vm
    exe = tmp_path / "pypy.exe"
    exe.write_text("")
    monkeypatch.setattr(type(settings), "pypy_python", lambda self: exe)
    seen = {}

    def fake_run(cmd, label, timeout=None, cwd=None, **kw):  # noqa: ANN001, ANN003, ANN202
        seen["env"] = kw.get("extra_env")
        seen["launcher"] = Path(cmd[1])
        seen["file"] = cmd[-1]
        out = Path(cmd[cmd.index("-o") + 1])
        seen["prefilled"] = out.read_text()                 # the empty object is there before it runs
        return {"returncode": 0, "output": "FILE: x\n", "stderr": "ERROR    VBA looks corrupted. Not analyzing.\n"}
    monkeypatch.setattr(vm.toolrun, "run", fake_run)
    doc = tmp_path / "x.doc"
    doc.write_bytes(b"\xd0\xcf\x11\xe0")
    r = vm.analyze(doc, tmp_path / "ex")
    assert seen["prefilled"] == "{}"
    assert seen["launcher"].name == "_dtx_vmonkey.py" and seen["env"]["DTX_VM_TMP"].endswith("tmp")
    assert seen["file"].endswith("/x.doc") and "\\" not in seen["file"]          # its folder is what goes before the last "/"
    assert r["status"] == "ok" and r["emulation"] == "no_result"
    assert r["step_note"].startswith("no emulation result: the VBA looks corrupted")


def test_vmonkey_keeps_what_a_macro_drops(tmp_path: Path) -> None:
    """With the real ViperMonkey (the ``isolation`` workflow installs it on Windows)."""
    from docutracex.config import settings
    from docutracex.parsers import vipermonkey as vm
    if settings.pypy_python() is None:
        pytest.skip("ViperMonkey not provisioned")
    r = vm.analyze(ROOT / "samples" / "excel" / "sample.xls", tmp_path / "extracted")
    assert r["status"] == "ok_with_findings", r.get("step_note") or r.get("error")
    assert any(a["action"] == "Dropped File Hash" for a in r["actions"])
    assert r["artifacts"] and all((tmp_path / a).is_file() for a in r["artifacts"])


def test_launcher_maps_tmp_paths(tmp_path: Path) -> None:
    """ViperMonkey's /tmp/tmp_excel_file_N lands in the analysis' temp folder (forced here: on any OS)."""
    import os
    fake = tmp_path / "pkg" / "vipermonkey"
    fake.mkdir(parents=True)
    (fake / "__init__.py").write_text("")
    (fake / "vmonkey.py").write_text(
        "import os, shutil, sys\n"
        "p = '/tmp/tmp_excel_file_123'\n"
        "f = open(p, 'wb'); f.write(b'xls'); f.close()\n"
        "assert os.path.exists(p) and os.path.isfile(p)\n"
        "print('WROTE', sys.argv[1:])\n"
        "os.remove(p)\n"
        "assert not os.path.exists(p)\n")
    launcher = tmp_path / "_dtx_vmonkey.py"
    launcher.write_text((ROOT / "docutracex" / "parsers" / "_vmonkey_launch.py").read_text())
    vtmp = tmp_path / "vtmp"
    env = {**os.environ, "DTX_VM_TMP": str(vtmp), "DTX_VM_TMP_FORCE": "1", "PYTHONPATH": str(tmp_path / "pkg")}
    marker = vtmp / "tmp_excel_file_123"
    r = subprocess.run([sys.executable, str(launcher), "-s", "x.doc"], cwd=tmp_path, env=env,
                       capture_output=True, text=True, timeout=60)
    assert "WROTE ['-s', 'x.doc']" in r.stdout, r.stdout + r.stderr
    assert vtmp.is_dir() and not marker.exists()                      # written there, then removed there


def test_launcher_keeps_the_emulation_when_a_copy_is_still_open(tmp_path: Path) -> None:
    """Windows refuses to delete an open file, and PyPy closes late: it cost the whole emulation of .xlsm and .pptm.
    The refusal is simulated, so this holds on any system. A missing file or one of somebody else still fails."""
    import os
    fake = tmp_path / "pkg" / "vipermonkey"
    fake.mkdir(parents=True)
    (fake / "__init__.py").write_text("")
    (fake / "vmonkey.py").write_text(
        "import inspect, os, sys, tempfile\n"
        "f = tempfile.NamedTemporaryFile(delete=False); f.write(b'PK'); f.flush()\n"
        "print('IN', os.path.realpath(os.path.dirname(f.name)) == os.path.realpath(os.environ['DTX_VM_TMP']))\n"
        "os.remove(f.name)\n"
        "print('KEPT', os.path.exists(f.name))\n"
        "for p in (f.name + '.none', os.environ['OTHER']):\n"
        "    try:\n"
        "        os.remove(p); print('NO ERROR')\n"
        "    except OSError:\n"
        "        print('REFUSED')\n"
        "def deep(n):\n"
        "    return deep(n - 1) if n else len(inspect.getouterframes(inspect.currentframe()))\n"
        "print('DEPTH', deep(30) - deep(10))\n")
    launcher = tmp_path / "_dtx_vmonkey.py"
    deny = ("import os\n_real = os.remove\ndef _deny(p, *a, **k):\n    if os.path.exists(p):\n"
            "        raise OSError(13, 'being used by another process')\n    return _real(p, *a, **k)\n"
            "os.remove = os.unlink = _deny\n")
    launcher.write_text(deny + (ROOT / "docutracex" / "parsers" / "_vmonkey_launch.py").read_text())
    other = tmp_path / "other.txt"
    other.write_text("x")
    env = {**os.environ, "DTX_VM_TMP": str(tmp_path / "vtmp"), "OTHER": str(other), "PYTHONPATH": str(tmp_path / "pkg")}
    r = subprocess.run([sys.executable, str(launcher)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert r.stdout.split("\n")[:5] == ["IN True", "KEPT True", "REFUSED", "REFUSED", "DEPTH 20"], r.stdout + r.stderr
