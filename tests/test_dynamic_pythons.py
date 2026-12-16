"""Several Pythons in the image: bytecode (.pyc, PyInstaller, py2exe, cx_Freeze) runs on the CPython of its version
(/opt/dtx/py/3.X, picked by the magic number); a version the image lacks says what to do; the checks list the
Pythons; a new python-build-standalone release the image lacks shows in the Sandbox tab. Stand-in interpreters
here (``pyroot``), the real ones when ``DTX_TEST_PYROOT`` points at a folder like /opt/dtx/py."""
from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_runs import Wsl
from test_dynamic_scripts import _run, env  # noqa: F401 - the fixture

from docutracex.dynamic import hardening, pyreleases, runs

ROOT = Path(__file__).resolve().parent.parent
NO_WSL = {"exe": "wsl.exe", "run": lambda a: (_ for _ in ()).throw(AssertionError("no WSL")),
          "long_run": lambda a: (_ for _ in ()).throw(AssertionError("no WSL"))}
HERE = "%d.%d" % sys.version_info[:2]


def _sample(name: str) -> bytes:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        return z.read(name, pwd=b"infected")


def _tools(env, **tools) -> None:  # noqa: F811
    m = env / "images" / "dtx-sandbox-1.json"
    info = json.loads(m.read_text())
    info["tools"].update(tools)
    m.write_text(json.dumps(info))


def _pyroot(tmp: Path, versions: dict[str, str]) -> Path:
    """<root>/<minor>/bin/python3 for each version: a stand-in that says which one ran, then runs the real
    interpreter given (or this one)."""
    root = tmp / "pyroot"
    for minor, real in versions.items():
        b = root / minor / "bin"
        b.mkdir(parents=True)
        p = b / "python3"
        p.write_text(f"#!/bin/sh\necho DTX-PYTHON-{minor}\nexec {real or sys.executable} \"$@\"\n")
        p.chmod(0o755)
    return root


def test_checks_list_the_pythons() -> None:
    c = {x["id"]: x for x in hardening.judge("@@xtools\npythons 3.14.6,3.8.20,3.10.20\n@@end\n")}
    assert c["tool:pythons"]["ok"] and c["tool:pythons"]["detail"] == "3.8.20, 3.10.20, 3.14.6"
    assert c["pin:pythons"]["warn"] and "3.9 missing" in c["pin:pythons"]["detail"]
    full = ",".join(hardening.PY_PINNED.values())
    c = {x["id"]: x for x in hardening.judge(f"@@xtools\npythons {full}\n@@end\n")}
    assert c["tool:pythons"]["ok"] and "pin:pythons" not in c
    c = {x["id"]: x for x in hardening.judge("@@xtools\npythons -\n@@end\n")}
    assert not c["tool:pythons"]["ok"] and c["tool:pythons"]["warn"] and "prepare_dtx.sh" in c["tool:pythons"]["fix"]
    assert "/opt/dtx/py/*/bin/python3" in hardening.SCRIPT


def test_image_pythons_old_and_new_images() -> None:
    assert runs.image_pythons({"tools": {"Python": "3.12"}}) == {"3.12": ""}            # an image from before
    got = runs.image_pythons({"tools": {"Python": "3.12", "Pythons": "3.8.20, 3.12.13, 3.14.6"}})
    assert got == {"3.8": "3.8", "3.12": "", "3.14": "3.14"}                          # winmock's own wins for 3.12
    assert runs.image_pythons(None) == {}


def test_prepare_script_pins_every_python() -> None:
    sh = (ROOT / "docutracex" / "dynamic" / "prepare_dtx.sh").read_text()
    assert f"PY27={hardening.PY_PINNED['2.7']}" in sh and "PY27_SHA256=" in sh     # 2.7: built from source
    for minor, full in hardening.PY_PINNED.items():
        if minor == "2.7":
            continue
        line = next(ln for ln in sh.splitlines() if ln.startswith(f"{minor}:{full}:"))
        parts = line.split(":")
        assert len(parts) == 5 and all(len(h) == 64 for h in parts[3:])
    assert "sha256sum -c" in sh and "/opt/dtx/py/$minor" in sh


def test_bytecode_runs_on_the_python_of_its_version(env, tmp_path, monkeypatch) -> None:  # noqa: F811
    import py_compile
    src = tmp_path / "factura.py"
    src.write_text("print('factura 2026-0187')\n")
    pyc = Path(py_compile.compile(str(src), cfile=str(tmp_path / "factura.pyc"))).read_bytes()
    assert runs.pyc_version(pyc) == HERE
    # winmock's Python is another version: the image's CPython of this one runs it
    _tools(env, winmock="1", Python="3.8" if HERE != "3.8" else "3.9", Pythons=f"3.9.25,{HERE}.0")
    monkeypatch.setitem(runs.PYTHON, "py", sys.executable)
    monkeypatch.setitem(runs.XTOOLS, "pyroot", str(_pyroot(tmp_path, {HERE: "", "3.9": ""})))
    w = Wsl()
    r = runs.execute(pyc, "factura.pyc", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe")
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    assert r["python"]["version"] == HERE and "runs as it is on the image's Python" in r["warnings"][0]
    assert f"DTX-PYTHON-{HERE}" in r["result"]["log"] and "factura 2026-0187" in r["result"]["log"]


def test_the_runner_says_when_the_python_is_missing(env, tmp_path, monkeypatch) -> None:  # noqa: F811
    import py_compile
    src = tmp_path / "factura.py"
    src.write_text("print('factura 2026-0187')\n")
    pyc = Path(py_compile.compile(str(src), cfile=str(tmp_path / "factura.pyc"))).read_bytes()
    _tools(env, winmock="1", Python="3.8" if HERE != "3.8" else "3.9", Pythons=f"{HERE}.0")
    monkeypatch.setitem(runs.PYTHON, "py", sys.executable)
    monkeypatch.setitem(runs.XTOOLS, "pyroot", str(tmp_path / "empty"))        # the manifest lies: not on disk
    w = Wsl()
    r = runs.execute(pyc, "factura.pyc", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe")
    text = json.dumps(r)
    assert f"Python {HERE} is not installed in this image" in text and "prepare_dtx.sh again" in text


def test_a_version_the_image_lacks(env, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setattr(runs, "pyc_source", lambda data, name: "")
    _tools(env, winmock="1", Python="3.12")                    # an image from before several Pythons
    out = runs.execute(_sample("python/sample_pyc_py38_dropper.pyc"), "factura.pyc", **NO_WSL)
    assert out["state"] == "not_supported"
    assert "Python 3.8 is not in this image" in out["error"] and "3.12" in out["error"]
    assert "prepare_dtx.sh again with the 'python' part" in out["error"]
    _tools(env, Pythons=",".join(hardening.PY_PINNED.values()))
    out = runs.execute(_sample("python/sample_pyc_future_magic.pyc"), "factura.pyc", **NO_WSL)
    assert out["state"] == "not_supported" and "not one DocuTraceX knows" in out["error"]
    assert "update DocuTraceX" in out["error"]
    _tools(env, Pythons=",".join(v for m, v in hardening.PY_PINNED.items() if m != "2.7"))
    out = runs.execute(_sample("python/sample_pyc_py27_dropper.pyc"), "factura.pyc", **NO_WSL)
    assert out["state"] == "not_supported" and "Python 2.7 is not in this image" in out["error"]
    assert "prepare_dtx.sh again with the 'python' part" in out["error"]


def test_py2exe_picks_its_python(env, monkeypatch) -> None:  # noqa: F811
    from docutracex.parsers import py2exe
    exe = _sample("windows-pe/sample_py2exe.exe")
    ver = py2exe.version(exe)
    _tools(env, winmock="1", Python="3.99", Pythons="")
    out = runs.execute(exe, "visor.exe", **NO_WSL)
    assert out["state"] == "not_supported" and f"Python {ver}" in out["error"]
    seen = {}
    monkeypatch.setattr(runs, "_execute", lambda data, name, **kw: seen.update(kw) or {"state": "done", "warnings": []})
    runs._run_python_bytecode(exe, "visor.exe", {"tools": {"Python": "3.99", "Pythons": f"{ver}.1"}})
    assert seen["python"] == ver


def test_static_warns_about_a_newer_python() -> None:
    from docutracex.parsers import python as pyparse
    blob = _sample("python/sample_pyc_future_magic.pyc")
    assert pyparse.newer_magic(blob) == 3660 and pyparse._pyc_version(blob) == "3.14+"
    assert pyparse._pyc_version(b"\x2b\x0e\r\n" + b"\0" * 12) == "3.14"            # 3627: 3.14 final
    assert pyparse._pyc_version(_sample("python/sample_pyc_py27_dropper.pyc")) == "2.7"
    assert not pyparse.newer_magic(_sample("python/sample_pyc_py38_dropper.pyc"))


def test_static_finding_for_a_newer_python(tmp_path) -> None:
    from docutracex.parsers import python as pyparse
    p = tmp_path / "factura_future.pyc"
    p.write_bytes(_sample("python/sample_pyc_future_magic.pyc"))
    res = pyparse.analyze(p, tmp_path / "none")
    f = [x for x in res["findings"] if x["rule"] == "py_pyc_newer_python"]
    assert f and "3660" in f[0]["detail"] and "update DocuTraceX" in f[0]["detail"]


RELEASE = {"tag_name": "20270301", "assets": [
    {"name": "cpython-3.15.0+20270301-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"},
    {"name": "cpython-3.16.0a1+20270301-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz"},
    {"name": "cpython-3.14.7+20270301-x86_64-unknown-linux-gnu-install_only.tar.gz"},
    {"name": "cpython-3.14.7+20270301-aarch64-unknown-linux-gnu-install_only.tar.gz"},
    {"name": "SHA256SUMS"}]}


def test_new_python_releases_are_noticed(monkeypatch) -> None:
    tag, latest = pyreleases.parse(RELEASE)
    assert tag == "20270301" and latest == {"3.15": "3.15.0", "3.14": "3.14.7"}          # no alpha
    full = {"tools": {"Python": "3.12", "Pythons": ",".join(hardening.PY_PINNED.values())}}
    assert pyreleases.missing(latest, full) == [{"minor": "3.15", "version": "3.15.0", "why": "new"}]
    old = {"tools": {"Python": "3.12"}}
    assert {m["minor"] for m in pyreleases.missing({}, old) if m["why"] == "image"} == set(hardening.PY_PINNED) - {"3.12"}
    monkeypatch.setenv("DOCUTRACEX_NO_UPDATE_CHECK", "1")
    pyreleases.reset()
    st = pyreleases.status(full, force=True, fetch=lambda: RELEASE, wait=True)
    assert st["release"] == "20270301" and "Python 3.15.0 is out" in st["notes"][0]
    pyreleases.reset()
    st = pyreleases.status(full)                       # check off, never checked: nothing to say, nothing fetched
    assert st["notes"] == [] and not st["checking"]
    pyreleases.reset()
    st = pyreleases.status(full, force=True, fetch=lambda: (_ for _ in ()).throw(OSError("offline")), wait=True)
    assert st["error"] == "offline" and st["notes"] == []


@pytest.mark.skipif(not os.environ.get("DTX_TEST_PYROOT"), reason="set DTX_TEST_PYROOT to a folder like /opt/dtx/py")
def test_winmock_on_every_real_python(env, tmp_path, monkeypatch) -> None:  # noqa: F811
    """winmock's Python adapter works on each CPython of the image (3.8 has no str.removesuffix, …)."""
    real = Path(os.environ["DTX_TEST_PYROOT"])
    vers = sorted(p.name for p in real.iterdir() if (p / "bin" / "python3").is_file())
    assert vers
    monkeypatch.setitem(runs.PYTHON, "py", sys.executable)
    monkeypatch.setitem(runs.XTOOLS, "pyroot", str(real))
    loader = _sample("python/sample_py_ctypes_loader.py")
    for v in vers:
        import subprocess
        out = tmp_path / f"out{v}"
        out.mkdir()
        (tmp_path / "sync.py").write_bytes(loader)
        subprocess.run([str(real / v / "bin" / "python3"), "-I", str(runs.WINMOCK), "py", str(tmp_path / "sync.py"),
                        str(out)], check=True, capture_output=True, timeout=120)
        apis = [e["api"] for e in json.loads((out / "events.json").read_text())["events"]]
        assert "kernel32.CreateThread" in apis and "kernel32.WriteProcessMemory" in apis, (v, apis)
    if "3.8" in vers:                                     # the 3.8 sample end to end on its own Python
        _tools(env, winmock="1", Python=HERE, Pythons=",".join(f"{v}.0" for v in vers))
        w = Wsl()
        r = runs.execute(_sample("python/sample_pyc_py38_dropper.pyc"), "factura.pyc", run=w.run,
                         popen=w.popen(env / "stub"), exe="wsl.exe")
        assert r["state"] == "done" and r["python"]["version"] == "3.8", r["error"]


@pytest.mark.skipif(not Path("/opt/dtx/py/2.7/bin/python2.7").is_file() and not os.environ.get("DTX_TEST_PY27"),
                    reason="CPython 2.7 is not built here (prepare_dtx.sh builds it in /opt/dtx/py/2.7)")
def test_python27_bytecode_on_winmock27(env, monkeypatch) -> None:  # noqa: F811
    """2.7 bytecode runs on CPython 2.7 under winmock27 (winmock's recorders in Python 2): ctypes.windll memory and
    threads on the model, the network, processes and written files recorded."""
    root = Path(os.environ.get("DTX_TEST_PY27") or "/opt/dtx/py")
    monkeypatch.setitem(runs.XTOOLS, "pyroot", str(root))
    _tools(env, winmock="1", Python=HERE, Pythons="2.7.18")
    r, t = _run(env, _sample("python/sample_pyc_py27_winapi.pyc"), "factura27.pyc")
    assert r["result"]["tool"] == "winmock" and r["python"]["version"] == "2.7", r["result"].get("log")
    assert "bytecode runs as it is on the image's Python 2.7" in r["warnings"][0]
    assert any(n["url"] == "http://cdn-update.example.net/factura-2026-0187.bin" for n in t["network"])
    apis = [c["api"] for c in t["calls"]]
    assert "kernel32.VirtualAlloc" in apis and "kernel32.CreateThread" in apis
    ct = next(c for c in t["calls"] if c["api"] == "kernel32.CreateThread")
    assert "would run 31 bytes of code (not run" in ct["note"]
    assert any(str(f["path"]).endswith("factura_2026-0187.txt") for f in t["files"])
    assert any(p["command_line"] == "cmd.exe /c echo Factura 2026-0187" for p in t["processes"])
