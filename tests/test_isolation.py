"""The analysis in a Windows AppContainer (``docutracex/isolation.py``). What only Windows can say runs on Windows."""

from __future__ import annotations

import ctypes
import contextlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from docutracex import appsettings, isolate_launch, isolation
from docutracex.config import settings
from docutracex.storage import read_json, write_json

win = pytest.mark.skipif(os.name != "nt", reason="AppContainer is of Windows")


@pytest.fixture()
def case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("DOCUTRACEX_PYTHON", sys.executable)
    monkeypatch.delenv("DOCUTRACEX_ISOLATION", raising=False)
    monkeypatch.setattr(isolation, "_STATE", {})
    root = tmp_path / "cases" / "20261223-000000-abcdef12"
    (root / "results").mkdir(parents=True)
    write_json(root / "case.json", {"analysis_id": root.name, "original": {"filename": "a.txt", "hashes": {"sha256": "a" * 64}}})
    return root


def test_sids_are_the_ones_of_windows() -> None:
    assert isolate_launch.package_sid("DocuTraceX.x").startswith("S-1-15-2-") and isolate_launch.package_sid("A") == isolate_launch.package_sid("a")
    assert isolate_launch.package_sid("a").count("-") == 10 and isolate_launch.capability_sid("a").count("-") == 12
    if os.name == "nt":
        u, a = ctypes.WinDLL("userenv"), ctypes.WinDLL("advapi32")
        sid, text = ctypes.c_void_p(), ctypes.c_wchar_p()
        assert u.DeriveAppContainerSidFromAppContainerName("DocuTraceX.Case-1", ctypes.byref(sid)) == 0
        assert a.ConvertSidToStringSidW(sid, ctypes.byref(text)) and text.value == isolate_launch.package_sid("DocuTraceX.Case-1")


def test_modes(case: Path) -> None:
    assert isolation.mode() == "on"
    assert isolation.set_mode("required") == "required" == isolation.mode()
    with pytest.raises(ValueError):
        isolation.set_mode("maybe")
    isolation._STATE.update(ok=False, why="the reason")
    if os.name != "nt":
        assert not isolation.supported()
    with pytest.raises(isolation.Unavailable):
        isolation.start(["x"], case)
    isolation.set_mode("on")
    assert isolation.start(["x"], case) is None and not isolation.usable()
    isolation.note(case, False)
    said = read_json(case / "case.json")["analysis"]["isolation"]
    assert said["used"] is False and said["why"]
    isolation.note(case, True)
    assert read_json(case / "case.json")["analysis"]["isolation"] == {"used": True}


def test_only_the_launcher_says_it_failed() -> None:
    f = isolation.FAILED + "no such privilege\nmore"
    assert isolation.failed(isolation.RC_FAILED, "x\n" + f) == "no such privilege"
    assert isolation.failed(1, f) is None and isolation.failed(isolation.RC_FAILED, "crash") is None


def test_settings_go_in_without_secrets(case: Path, tmp_path: Path) -> None:
    data = appsettings.load()
    data.update(abusech={"auth_key": "secreto-1"}, reputation={"vt_key": "secreto-2"}, email={"own_domains": ["empresa.example"], "brands": []})
    appsettings.save(data)
    isolation._config_copy(tmp_path / "copy")
    text = (tmp_path / "copy" / "settings.json").read_text()
    assert "secreto" not in text and "dpapi:" not in text and "empresa.example" in text


def test_links_are_removed(case: Path, tmp_path: Path) -> None:
    out = tmp_path / "outside"
    out.mkdir()
    (out / "keep.txt").write_text("x")
    (case / "extracted" / "a").mkdir(parents=True)
    (case / "extracted" / "a" / "real.txt").write_text("x")
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(case / "extracted" / "a" / "way"), str(out)], check=True, capture_output=True)
        assert isolation.sweep(case) == [r"extracted\a\way"]
    else:
        (case / "extracted" / "a" / "way").symlink_to(out)
        (case / "extracted" / "a" / "file").symlink_to(out / "keep.txt")
        assert sorted(isolation.sweep(case)) == ["extracted/a/file", "extracted/a/way"]
    assert (out / "keep.txt").is_file() and (case / "extracted" / "a" / "real.txt").is_file()


def test_results_of_the_same_file_only(case: Path) -> None:
    """The caches: from the other cases for this very file, and back under its hash only."""
    sha, other = "a" * 64, "b" * 64
    base = case.parent
    (base / ".tools_cache" / "aa").mkdir(parents=True)
    (base / ".tools_cache" / "aa" / f"{sha}.capa.json").write_text("{}")
    isolation.seed(case)
    assert (case / ".tools_cache" / "aa" / f"{sha}.capa.json").is_file()
    for n, text in ((f"{sha}.floss.json", "{}"), (f"{other}.floss.json", "{}"), (f"{sha}.bin.viv", "pickle"), (f"{sha}.bad.json", "no")):
        (case / ".tools_cache" / "aa" / n).write_text(text)
    isolation.share(case)
    assert sorted(p.name for p in (base / ".tools_cache" / "aa").iterdir()) == [f"{sha}.capa.json", f"{sha}.floss.json"]


def test_compared_with_other_cases_outside(case: Path) -> None:
    other = case.parent / "20261222-000000-00000000"
    other.mkdir()
    from docutracex.c2 import correlate
    cfg = {"family": "X", "object": "o", "c2": ["c2.example:443"], "summary": {}}
    correlate.relate_and_index(case.parent, other.name, [dict(cfg)])
    write_json(case / "results" / "c2.json", {"configs": [dict(cfg)], "findings": []})
    isolation.pending(case, "c2", {"partial": False})
    isolation.compare(case)
    assert read_json(case / "results" / "c2.json")["configs"][0]["related"][0]["case"] == other.name
    assert not (case / "results" / isolation.PENDING).exists()


def test_background_jobs_only_on_files_of_the_case(case: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import flossbg
    asked = []
    monkeypatch.setattr(flossbg, "_start_floss", lambda root, path, *a, **k: asked.append(path.name))
    (case / "original").mkdir()
    write_json(case / "results" / flossbg.REQUESTS, [
        {"kind": "floss", "id": "1", "path": str(case / "original" / "a.exe"), "name": "a", "sha256": "a"},
        {"kind": "floss", "id": "2", "path": str(case / ".." / "x.exe"), "name": "x", "sha256": "x"}])
    flossbg.launch_deferred(case)
    assert asked == ["a.exe"]


@win
def test_what_the_container_can_do(case: Path) -> None:
    st = isolation.check()
    assert st["ok"], st
    assert all(st["seen"][k] is True for k in ("case", "tmp", "tools")), st
    assert all(st["seen"][k] is not True for k in ("config", "profile", "network")), st


def test_the_desk_answers_one_question_about_its_own_case(case: Path, tmp_path: Path, monkeypatch) -> None:
    """The signature of a file of the case. Another folder, a link, another question: no answer, and nothing is looked at."""
    from docutracex.parsers import authenticode
    seen: list[Path] = []
    monkeypatch.setattr(authenticode, "verify", lambda p, content_digest_algorithm="": seen.append(p) or {"status": "Valid"})
    run = tmp_path / "run"
    for d in ("tmp", "ask", "answers"):
        (run / d).mkdir(parents=True)
    root = case.resolve()
    (root / "a.exe").write_bytes(b"MZ")
    outside = tmp_path / "secret.exe"
    outside.write_bytes(b"MZ")
    names = [str(outside), str(root / ".." / "secret.exe"), str(root), str(root / "no.exe"), "a.exe", r"\\files.example\x\a.exe", 7, None]
    with contextlib.suppress(OSError):
        os.symlink(outside, root / "link.exe")
        os.symlink(tmp_path, root / "dir", target_is_directory=True)
        names += [str(root / "link.exe"), str(root / "dir" / "secret.exe")]
    desk = isolation.Desk(run, root)
    try:
        assert all(desk.answer({"what": "signature", "file": n, "digest": ""}) is None for n in names) and not seen
        assert desk.answer({"what": "read", "file": str(root / "a.exe"), "digest": ""}) is None
        assert desk.answer({"what": "signature", "file": str(root / "a.exe"), "digest": "x" * 99}) is None and not seen
        monkeypatch.setenv(isolation.ENV, str(root))
        monkeypatch.setenv(isolation.ENV_DESK, str(run))
        (run / "ask" / ("0" * 16 + ".json")).write_text("[")
        assert isolation.ask("signature", file=str(root / "a.exe"), digest="sha256") == {"status": "Valid"}
        assert isolation.ask("other", file=str(root / "a.exe"), digest="") is None and seen == [root / "a.exe"]
    finally:
        desk.close()


def test_the_desk_starts_kuna_only_with_the_options_it_knows(case: Path, tmp_path: Path, monkeypatch) -> None:
    from docutracex.codeanalysis import kuna
    ok = ["decompile-all", "--json", "--omit", "line_mappings,types", "--max-fn-seconds", "30", "--addr", "0x401000", "--deobfuscate", "devirtualize"]
    assert kuna._valid(ok) and kuna._valid(["decompile-project", "--max-fn-seconds", "30"])
    for bad in (["decompile-all", "-o", "x"], ["decompile-all", "--addr"], ["decompile-all", "--addr", "0x1 --json"], ["fid"], [], "decompile-all",
                ["decompile-all", "--decomp-dbg", "a"], ["decompile-project", "--addr", "0x1"], ["decompile-all", "other.exe"], ["decompile-all", 7]):
        assert not kuna._valid(bad), bad
    tool = tmp_path / "kuna.py"
    tool.write_text("import sys, os\nprint('|'.join(os.path.basename(a) for a in sys.argv[1:]))\n"
                    "if '-o' in sys.argv: open(os.path.join(sys.argv[-1], 'a.c'), 'w').write('int main;')\n")
    root = case.resolve()
    (root / "a.exe").write_bytes(b"MZ")
    run = tmp_path / "run"
    for d in ("tmp", "ask", "answers"):
        (run / d).mkdir(parents=True)
    from docutracex import proctools
    start = proctools.run_bounded
    monkeypatch.setattr(kuna, "executable", lambda: Path(sys.executable))
    monkeypatch.setattr(kuna, "_dir", lambda: tmp_path)
    monkeypatch.setattr(proctools, "run_bounded", lambda cmd, *a, **k: start([cmd[0], str(tool), *cmd[1:]], *a, **k))
    desk = isolation.Desk(run, root)
    try:
        monkeypatch.setenv(isolation.ENV, str(root))
        monkeypatch.setenv(isolation.ENV_DESK, str(run))
        r = kuna._run(["decompile-all", str(root / "a.exe"), "--json"], 30)
        assert r is not None and r.returncode == 0 and r.stdout.strip() == "decompile-all|a.exe|--json"
        r = kuna._run(["decompile-project", str(root / "a.exe"), "-o", str(tmp_path / "out"), "--max-fn-seconds", "5"], 30)
        assert r is not None and (tmp_path / "out" / "a.c").read_text() == "int main;"
        assert kuna._run(["decompile-all", str(tmp_path / "kuna.py"), "--json"], 30) is None          # not of its case
    finally:
        desk.close()


def test_upx_is_asked_outside_and_its_file_comes_back(case: Path, tmp_path: Path, monkeypatch) -> None:
    from docutracex.parsers import unpack
    root, run = case.resolve(), tmp_path / "run"
    for d in ("tmp", "ask", "answers"):
        (run / d).mkdir(parents=True)
    (root / "a.exe").write_bytes(b"MZpacked")
    monkeypatch.setattr(unpack, "upx_for_container", lambda src, out, stop: (out.write_bytes(src.read_bytes()[2:]), {"rc": 0})[1])
    desk = isolation.Desk(run, root)
    try:
        monkeypatch.setenv(isolation.ENV, str(root))
        monkeypatch.setenv(isolation.ENV_DESK, str(run))
        assert unpack._upx(Path("upx"), root / "a.exe", tmp_path / "b.exe")["rc"] == 0 and (tmp_path / "b.exe").read_bytes() == b"packed"
        assert unpack._upx(Path("upx"), tmp_path / "b.exe", tmp_path / "c.exe")["rc"] is None and not (tmp_path / "c.exe").exists()
        assert isolation.answered("../case.json") is None and isolation.answered("0" * 16 + ".png") is None
    finally:
        desk.close()


@win
def test_a_program_inside(case: Path) -> None:
    """Exit code, output, its own case and not another's, no secret in its environment, processes and pools inside."""
    other = case.parent / "20261222-000000-00000000"
    other.mkdir()
    (other / "case.json").write_text("{}")
    code = """
import os, sys, json, subprocess
from concurrent.futures import ProcessPoolExecutor
from docutracex import isolation
if __name__ == "__main__":
    isolation.enter()
    out = {"key": os.environ.get("DOCUTRACEX_VT_KEY")}
    try: open(sys.argv[1]).read(); out["other"] = True
    except OSError as e: out["other"] = type(e).__name__
    with ProcessPoolExecutor(2) as ex: out["pool"] = list(ex.map(abs, [-1, -2]))
    out["child"] = subprocess.run([sys.executable, "-c", "print(7)"], capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
    import tempfile
    from docutracex.codeanalysis import case as cc, rz
    with tempfile.TemporaryDirectory() as d: out["tmp"] = open(os.path.join(d, "x"), "w").write("x")
    with rz.exclusive(cc.lock_path(None), 5): out["turn"] = True
    print(json.dumps(out)); sys.stdout.flush()
    os._exit(0xC0000005 - 2**32)
"""
    f = case / "p.py"
    f.write_text(code)
    env = dict(os.environ, DOCUTRACEX_VT_KEY="secreto", PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    run = isolation.Run([sys.executable, str(f), str(other / "case.json")], case, env)
    try:
        r = subprocess.run(run.cmd, env=run.env, capture_output=True, text=True, timeout=120)
    finally:
        run.close()
    said = json.loads(r.stdout.strip().splitlines()[-1]) if r.stdout.strip() else r.stderr
    assert said == {"key": None, "other": "PermissionError", "pool": [1, 2], "child": "7", "tmp": 1, "turn": True}, (said, r.stderr[-1500:])
    assert r.returncode & 0xFFFFFFFF == 0xC0000005 and not run.dir.exists()


@win
def test_an_analysis_is_isolated(case: Path) -> None:
    import io

    from docutracex import analyze
    from docutracex.cases import create_case
    assert isolation.check()["ok"]
    cid = create_case(io.BytesIO(b"var a = 'http://cdn-update.example.net/x';\r\n"), "factura.js", cases_dir=case.parent)["analysis_id"]
    env_py = settings.portable_python
    settings.portable_python = lambda: Path(sys.executable)  # type: ignore[method-assign]
    try:
        proc = analyze._isolated([sys.executable, "-m", "docutracex.analyze", str(case.parent / cid)], case.parent / cid, 300, None)
    finally:
        settings.portable_python = env_py  # type: ignore[method-assign]
    assert proc.returncode == 0, proc.stderr[-2000:]
    m = read_json(case.parent / cid / "case.json")
    assert m["analysis"]["isolation"] == {"used": True} and m["state"].startswith("completed")
