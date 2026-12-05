"""Simulated network responses: the analyst's files answer the sample's downloads in the emulator."""
from __future__ import annotations

import base64
import io
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_crt import _real
from test_js_techniques import _ms

from docutracex.dynamic import runs, trace


def _set() -> dict[str, bytes]:
    z = zipfile.ZipFile(io.BytesIO(_ms().dynamic_net_fetch_set_zip()))
    return {n: z.read(n) for n in z.namelist()}


def test_clean_responses_and_payload() -> None:
    got = runs.clean_responses([("  stage2.bin ", "a/b/r.bin", b"x"), ("", "any", b"z")])
    assert got == [("stage2.bin", "r.bin", b"x"), ("", "any", b"z")]
    with pytest.raises(ValueError, match="Two simulated responses for any URL"):        # not a silent choice
        runs.clean_responses([("", "respuesta_stage2.bin", b"x"), ("", "conf.txt", b"y")])
    with pytest.raises(ValueError, match="URLs containing 'STAGE2'"):
        runs.clean_responses([("stage2", "a", b"x"), ("STAGE2", "b", b"y")])
    with pytest.raises(ValueError):
        runs.clean_responses([(str(i), "f", b"") for i in range(runs.MAX_RESPONSES + 1)])
    p = runs.payload(b"MZ", {"kind": "pe"}, [("c.dll", b"DLL")], got)
    assert p.endswith(b"MZ" + b"DLL" + b"x" + b"z")
    assert b'"responses": [{"match": "stage2.bin", "name": "r.bin", "size": 1}' in p


def test_api_reads_uploaded_and_case_files(tmp_path, monkeypatch) -> None:
    from docutracex.api import dynamic_api
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases" / "case1").mkdir(parents=True)
    (tmp_path / "cases" / "case1" / "r.bin").write_bytes(b"from the case")
    got = dynamic_api._responses([{"match": ".bin", "name": "up.bin", "data_b64": base64.b64encode(b"up").decode()},
                                  {"match": "conf", "path": "r.bin"}], "case1")
    assert got == [(".bin", "up.bin", b"up"), ("conf", "r.bin", b"from the case")]
    with pytest.raises(ValueError):
        dynamic_api._responses([{"match": "x", "path": "../../etc/passwd"}], "case1")


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_downloads_answered_with_the_analysts_files(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    r_ = _real(tmp_path, monkeypatch)
    files = _set()
    exe = files["factura_fetch.exe"]

    def run(responses, builtin=True):
        w = Wsl()
        r = r_.execute(exe, "factura_fetch.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe",
                       responses=responses, builtin_responses=builtin)
        assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
        res = r["result"]
        return res, trace.build(res, tmp_path / "t", base64.b64decode(res.get("dropped_zip_b64") or ""), static=[exe])

    res, t = run([], builtin=False)                            # nothing served: it gives up
    assert not res.get("served") and any(c["api"].endswith("ExitProcess") and c["args"] == ["0xe0"] for c in t["calls"])
    res, t = run([])                                           # built-in answers: conf.txt gets inert text
    assert [(s["url"].rsplit("/", 1)[-1], s["file"], s.get("builtin")) for s in res["served"]] == \
        [("conf.txt", "built-in: text", True)]                 # stage2.bin: no built-in for .bin
    assert "conf.txt" not in {d["name"] for d in t["dumps"]}  # the sandbox's own file is not a dump
    assert any("answered with a built-in inert file" in h["text"] for h in t["highlights"])
    res, t = run([("factura-sync.example.net/stage2", "respuesta_stage2.bin", files["respuesta_stage2.bin"]),
                  ("", "conf.txt", files["conf.txt"])])
    assert [(s["match"], s["file"]) for s in res["served"]] == [("factura-sync.example.net/stage2", "respuesta_stage2.bin"),
                                                                ("(any URL)", "conf.txt")]
    assert res["served"][0]["url"] == "https://factura-sync.example.net/stage2.bin"
    assert any(c["api"].endswith("ExitProcess") and c["args"] == ["0x2a"] for c in t["calls"])
    dumps = {d["name"]: d for d in t["dumps"]}
    assert {"stage2.exe", "conf.txt"} <= set(dumps)
    assert t["responses"][1]["match"] == "(any URL)"
    assert any("download(s) answered with your files" in h["text"] for h in t["highlights"])


def test_extension_match_and_script_warning(tmp_path, monkeypatch) -> None:
    """An extension answers the URLs that end in it; a script run says responses do not apply."""
    src = runs.INSIDE.read_text()
    block = src[src.index("def pick_response(url):"):src.index("def install_responses(conf):")]
    g: dict = {"RESPONSES": [(".bin", "e.bin", b"E"), ("", "any", b"A"), ("cdn.example", "c", b"C")], "SERVED": [],
               "CFG": {}}
    exec(compile(block, "inside-responses", "exec"), g)  # noqa: S102
    assert g["pick_response"]("https://x.example/a.BIN?x=1")[1] == "e.bin"
    assert g["pick_response"]("https://cdn.example/a.bin")[1] == "c"            # a part of the URL wins
    assert g["pick_response"]("https://x.example/a.txt")[1] == "any"
    g["RESPONSES"] = [(".bin", "e.bin", b"E")]
    assert g["pick_response"]("https://x.example/a.txt") is None              # the emulator's own answer


def _block() -> dict:
    src = runs.INSIDE.read_text()
    block = src[src.index("def pick_response(url):"):src.index("def install_responses(conf):")]
    g: dict = {"struct": __import__("struct"), "CFG": {"builtin_responses": True}, "SERVED": [],
               "RESPONSES": [(".exe", "mine.exe", b"MZmine")]}
    exec(compile(block, "inside-builtin", "exec"), g)  # noqa: S102
    return g


def test_builtin_answers_by_type_and_yours_first() -> None:
    g = _block()
    assert g["pick_response"]("https://a.example/x.exe")[1] == "mine.exe"            # yours win
    for url, label, head in (("https://a.example/u.dll", "built-in: inert DLL (DllMain returns TRUE)", b"MZ"),
                             ("https://a.example/p.ps1?x", "built-in: inert PowerShell", b"# DocuTraceX"),
                             ("https://a.example/a.zip", "built-in: ZIP with a text file", b"PK"),
                             ("https://a.example/i.png", "built-in: 1x1 PNG", b"\x89PNG"),
                             ("https://a.example/d.pdf", "built-in: empty PDF", b"%PDF")):
        got = g["pick_response"](url)
        assert got[1] == label and got[2].startswith(head), url
    assert g["pick_response"]("https://a.example/gate.php") is None                  # the emulator's answer
    assert g["pick_response"]("https://a.example/blob") is None
    assert all(s.get("builtin") and len(s["sha256"]) == 64 for s in g["SERVED"][1:])
    g["CFG"]["builtin_responses"] = False
    assert g["pick_response"]("https://a.example/u.dll") is None


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_builtin_exe_and_dll_run_cleanly(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    r_ = _real(tmp_path, monkeypatch)
    table = _block()["_builtin_table"]()
    for name, data in (("stub.exe", table[".exe"][2]), ("stub.dll", table[".dll"][2])):
        w = Wsl()
        r = r_.execute(data, name, run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe")
        assert r["state"] == "done", (name, r["error"], r["stderr"][-800:])
        t = trace.build(r["result"], tmp_path / "t")
        assert not t["errors"] and not t["exceptions"], (name, t["errors"], t["exceptions"])


def test_more_builtin_types_are_valid_files() -> None:
    import gzip
    import tarfile
    T = _block()["_builtin_table"]()
    for ext in (".docx", ".xlsx", ".jar", ".zip"):
        with zipfile.ZipFile(io.BytesIO(T[ext][2])) as z:
            assert z.testzip() is None and z.namelist(), ext
    for raw in (T[".tar"][2], gzip.decompress(T[".tgz"][2])):
        with tarfile.open(fileobj=io.BytesIO(raw)) as tf:
            assert tf.getnames() == ["readme.txt"]
    assert T[".7z"][2].startswith(b"7z\xbc\xaf\x27\x1c") and len(T[".7z"][2]) == 32
    lnk = T[".lnk"][2]
    assert lnk[:4] == b"\x4c\x00\x00\x00" and b"DocuTraceX simulated download" in lnk
    for ext in (".py", ".sh", ".wsf", ".reg", ".rtf", ".svg", ".url", ".au3", ".lua", ".csv"):
        assert b"DocuTraceX simulated download" in T[ext][2], ext
    assert b"<script" not in T[".svg"][2].lower()


def test_cab_rar_and_signature_only_types() -> None:
    import shutil
    import subprocess
    T = _block()["_builtin_table"]()
    assert T[".cab"][2][:4] == b"MSCF" and T[".rar"][2].startswith(b"Rar!\x1a\x07\x01\x00")
    assert T[".msi"][2][:8] == bytes.fromhex("d0cf11e0a1b11ae1") and "signature only" in T[".msi"][1]
    assert T[".iso"][2][0x8001:0x8006] == b"CD001" and "signature only" in T[".iso"][1]
    seven = shutil.which("7z") or shutil.which("7zz")
    if seven:
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as d:
            for ext in (".cab", ".rar"):
                p = Path(d) / f"t{ext}"
                p.write_bytes(T[ext][2])
                r = subprocess.run([seven, "t", str(p)], capture_output=True, text=True, check=False)
                assert r.returncode == 0 and "Everything is Ok" in r.stdout, (ext, r.stdout[-400:])
