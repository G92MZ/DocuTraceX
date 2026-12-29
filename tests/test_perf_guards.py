"""Performance guards (JS unpacker regex, Java decompilation budget) and the javascriptobfuscator.com string decoder."""

from __future__ import annotations

import time

from docutracex.parsers import js_obfio


def test_control_flow_regex_is_linear_on_long_words() -> None:
    """A long run of word characters (a base64 / hex payload in a string) must not make the
    control-flow pattern backtrack per position: it took minutes on a 2 MB dropper."""
    code = "var fctPayload = '" + "QUJD" * 50_000 + "';\nvar x = 1;\n"
    t = time.perf_counter()
    assert js_obfio.t_control_flow(code + "switch(x){}") == (code + "switch(x){}", 0)
    assert js_obfio._CFF.search(code) is None
    assert time.perf_counter() - t < 2.0


def test_control_flow_still_unflattened() -> None:
    code = ("var _0xa='1|0|2'.split('|'),_0xb=0x0;while(!![]){switch(_0xa[_0xb++]){"
            "case'0':b();continue;case'1':a();continue;case'2':c();continue;}break;}")
    out, n = js_obfio.t_control_flow(code)
    assert n == 1 and out.index("a()") < out.index("b()") < out.index("c()")


def test_jsobfuscator_shuffle_strings_inlined() -> None:
    """javascriptobfuscator.com's shuffled string array is replayed and inlined (sample)."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import make_samples as ms

    from docutracex.parsers import js_deobf
    r = js_deobf.deobfuscate(ms.jsobf_shuffle_js().decode())
    assert "jsobfuscator-shuffle" in r["methods"]
    assert 'require("child_process")' in r["code"] and "https://ledger-cache.example/v1/accounts/" in r["code"]
    assert '"cdn-update.example.net/factura-2026-0187.js"' in r["code"] and "_$_f0c1[" not in r["code"].split("(async", 1)[1]


def test_nested_java_classes_share_one_budget(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """Classes the nested scan opens one by one share the case's decompilation budget."""
    from docutracex.parsers import java
    calls = []
    monkeypatch.setattr(java, "_decompile", lambda p: calls.append(p) or "class X {}")
    monkeypatch.setattr(java.script_rules, "scan", lambda text, rules: [
        {"rule": "java_exec", "severity": "high", "label": "Runtime.exec", "line": "exec"}])
    d = tmp_path / "case" / "extracted" / "nested"
    d.mkdir(parents=True)
    for i in range(java._MAX_DECOMPILE + 15):
        p = d / f"C{i}.class"
        p.write_bytes(b"\xca\xfe\xba\xbe" + b"\x00" * 16)
        java.analyze_one(p, p.name)
    assert len(calls) == java._MAX_DECOMPILE


def test_dissect_skips_big_files(tmp_path) -> None:  # noqa: ANN001
    """dissect.cobaltstrike is not run on files over 4 MB (installers): 1768.py and the carving read them."""
    from docutracex.c2 import cobalt_dissect
    p = tmp_path / "setup.exe"
    p.write_bytes(b"MZ" + b"\x00" * (cobalt_dissect.MAX_SIZE + 10))
    v = cobalt_dissect.extract(p)
    assert v["status"] == "skipped" and "1768.py" in v["note"]


def test_nuitka_compiled_is_not_a_packed_onefile() -> None:
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import make_samples as ms

    from docutracex.parsers import unpack
    assert not [h for h in unpack.heuristics(ms.nuitka_compiled_exe(), None) if h["family"] == "nuitka"]
    assert [h for h in unpack.heuristics(ms.nuitka_onefile_exe(), None) if h["family"] == "nuitka"]


def test_rizin_output_is_capped(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """rizin's output goes to a file and is cut at MAX_OUTPUT (not held whole in memory)."""
    import sys

    from docutracex import limits
    from docutracex.codeanalysis import rz
    fake = tmp_path / "fake_rizin.py"
    fake.write_text(f"import sys\nsys.stdout.write({rz.MARK!r} + ' a\\n' + 'x' * 8_000_000)\n", encoding="utf-8")
    monkeypatch.setattr(rz, "executable", lambda: sys.executable)
    monkeypatch.setattr(rz, "header", lambda exe: [])
    monkeypatch.setattr(rz, "env", lambda exe: None)
    monkeypatch.setattr(rz, "MAX_OUTPUT", 2 * 1024 * 1024)
    orig = limits.spawn
    monkeypatch.setattr(limits, "spawn", lambda cmd, lim, **kw: orig([sys.executable, str(fake)], lim, **kw))
    r = rz.run(tmp_path / "bin", [("a", "pd 1")], timeout=60, mem_mb=4096)
    assert len(r["outputs"].get("a", "")) <= 2 * 1024 * 1024
    assert r["killed"] is None or "output limit" in r["killed"]


def test_signed_pyinstaller_is_unpacked(tmp_path) -> None:  # noqa: ANN001
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import make_samples as ms

    from docutracex.parsers import pyinstaller
    p = tmp_path / "s.exe"
    p.write_bytes(ms.pyinstaller_signed_exe())
    r = pyinstaller.extract(p, tmp_path / "out")
    assert [e["name"] for e in r["entries"]] == ["visor"] and r["counts"]["extracted"] == 1


def test_nuitka_named_by_die_without_payload_is_compiled(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    """Detect It Easy says "Nuitka (3.10)" on a Nuitka-compiled module (.pyd / .dll) that has no onefile
    payload: an info finding, not "could not unpack statically"."""
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import make_samples as ms

    from docutracex.parsers import unpack
    p = tmp_path / "stack.dll"
    p.write_bytes(ms.nuitka_compiled_exe())
    monkeypatch.setattr(unpack, "run_die", lambda path: {"status": "ok", "detects": [
        {"type": "Packer", "name": "Nuitka", "version": "3.10", "string": "Packer: Nuitka(3.10)"}]})
    rec = unpack.process(p, p.read_bytes(), None, tmp_path / "out")
    assert rec["status"] == "compiled", rec.get("detail")
    assert [f["rule"] for f in rec["findings"]] == ["pe_compiled_python"]
    assert rec["findings"][0]["severity"] == "info"
