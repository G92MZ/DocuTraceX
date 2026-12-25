"""Kuna as the code analysis' decompiler: preferred when installed, rz-ghidra for what it cannot write, and a
newer release reported in Diagnostics. A stand-in kuna (a script) answers here; nothing is downloaded."""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

import pytest

from docutracex import codeanalysis as ca
from docutracex.codeanalysis import kuna

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms  # noqa: E402

FAKE = '''#!{py}
import json, sys
a = sys.argv[1:]
if a == ["--version"]:
    print("kuna 9.1"); sys.exit(0)
if a[:2] == ["catalog", "--json"]:
    print(json.dumps({{"options": [{{"option": "deobfuscate", "issue": "deobfuscate-devirtualize",
                                      "example": "option deobfuscate devirtualize"}}]}})); sys.exit(0)
if a and a[0] == "decompile-all":
    addrs = [int(a[i + 1], 16) for i, x in enumerate(a) if x == "--addr"]
    assert a[a.index("--deobfuscate") + 1] == "devirtualize"
    fns = [{{"address": x, "name": "sub_%x" % x, "code": "int sub_%x(void)\\n{{\\n  return 0x187;\\n}}" % x,
             "error": None, "unstructured_gotos": 0}} for x in addrs[:1]]
    fns += [{{"address": x, "code": None, "error": "time limit"}} for x in addrs[1:]]
    print(json.dumps({{"functions": fns, "error": None}})); sys.exit(0)
sys.exit(2)
'''


@pytest.fixture()
def fake_kuna(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    exe = tmp_path / "kuna"
    exe.write_text(FAKE.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("DOCUTRACEX_KUNA", str(exe))
    return exe


@pytest.mark.skipif(sys.platform.startswith("win"), reason="the stand-in is a script with a shebang")
def test_decompile_batches_and_reports_failures(fake_kuna: Path, tmp_path: Path) -> None:
    import time
    assert kuna.version() == "9.1" and kuna.deobfuscation() == "devirtualize"
    out = kuna.decompile(tmp_path / "x.exe", [0x140001000, 0x140001050], per_fn_s=5, deadline=time.monotonic() + 60)
    assert out[0x140001000]["status"] == "ok" and "0x187" in out[0x140001000]["code"]
    assert out[0x140001050]["status"] == "failed" and "time limit" in out[0x140001050]["detail"]


@pytest.mark.skipif(not ca.available() or sys.platform.startswith("win"), reason="needs Rizin; script stand-in")
def test_code_analysis_prefers_kuna_and_falls_back_to_rz_ghidra(fake_kuna: Path, tmp_path: Path) -> None:
    p = tmp_path / "factura.exe"
    p.write_bytes(ms.code_samples()["code/sample_stripped_x64_pdata.exe"])
    out = tmp_path / "code.json"
    s = ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tmp_path / "lock")
    assert s["decompiler"].startswith("Kuna 9.1 + rz-ghidra") and "deobfuscation on" in s["decompiler"]
    engines = [v.get("engine") for v in json.loads(out.read_text())["decompiled"].values() if v["status"] == "ok"]
    assert engines.count("kuna") >= 1 and engines.count("rz-ghidra") >= 1       # the rest by rz-ghidra


def test_off_switch_and_versions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCUTRACEX_KUNA", "off")
    assert kuna.executable() is None
    assert kuna.newer("1.999", "2.4") and kuna.newer("1.157", "1.999") and not kuna.newer("1.999", "1.999")
    assert not kuna.newer("", "2.0") and not kuna.newer("1.999", "")


def test_latest_release_is_cached_a_day(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import urllib.request
    monkeypatch.setattr(kuna, "_dir", lambda: tmp_path)
    calls = []

    def fake(req, timeout=0):  # noqa: ANN001, ANN202
        calls.append(req.full_url)
        return io.BytesIO(json.dumps({"tag_name": "v2.3"}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", fake)
    assert kuna.latest_release() == "2.3" and kuna.latest_release() == "2.3" and len(calls) == 1
    assert kuna.latest_release(force=True) == "2.3" and len(calls) == 2
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(OSError("offline")))
    assert kuna.latest_release(force=True) == "2.3"                                 # offline: the last known one



def test_empty_lock_pairs_are_dropped() -> None:
    """es3n1n shuffles each hidden constant through xchg [rsp], reg: Kuna writes an empty LOCK(); UNLOCK();
    pair for every one. They go; a real locked operation (a statement between the two) stays."""
    from docutracex.codeanalysis import kuna
    code = ("bool f(int a0)\n{\n  LOCK();\n  UNLOCK();\n  LOCK();\n  UNLOCK();\n  LOCK();\n  n += 1;\n"
            "  UNLOCK();\n  return a0 == -0x21524111;\n}\n")
    assert kuna.tidy(code) == "bool f(int a0)\n{\n  LOCK();\n  n += 1;\n  UNLOCK();\n  return a0 == -0x21524111;\n}\n"


OLD_BUILD = '''#!{py}
import json, sys
a = sys.argv[1:]
if a[:2] == ["catalog", "--json"]:
    print(json.dumps([{{"option": "deobfuscate"}}])); sys.exit(0)
if "--deobfuscate" in a:
    sys.stderr.write("error: unexpected argument '--deobfuscate' found"); sys.exit(2)
addrs = [int(a[i + 1], 16) for i, x in enumerate(a) if x == "--addr"]
print(json.dumps({{"functions": [{{"address": x, "code": "int f(void)\\n{{\\n  return 1;\\n}}"}} for x in addrs]}}))
'''


@pytest.mark.skipif(sys.platform.startswith("win"), reason="the stand-in is a script with a shebang")
def test_a_build_that_refuses_the_option_decompiles_without_it(tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    import time
    exe = tmp_path / "kuna"
    exe.write_text(OLD_BUILD.format(py=sys.executable))
    exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("DOCUTRACEX_KUNA", str(exe))
    assert kuna.deobfuscation() == "devirtualize"          # no example: the first technique there is
    out = kuna.decompile(tmp_path / "x.exe", [0x140001000], per_fn_s=5, deadline=time.monotonic() + 60)
    assert out[0x140001000]["status"] == "ok"


def test_a_virtualised_program_gets_its_own_functions_devirtualised_first() -> None:
    """VMProtect's handlers score high (arithmetic everywhere) but are not functions of the program: with
    Kuna's devirtualisation on, the program's own entries in its original code section go first, entry first."""
    own = (0x140001000, 0x140009000)
    ranked = [{"addr": 0x1402418BB, "score": 26, "user": True},                   # a VM handler
              {"addr": 0x140001170, "score": 25, "user": True},
              {"addr": 0x140008900, "score": 1, "user": True, "traits": ["entry"]},
              {"addr": 0x140001840, "score": 27, "user": True},
              {"addr": 0x140002000, "score": 30, "user": False}]                  # a library function
    order = [f["addr"] for f in ca.devirt_order(ranked, own)]
    assert order == [0x140008900, 0x140001840, 0x140001170]
    # the same score: the shortest as compiled first, so that more of them fit in the time
    even = [{"addr": a, "score": 0} for a in (0x140001000, 0x140002000, 0x140003000)]
    spans = {0x140001000: 900, 0x140002000: 40, 0x140003000: 300}
    assert [f["addr"] for f in ca.devirt_order(even, own, spans)] == [0x140002000, 0x140003000, 0x140001000]
    data = ms.code_samples()["code/sample_stripped_x64_pdata.exe"]
    lo, hi = ca._first_exec_range(data)
    assert lo & 0xFFF == 0 and hi > lo
