"""C runtime file reads under speakeasy (feof / ferror have no handler there and used to answer 1), APIs with
no emulation flagged in the trace, and memory strings the files already carry left out of the IOCs."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms

from docutracex.dynamic import setnames, trace


def test_ucrt_api_sets_are_windows() -> None:
    assert setnames._SYSTEM.match("api-ms-win-crt-stdio-l1-1-0.dll")
    assert not setnames._SYSTEM.match("factlib.dll")


def _memzip(regions: list[tuple[dict, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for r, data in regions:
            z.writestr(r["file"], data)
        z.writestr("index.json", json.dumps({"regions": [r for r, _d in regions], "skipped": []}))
    return buf.getvalue()


def test_stubbed_apis_and_static_strings(tmp_path) -> None:
    exe = b"MZ inert http://static-only.example.org/ \x00 factura"
    mem = _memzip([
        ({"file": "0x400000_image.bin", "tag": "emu.module.x.0x400000", "base": "0x400000", "size": 64,
          "origin": "image"}, exe + b"\x00 https://factura-sync.example.net/pago.php \x00"),
        ({"file": "0x500000_image.bin", "tag": "emu.module.lib.0x500000", "base": "0x500000", "size": 64,
          "origin": "image", "unchanged": True}, b"\x00 http://untouched.example.com/ \x00")])
    t = trace.build({"tool": "speakeasy", "report": {}, "stubbed": {"msvcrt.feof": 2}}, tmp_path, b"", mem, static=[exe])
    vals = {i["value"] for i in t["iocs"]}
    assert "https://factura-sync.example.net/pago.php" in vals
    assert not any("static-only" in v or "untouched" in v for v in vals)
    assert any("no emulation answered 1 blindly (msvcrt.feof ×2)" in h["text"] for h in t["highlights"])
    regions = {r["base"]: r for r in t["memdump"]["regions"]}
    assert regions["0x500000"]["origin"] == "image (as loaded)" and regions["0x500000"]["unchanged"]


def _real(tmp_path, monkeypatch):
    """runs.execute through the real runner and the speakeasy installed here."""
    pytest.importorskip("speakeasy")
    from docutracex.dynamic import images, runs
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    images.set_images_dir(str(tmp_path / "images"))
    tar = tmp_path / "images" / "dtx-sandbox-1.tar"
    tar.write_bytes(b"image")
    tar.with_suffix(".json").write_text(json.dumps({"distro": "dtx-sandbox", "file": tar.name, "path": str(tar),
                                                    "sha256": hashlib.sha256(b"image").hexdigest(),
                                                    "created": "2026-12-02T00:00:00Z"}))
    monkeypatch.setitem(runs.PYTHON, "pe", sys.executable)          # the real speakeasy of this environment
    (tmp_path / "stub").mkdir()
    return runs


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_a_program_reads_its_file_with_the_c_runtime(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    z = zipfile.ZipFile(io.BytesIO(_ms().dynamic_cfg_reader_set_zip()))
    exe, cfg = z.read("factura_cfg_reader.exe"), z.read("factura.cfg")
    w = Wsl()
    r = runs.execute(exe, "factura_cfg_reader.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe",
                     companions=[("factura.cfg", cfg)], memdump=True)
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    res = r["result"]
    t = trace.build(res, tmp_path / "t", b"", base64.b64decode(res["memdump_zip_b64"]), static=[exe, cfg])
    apis = [c["api"] for c in t["calls"]]
    assert "msvcrt.fread" in apis and apis.count("msvcrt.feof") >= 2 and not res.get("stubbed")
    assert any(i["value"] == "factura-sync.example.net" for i in t["iocs"])


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_c_runtime_calls_without_a_speakeasy_handler(tmp_path, monkeypatch) -> None:
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    exe = _ms().dynamic_crt_calls_exe()
    w = Wsl()
    r = runs.execute(exe, "factura_crt.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe")
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    t = trace.build(r["result"], tmp_path / "t", static=[exe])
    calls = {c["api"].split(".")[-1]: c for c in t["calls"]}
    assert calls["getenv_s"]["args"][3] == "TEMP" and calls["strtoll"]["ret"] == hex(8443)
    assert calls["snprintf"]["args"][0] == "factura-sync.example.net:8443"
    assert calls["ExitProcess"]["args"] == ["0x2a"]                   # the stack survived the unemulated call too
    assert t["processes"][-1]["command_line"] == "cmd /c echo factura 2026-0187"
    assert r["result"]["stubbed"] == {"msvcrt._byteswap_ulong": 1}
    assert any(i["value"] == "factura-sync.example.net" for i in t["iocs"])


def test_every_addition_registers_on_speakeasy() -> None:
    pytest.importorskip("speakeasy")
    from docutracex.dynamic import runs
    src = runs.INSIDE.read_text()
    block = src[src.index("STUBBED = {}"):src.index("def note_stubs(se):")]
    g: dict = {"GUEST_DIR": "C:\\Users\\Public\\Downloads"}
    exec(compile(block, "inside-crt", "exec"), g)  # noqa: S102
    g["patch_msvcrt"]()
    g["patch_msvcrt"]()                                                # twice: no duplicate registration
    from speakeasy.winenv.api.usermode import msvcrt
    added = msvcrt.Msvcrt._dtx_added
    assert {"feof", "ferror", "getenv_s", "_wgetcwd", "strtoll", "snprintf", "_wsystem", "sqrt"} <= set(added)
    assert len(added) == len(set(added)) >= 50


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_floating_point_c_runtime_is_computed(tmp_path, monkeypatch) -> None:
    """strtod and ldexp answered with real doubles in xmm0 (LuaJIT parses every number literal this way)."""
    from test_dynamic_runs import Wsl
    runs = _real(tmp_path, monkeypatch)
    exe = _ms().dynamic_crt_math_exe()
    w = Wsl()
    r = runs.execute(exe, "factura_math.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe")
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    t = trace.build(r["result"], tmp_path / "t", static=[exe])
    calls = {c["api"].split(".")[-1]: c for c in t["calls"]}
    assert calls["ExitProcess"]["args"] == ["0x28"]                    # 2.5 · 2^4 = 40
    assert not r["result"].get("stubbed")


def test_math_handlers_unit() -> None:
    pytest.importorskip("speakeasy")
    from docutracex.dynamic import runs
    src = runs.INSIDE.read_text()
    block = src[src.index("STUBBED = {}"):src.index("def note_stubs(se):")]
    g: dict = {"GUEST_DIR": "C:\\Users\\Public\\Downloads"}
    exec(compile(block, "inside-crt-math", "exec"), g)  # noqa: S102
    g["patch_msvcrt"]()
    from speakeasy.winenv.api.usermode import msvcrt
    assert set(g["MATH"]) <= set(msvcrt.Msvcrt._dtx_added) | {
        n for a in dir(msvcrt.Msvcrt) if not a.startswith("__")
        for n in [getattr(getattr(msvcrt.Msvcrt, a, None), "__apihook__", (None,))[0]] if n}


def test_enigma_style_loader_opens_its_own_file_under_the_dynamic_runner(tmp_path) -> None:
    """The loader asks RtlDosPathNameToNtPathName_U for its own NT path; speakeasy has no such API and a blind
    success left the name empty, so ZwCreateFile failed and the run died. The runner's ntdll patch now fills it in."""
    pytest.importorskip("speakeasy")
    import speakeasy
    from speakeasy.winenv.api.usermode import ntdll as _n

    import re
    import struct

    from docutracex.dynamic import runs
    src = Path(runs.__file__).with_name("inside.py").read_text()      # the runner is a script run in the sandbox
    block = re.search(r"^def patch_ntdll\(\):.*?(?=^\S)", src, re.S | re.M).group(0)
    g: dict = {"struct": struct, "STATUS": {}}
    exec(compile(block, "inside-ntdll", "exec"), g)  # noqa: S102
    g["patch_ntdll"]()
    names = {getattr(getattr(_n.Ntdll, a), "__apihook__", (None,))[0] for a in dir(_n.Ntdll) if not a.startswith("__")}
    assert "RtlDosPathNameToNtPathName_U" in names
    p = tmp_path / "loader.exe"
    p.write_bytes(_ms().enigma_loader_emulable_exe())
    se = speakeasy.Speakeasy()
    se.run_module(se.load_module(str(p)))
    run = se.get_report().runs[0].model_dump()
    assert not run["error"] and run["api_call_count"] >= 4
    assert "kernel32.WriteFile" in [e.get("api_name") for e in run["events"]]


def _speakeasy_trace(exe: bytes, tmp_path, more_static: bytes = b"", **extra) -> dict:
    speakeasy = pytest.importorskip("speakeasy")
    p = tmp_path / "s.exe"
    p.write_bytes(exe)
    se = speakeasy.Speakeasy()
    se.run_module(se.load_module(str(p)))
    report = se.get_report().model_dump(mode="json")
    return trace.build({"tool": "speakeasy", "report": report, **extra}, tmp_path / "t",
                       static=[exe, more_static] if more_static else [exe])


def test_usage_message_without_arguments_is_flagged(tmp_path) -> None:
    exe = _ms().usage_exit_exe()
    t = _speakeasy_trace(exe, tmp_path)
    assert t["summary"]["needs_arguments"] is True
    assert t["usage_hint"]["exit_code"] == 1 and t["usage_hint"]["suggested"] == "http://test.example/"
    assert any("usage" in h["text"] and "http://test.example/" in h["text"] for h in t["highlights"])
    # without arguments the program's own IOC-looking text is not ours either: nothing here is an indicator
    # a program that never reads its command line is not flagged
    assert "usage_hint" not in _speakeasy_trace(_ms().enigma_loader_emulable_exe(), tmp_path)


def test_usage_again_with_arguments_and_values_only_in_the_arguments(tmp_path) -> None:
    exe = _ms().usage_exit_exe()
    # a program whose usage describes a number: the hint suggests one
    num = b"  x: 32-bit unsigned number, decimal or 0x-prefixed hex\x00"
    t = _speakeasy_trace(exe.replace(b"Usage: fetcher.exe <url>", b"usage: fetcher.exe <x>  "), tmp_path, more_static=num)
    assert t["usage_hint"]["suggested"] == "1" and not t["usage_hint"]["given"]
    # given arguments and printing its usage again: it did not accept them; the URL we gave is not an indicator
    t = _speakeasy_trace(exe, tmp_path, arguments="http://test.example/")
    assert t["usage_hint"]["given"] and t["summary"]["needs_arguments"]
    assert any("did not accept" in h["text"] for h in t["highlights"])
    assert not [i for i in t["iocs"] if "test.example" in str(i["value"])]


def test_a_run_that_ends_at_the_limit_without_calls_says_so(tmp_path) -> None:
    rep = {"runs": [{"type": "module_entry", "instruction_count": 1200000, "api_call_count": 0, "events": [],
                     "error": {"type": "per_run_time_limit", "pc": 0x401000}}]}
    t = trace.build({"tool": "speakeasy", "report": rep}, tmp_path / "t")
    assert any("without a single API call" in h["text"] and "0x401000" in h["text"] for h in t["highlights"])
