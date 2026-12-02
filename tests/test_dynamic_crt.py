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


@pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")
def test_a_program_reads_its_file_with_the_c_runtime(tmp_path, monkeypatch) -> None:
    pytest.importorskip("speakeasy")
    from test_dynamic_runs import Wsl

    from docutracex.dynamic import images, runs
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    images.set_images_dir(str(tmp_path / "images"))
    tar = tmp_path / "images" / "dtx-sandbox-1.tar"
    tar.write_bytes(b"image")
    tar.with_suffix(".json").write_text(json.dumps({"distro": "dtx-sandbox", "file": tar.name, "path": str(tar),
                                                    "sha256": hashlib.sha256(b"image").hexdigest(),
                                                    "created": "2026-12-02T00:00:00Z"}))
    monkeypatch.setitem(runs.PYTHON, "pe", sys.executable)          # the real speakeasy of this environment
    z = zipfile.ZipFile(io.BytesIO(_ms().dynamic_cfg_reader_set_zip()))
    exe, cfg = z.read("factura_cfg_reader.exe"), z.read("factura.cfg")
    w = Wsl()
    (tmp_path / "stub").mkdir()
    r = runs.execute(exe, "factura_cfg_reader.exe", run=w.run, popen=w.popen(tmp_path / "stub"), exe="wsl.exe",
                     companions=[("factura.cfg", cfg)], memdump=True)
    assert r["state"] == "done", (r["error"], r["stderr"][-1500:])
    res = r["result"]
    t = trace.build(res, tmp_path / "t", b"", base64.b64decode(res["memdump_zip_b64"]), static=[exe, cfg])
    apis = [c["api"] for c in t["calls"]]
    assert "msvcrt.fread" in apis and apis.count("msvcrt.feof") >= 2 and not res.get("stubbed")
    assert any(i["value"] == "factura-sync.example.net" for i in t["iocs"])
