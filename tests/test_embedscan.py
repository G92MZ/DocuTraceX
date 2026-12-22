"""Own shellcode / embedded-file scan (docutracex/parsers/embedscan.py), OfficeMalScanner-style."""

from __future__ import annotations

import os
import zipfile
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import binkit as bk
import zipcrypto

from docutracex.parsers import embedscan as E
from docutracex.parsers import rtf

PE = bk.pe(bits=32, strings=["Factura 2026-0187 inert"])
CODE = (b"\x90" * 64 + b"\xe8\x00\x00\x00\x00\x5d\x64\xa1\x30\x00\x00\x00\xc1\xcf\x0d\x01"
        + b"LoadLibraryA\x00WinExec\x00")


def _rol(b: int, n: int) -> int:
    return ((b << n) | (b >> (8 - n))) & 0xFF


def test_encoded_pe_every_method_is_found_and_carved() -> None:
    rnd = random.Random(187)
    noise = bytes(rnd.getrandbits(8) for _ in range(4000))
    for method, key, enc in (("xor", 0x5A, lambda b: b ^ 0x5A), ("add", 0x11, lambda b: (b + 0x11) & 0xFF),
                             ("rol", 3, lambda b: _rol(b, 3)), ("none", 0, lambda b: b)):
        r = E.scan(noise + bytes(enc(b) for b in PE) + noise)
        exe = [h for h in r["hits"] if h["kind"] == "executable"]
        assert exe and exe[0]["offset"] == len(noise), method
        assert r["carved"][0]["data"] == PE and r["carved"][0]["method"] == method
        if method != "none":
            assert exe[0]["key"] == key


def test_shellcode_patterns_and_api_names() -> None:
    r = E.scan(os.urandom(3000) + CODE + os.urandom(3000), brute=False)
    what = {h["what"] for h in r["hits"]}
    assert {"GetEIP (call $+5; pop reg)", "PEB access (fs:[30h])", "API hashing (ror reg, 0Dh)", "NOP slide",
            "LoadLibraryA", "WinExec"} <= what
    assert r["index"] == 4 * 10 + 2 * 2
    assert {f["rule"] for f in E.findings(r, "x")} == {"shellcode_patterns"}


def test_random_and_compressed_data_stay_quiet() -> None:
    rnd = random.Random(2026)
    for _ in range(3):
        assert E.scan(bytes(rnd.getrandbits(8) for _ in range(1 << 20)))["hits"] == []


def test_the_scanned_file_itself_is_not_embedded() -> None:
    assert E.scan(PE)["hits"] == []
    assert E.scan(bytes.fromhex("d0cf11e0a1b11ae1") + b"\x00" * 600)["hits"] == []


def test_ole_family_runs_without_the_tool(tmp_path: Path) -> None:
    from cfb import build_cfb
    doc = build_cfb({"WordDocument": b"\x00" * 600, "Data": os.urandom(700) + bytes(b ^ 0x37 for b in PE)})
    p = tmp_path / "f.doc"
    p.write_bytes(doc)
    ex = tmp_path / "case" / "extracted"
    ex.mkdir(parents=True)
    res = E.analyze(p, "ole", ex)
    assert res["available"] and "embedded_pe_encoded" in {f["rule"] for f in res["findings"]}
    c = res["carved"][0]
    assert c["key"] == 0x37 and (ex.parent / c["stored_path"]).read_bytes() == PE


def test_rtf_sample_end_to_end(tmp_path: Path) -> None:
    p = tmp_path / "f.rtf"
    p.write_bytes(zipcrypto.read(ROOT / "samples" / "samples.zip", "word/sample_rtf_equation_xor_pe.rtf"))
    ex = tmp_path / "case" / "extracted"
    ex.mkdir(parents=True)
    res = rtf.analyze(p, ".rtf", ex)
    rules = {f["rule"] for f in res["findings"]}
    assert {"equation_editor", "shellcode_patterns", "embedded_pe_encoded"} <= rules
    carved = res["carved"][0]
    assert carved["key"] == 0x5A and carved["method"] == "xor"
    data = (ex.parent / carved["stored_path"]).read_bytes()
    assert data[:2] == b"MZ" and b"Factura 2026-0187" in data
    # everything RTFScan (retired) reported on this sample, at the same offsets
    hits = {(h["what"].split(" (")[0], h["offset"]) for t in res["embedscan"]["targets"].values() for h in t["hits"]}
    assert {("GetEIP", 0x8C8), ("PEB access", 0x8CE), ("LoadLibraryA", 0x8E0), ("WinExec", 0x900)} <= hits
    assert "rtfscan" not in res["tools"] and "rtfscan_compare" not in res


def test_every_signature_of_the_retired_scanners(tmp_path: Path) -> None:
    doc = zipcrypto.read(ROOT / "samples" / "samples.zip", "word/sample_shellcode_patterns.doc")
    hits = E.scan(doc)["hits"]
    assert {(h["kind"], h.get("method"), h.get("key")) for h in hits if h["kind"] in ("executable", "ole")} >= {
        ("executable", None, None), ("executable", "xor", 0x5A), ("executable", "add", 0x13), ("executable", "rol", 3),
        ("ole", None, None), ("ole", "xor", 0x7B)}
    whats = " ".join(h["what"] for h in hits)
    assert all(w in whats for w in ("GetEIP", "PEB access", "API hashing", "NOP slide", "GetProcAddress",
                                    "GetSystemDirectoryA", "URLDownloadToFileA", "VirtualAlloc"))


def test_nothing_to_scan_or_not_a_package(tmp_path: Path) -> None:
    pkg = tmp_path / "m.docm"
    with zipfile.ZipFile(pkg, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
    plain = tmp_path / "x.docx"
    plain.write_bytes(b"not a zip")
    for p in (pkg, plain):
        res = E.analyze(p, "ooxml", tmp_path / "case" / "extracted")
        assert res["module"] == "embedscan" and res["error"] is None and res["findings"] == [] and res["targets"] == {}


def test_a_macro_container_of_a_package_is_scanned(tmp_path: Path) -> None:
    pkg = tmp_path / "m.docm"
    with zipfile.ZipFile(pkg, "w") as z:
        z.writestr("word/vbaProject.bin", b"\x00" * 600 + bytes(b ^ 0x21 for b in PE))
    ex = tmp_path / "case" / "extracted"
    ex.mkdir(parents=True)
    res = E.analyze(pkg, "ooxml", ex)
    assert [f["rule"] for f in res["findings"]] == ["embedded_pe_encoded"] and res["carved"][0]["key"] == 0x21
    assert res["counts"] == {"findings": 1} and res["status"] == "ok_with_findings"


def test_old_analyses_with_officemalscanner_are_still_read() -> None:
    from docutracex import analyze
    assert "embedscan" in analyze._RERUNNABLE and "officemalscanner" not in analyze._RERUNNABLE
    assert "officemalscanner" in analyze._COLLECTABLE and "officemalscanner" in analyze._FULL_RUN_RESULTS
