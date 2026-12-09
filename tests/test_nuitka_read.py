"""Own Nuitka onefile reader (docutracex/parsers/nuitka_read.py)."""

from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path

import pefile
import pytest

from docutracex.parsers import nuitka_read as n
from docutracex.parsers import unpack

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import zipcrypto

needs_zstd = pytest.mark.skipif(not n.zstd_available(), reason="no zstd decoder")
FILES = {"factura_2026-0187.exe": b"MZ" + b"\x00" * 62 + b"inert stub https://cdn-update.example.net/x\r\n" * 9,
         "lib/python313.dll": b"MZ" + b"\x00" * 62 + b"inert dll\r\n" * 5,
         "config/visor.ini": b"[visor]\r\ngate=198.51.100.23:8443\r\n"}


def _sample(name: str) -> bytes:
    return zipcrypto.read(ROOT / "samples" / "samples.zip", name)


def _elf(payload: bytes) -> bytes:
    return b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57 + b"bootstrap" * 40 + payload


@pytest.mark.parametrize("compress", [False, pytest.param(True, marks=needs_zstd)])
@pytest.mark.parametrize("crc", [True, False])
@pytest.mark.parametrize("wide", [True, False])
def test_every_layout_reads_back(wide: bool, crc: bool, compress: bool) -> None:
    names = {k.replace("/", "\\") if wide else k: v for k, v in FILES.items()}
    blob = _elf(n.build(names, wide=wide, compress=compress, crc=crc, executable={"factura_2026-0187.exe"}))
    r = n.parse(blob)
    assert r["found"] and not r["errors"], r["errors"]
    assert {f["name"]: f["data"] for f in r["files"]} == names
    assert ("CRC32" in r["layout"]) == crc and ("utf-16le" in r["layout"]) == wide
    assert r["compressed"] == compress
    if not wide:
        assert r["files"][0]["executable"] is True and r["files"][1]["executable"] is False


@needs_zstd
def test_archive_mode_each_file_its_own_frame() -> None:
    r = n.parse(_elf(n.build(FILES, wide=False, compress=True, crc=False, archive=True)))
    assert "archive" in r["layout"] and not r["errors"]
    assert {f["name"]: f["data"] for f in r["files"]} == FILES


def test_symlink_entry_posix() -> None:
    stream = b"libpython3.13.so\x00\x02libpython3.13.so.1.0\x00"
    stream += b"libpython3.13.so.1.0\x00\x00" + struct.pack("<Q", 4) + b"\x7fELF" + b"\x00"
    body = b"KAX" + stream
    r = n.parse(_elf(body + struct.pack("<Q", len(body))))
    assert r["files"][0]["link"] == "libpython3.13.so.1.0"
    assert r["files"][1]["data"] == b"\x7fELF"


def test_damaged_payload_reports_never_raises() -> None:
    good = _elf(n.build(FILES, wide=False, compress=False, crc=True))
    for cut in (40, 200, len(good) - 30):
        r = n.parse(good[:cut] + b"\x00" * 8)
        assert isinstance(r["errors"], list)
    bad = bytearray(good)
    bad[-60] ^= 0xFF                                     # data byte → CRC no longer matches with CRC on
    r = n.parse(bytes(bad))
    assert all(f.get("crc32") is None for f in r["files"]) or r["errors"]
    assert n.parse(b"MZ" + b"\x00" * 500)["errors"]


def test_path_traversal_is_neutralised(tmp_path: Path) -> None:
    r = n.extract(_elf(n.build({"..\\..\\evil.txt": b"x", "ok.txt": b"y"}, wide=True, compress=False)), tmp_path)
    assert sorted(r["written"]) == ["evil.txt", "ok.txt"]
    assert all(p.resolve().is_relative_to(tmp_path) for p in tmp_path.rglob("*"))


def test_compare_with_tool_output(tmp_path: Path) -> None:
    own = n.parse(_elf(n.build(FILES, wide=False, compress=False)))
    tool = tmp_path / "x_extracted"
    for name, data in list(FILES.items())[:2]:
        (tool / name).parent.mkdir(parents=True, exist_ok=True)
        (tool / name).write_bytes(data)
    (tool / "extra.bin").write_bytes(b"only the tool")
    cmp = n.compare(own, tool)
    assert len(cmp["both"]) == 2 and cmp["only_docutracex"][0].startswith("config/visor.ini")
    assert cmp["only_nuitka_extractor"][0].startswith("extra.bin")


@needs_zstd
def test_sample_unpacked_by_the_own_reader(tmp_path: Path) -> None:
    blob = _sample("windows-pe/sample_nuitka_onefile.exe")
    r = n.parse(blob)
    assert r["where"] == "RCDATA 27" and "CRC32" in r["layout"]
    assert [f["name"] for f in r["files"]] == ["factura_2026-0187.exe", "python313.dll", "config\\visor.ini"]
    p = tmp_path / "s.exe"
    p.write_bytes(blob)
    rec = unpack.process(p, blob, pefile.PE(data=blob), tmp_path / "out", use_die=False)
    assert rec["status"] == "unpacked" and rec["tool"].startswith("DocuTraceX Nuitka reader")
    assert {f["name"] for f in rec["files"]} == {"factura_2026-0187.exe", "python313.dll", "config/visor.ini"}
    ini = next((tmp_path / "out").rglob("visor.ini")).read_bytes()
    assert b"198.51.100.23" in ini and hashlib.sha256(ini).hexdigest() == r["files"][2]["sha256"]
