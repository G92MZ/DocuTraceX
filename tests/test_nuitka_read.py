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


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("how", ["plain", pytest.param("archive", marks=needs_zstd)])
def test_compiled_in_without_a_stream_to_mark_it(how: str, wide: bool) -> None:
    """Nuitka 1.9 to 2.8 on Windows compiles the payload into the program: no size after it to find its start."""
    import binkit
    names = {k.replace("/", "\\") if wide else k: v for k, v in FILES.items()}
    payload = n.build(names, wide=wide, crc=False, compress=how == "archive", archive=how == "archive")[:-8]
    base = binkit.pe(bits=64, strings=["NUITKA_ONEFILE_PARENT KAY KAX"]) if wide else _elf(b"KAX KAY\x00")
    r = n.parse(base + payload + b"the program goes on" * 9)
    assert r["where"] == "embedded" and {f["name"]: f["data"] for f in r["files"]} == names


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


FOUR = {"wide": False, "toc": True, "links": {"libpython3.so": "libpython3.13.so.1.0"}}


@pytest.mark.parametrize("compress", [False, pytest.param(True, marks=needs_zstd)])
@pytest.mark.parametrize("crc", [True, False])
@pytest.mark.parametrize("wide", [True, False])
def test_table_of_contents_reads_back(wide: bool, crc: bool, compress: bool) -> None:
    """Nuitka 4.x: at the end of the file, and compiled in, where nothing marks it."""
    names = {k.replace("/", "\\") if wide else k: v for k, v in {**FILES, "vacio.txt": b""}.items()}
    payload = n.build(names, wide=wide, compress=compress, crc=crc, executable={"factura_2026-0187.exe"}, toc=True)
    for blob, where in ((_elf(payload), "appended"), (_elf(payload[:-8] + b"more of the program" * 9), "embedded")):
        r = n.parse(blob)
        assert r["found"] and not r["errors"] and r["where"] == where
        assert {f["name"]: f["data"] for f in r["files"]} == names
        assert ("CRC32" in r["layout"]) == crc and ("utf-16le" in r["layout"]) == wide and r["compressed"] == compress
        assert r["files"][0]["executable"] is True and r["files"][1]["executable"] is False


def test_table_of_contents_symlink_and_debug_mark() -> None:
    payload = n.build(FILES, compress=False, **FOUR)
    r = n.parse(_elf(b"KAYKAY!" + payload[:-8] + b"\x90" * 64))
    assert r["files"][-1] == {"size": 0, "crc32": 1, "name": "libpython3.so", "link": "libpython3.13.so.1.0"}
    assert [f["data"] for f in r["files"][:-1]] == list(FILES.values())


def test_table_of_contents_damaged() -> None:
    good = n.build(FILES, compress=False, **FOUR)
    bad = bytearray(good)
    bad[-40] ^= 0xFF                                     # a byte of the last file: only that one is lost
    r = n.parse(_elf(bytes(bad)))
    assert len(r["errors"]) == 1 and "damaged" in r["errors"][0] and sum("data" in f for f in r["files"]) == 2
    for cut in (60, 200, len(good) - 30):                # cut: nothing is read as if it were whole
        assert n.parse(_elf(good[:cut]))["errors"]


def test_appended_before_the_certificate_of_a_signed_program() -> None:
    import binkit
    pe = bytearray(binkit.pe(bits=64, strings=["NUITKA_ONEFILE_PARENT"]))
    pe += bytes(-len(pe) % 8) + n.build(FILES, compress=False, toc=True)
    at = struct.unpack_from("<I", pe, 0x3C)[0] + 24 + 144
    struct.pack_into("<II", pe, at, len(pe), 64)
    r = n.parse(bytes(pe) + b"\x40\x00\x00\x00\x00\x02\x02\x00" + b"\x30" * 56)
    assert r["where"] == "appended" and {f["name"]: f["data"] for f in r["files"]} == FILES


@needs_zstd
def test_sample_of_nuitka_4(tmp_path: Path) -> None:
    blob = _sample("windows-pe/sample_nuitka4_onefile.exe")
    assert any(h["family"] == "nuitka" for h in unpack.heuristics(blob, None))
    p = tmp_path / "s.exe"
    p.write_bytes(blob)
    rec = unpack.process(p, blob, pefile.PE(data=blob), tmp_path / "out", use_die=False)
    assert rec["status"] == "unpacked"
    assert {f["name"] for f in rec["files"]} == {"factura_2026-0214.exe", "python314.dll", "config/visor.ini"}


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
