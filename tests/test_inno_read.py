"""DocuTraceX's own Inno Setup reader (innounp replacement, step 1)."""

from __future__ import annotations

import lzma
import random
import struct
import sys
import zlib
from pathlib import Path

import pytest

from docutracex.parsers import ifps, inno_read, unpack

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import zipcrypto

SAMPLE = "windows-pe/sample_inno_header.exe"


def _sample(name: str = SAMPLE) -> bytes:
    return zipcrypto.read(ROOT / "samples" / "samples.zip", name)


def _crc(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def _setup(setup_id: str, n_strings: int, *, rev: int, enc: bool, wide_size: bool, app: str = "Demo App") -> bytes:
    """A minimal setup EXE in a given layout (loader table revision, 6.5+ encryption header,
    64-bit stored size of 6.7+), with AppName / AppVersion and an IFPS blob."""
    def s16(t: str) -> bytes:
        raw = t.encode("utf-16-le")
        return struct.pack("<I", len(raw)) + raw
    strings = [app, f"{app} 1.0", "", "", "", "", "", "", "", "1.0"] + [""] * (n_strings - 10)
    code = b"IFPS" + struct.pack("<I", 23) + b"\x01" * 20
    hdr = b"".join(s16(x) for x in strings) + b"".join(struct.pack("<I", len(x)) + x for x in (b"", b"", b"", code))
    hdr += b"\0" * 64 + s16("{tmp}\\stage2.exe") + b"\0" * 8 + s16("https://downloads.example.org/x")
    lz = lzma.compress(hdr, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16,
                                                               "lc": 3, "lp": 0, "pb": 2}])
    raw = bytes([93]) + struct.pack("<I", 1 << 16) + lz
    stored = b"".join(struct.pack("<I", _crc(raw[i:i + 4096])) + raw[i:i + 4096] for i in range(0, len(raw), 4096))
    bh = struct.pack("<qB" if wide_size else "<IB", len(stored), 1)
    setup0 = setup_id.encode().ljust(64, b"\0")
    if enc:
        eh = b"\x00" + b"\x11" * 48
        setup0 += struct.pack("<I", _crc(eh)) + eh
    setup0 += struct.pack("<I", _crc(bh)) + bh + stored
    stub = b"MZ" + b"\0" * 510
    if rev == 1:
        body = inno_read.LOADER_ID + struct.pack("<IIIIiII", 1, 0, 0, 0, 0, 0, 0)
        tlen = len(body) + 4
        off0 = len(stub) + tlen
        body = inno_read.LOADER_ID + struct.pack("<IIIIiII", 1, off0 + len(setup0), 0, 0, 0, off0, 0)
    else:
        tlen = 64
        off0 = len(stub) + tlen
        body = inno_read.LOADER_ID + struct.pack("<IqqIiqqI", 2, off0 + len(setup0), 0, 0, 0, off0, 0, 0)
    return stub + body + struct.pack("<I", _crc(body)) + setup0


def test_sample_header_code_and_strings() -> None:
    r = inno_read.read(_sample())
    assert r["setup_id"] == "Inno Setup Setup Data (6.1.0) (u)"
    assert r["loader_table"]["revision"] == 1 and r["loader_table"]["crc_ok"]
    assert r["compression"] == "lzma" and r["errors"] == []
    assert r["header"]["AppName"] == "Visor de Facturas"
    assert r["header"]["DefaultDirName"] == "{autopf}\\VisorFacturas"
    assert r["compiled_code"].startswith(b"IFPS")
    assert "{app}\\factura_viewer.exe" in r["executables"]
    assert "https://cdn-update.example.net/files/factura_2026-0187.bin" in r["urls"]
    code = ifps.analyze(r["compiled_code"])
    assert "DownloadTemporaryFile" in str(code["uses"])
    text = inno_read.script_text(r)
    assert "AppName=Visor de Facturas" in text and "OutputBaseFilename=Factura_2026-0187_setup" in text


@pytest.mark.parametrize("setup_id,n,rev,enc,wide", [
    ("Inno Setup Setup Data (5.5.7) (u)", 28, 1, False, False),
    ("Inno Setup Setup Data (6.4.0.1)", 32, 1, False, False),
    ("Inno Setup Setup Data (6.5.0)", 34, 2, True, False),
    ("Inno Setup Setup Data (6.7.0)", 39, 2, True, True),
    ("Inno Setup Setup Data (7.2.0)", 38, 2, True, True),
])
def test_layouts_by_version(setup_id: str, n: int, rev: int, enc: bool, wide: bool) -> None:
    r = inno_read.read(_setup(setup_id, n, rev=rev, enc=enc, wide_size=wide))
    assert r["errors"] == [], r["errors"]
    assert r["loader_table"]["revision"] == rev and r["loader_table"]["crc_ok"]
    assert r["header"]["AppName"] == "Demo App" and r["header"]["AppVersion"] == "1.0"
    assert r["compiled_code"].startswith(b"IFPS")
    assert r["executables"] == ["{tmp}\\stage2.exe"] and r["urls"] == ["https://downloads.example.org/x"]


def test_full_encryption_is_reported() -> None:
    data = bytearray(_setup("Inno Setup Setup Data (6.5.0)", 34, rev=2, enc=True, wide_size=False))
    i = data.find(b"Inno Setup Setup Data (6.5.0)") + 64
    eh = b"\x02" + bytes(data[i + 5:i + 53])
    data[i:i + 53] = struct.pack("<I", _crc(eh)) + eh
    r = inno_read.read(bytes(data))
    assert r["encryption"] == "full" and "password" in r["errors"][0]


def test_not_inno() -> None:
    assert inno_read.read(b"MZ" + b"\0" * 4000) is None


def test_unpack_falls_back_to_own_reader(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unpack, "innoextract_exe", lambda: None)
    monkeypatch.setattr(unpack, "innounp_exe", lambda: None)
    exe = tmp_path / "setup.exe"
    exe.write_bytes(_sample())
    res = unpack._unpack_inno(exe, tmp_path / "out")
    assert res["status"] == "ok" and res["tool"] == "DocuTraceX Inno Setup reader"
    assert (tmp_path / "out" / "embedded" / "CompiledCode.bin").read_bytes().startswith(b"IFPS")
    assert "AppName=Visor de Facturas" in (tmp_path / "out" / "install_script.iss").read_text("utf-8")
    assert res["own"]["header"]["AppName"] == "Visor de Facturas"


def test_compare_with_innounp_output(tmp_path: Path) -> None:
    own = inno_read.read(_sample())
    out = tmp_path / "innounp"
    (out / "embedded").mkdir(parents=True)
    (out / "embedded" / "CompiledCode.bin").write_bytes(own["compiled_code"])
    (out / "install_script.iss").write_text("[Setup]\nAppName=Visor de Facturas\nAppVersion=2026.11\n", "utf-8")
    cmp = unpack._inno_compare(own, out, "innounp")
    assert cmp["compiled_code"] == "same"
    assert cmp["AppName"]["same"] and not cmp["AppVersion"]["same"]


def test_fuzzed_setups_never_raise() -> None:
    rnd = random.Random(187)
    seed = _sample()
    start = seed.find(b"Inno Setup Setup Data")
    for _ in range(300):
        buf = bytearray(seed)
        for _ in range(rnd.randint(1, 10)):
            buf[rnd.randrange(start - 64, len(buf))] = rnd.randrange(256)
        inno_read.read(bytes(buf))
