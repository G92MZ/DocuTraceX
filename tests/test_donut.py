"""Donut and the payloads kept next to their key (docutracex/resolve/donut.py, keybeside.py)."""

from __future__ import annotations

import os
import struct
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from docutracex import hidden
from docutracex.resolve import donut, keybeside

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import make_samples as ms  # noqa: E402


def _sweep(tmp_path: Path, name: str, data: bytes) -> list[dict]:
    original = tmp_path / name
    original.write_bytes(data)
    paths = SimpleNamespace(root=tmp_path, extracted_dir=tmp_path / "extracted", subresult=lambda m: tmp_path / f"{m}.json")
    return hidden.sweep(paths, original, [])


def test_a_dotnet_library_with_the_method_it_calls() -> None:
    (got,) = donut.find(ms.donut_dotnet_bin())
    assert got["data"] == ms.dotnet_loader_exe() and got["kind"] == ".NET library" and got["packed"] == "LZNT1"
    assert (got["class"], got["method"], got["arguments"]) == ("Factura.Cargador", "Abrir", "--id 2026-0187")
    assert got["against"] == ["AMSI", "WLDP", "ETW"] and not got["url"]


@pytest.mark.parametrize("start", [0x24, 0x230, 0x23C, 0x240])
@pytest.mark.parametrize("sealed", [True, False])
def test_other_versions_and_no_encryption(start: int, sealed: bool) -> None:
    pe = ms._inert_pe(b"factura")
    (got,) = donut.find(b"\x90" * 7 + ms._donut(pe, start=start, sealed=sealed))
    assert got["data"] == pe and got["offset"] == 7


def test_the_counter_carries_over_all_its_bytes() -> None:
    key = bytes(range(16))
    for counter in (b"\0" * 7 + b"\x01" + b"\xff" * 8, b"\xff" * 16):
        after = (int.from_bytes(counter, "big") + 1 & (1 << 128) - 1).to_bytes(16, "big")
        assert donut.keystream(key, counter, 48)[16:] == donut.keystream(key, after, 32)


def test_a_script_inside() -> None:
    (got,) = donut.find(ms._donut(b'WScript.Echo "factura"', 5))
    assert got["ext"] == "vbs" and got["data"].startswith(b"WScript")


def test_the_case_gets_the_program_and_the_address(tmp_path: Path) -> None:
    out = _sweep(tmp_path, "a.bin", ms.donut_dotnet_bin())
    assert [Path(x["path"]).suffix for x in out] == [".exe", ".txt"] and Path(out[0]["path"]).read_bytes() == ms.dotnet_loader_exe()
    assert out[0]["finding"]["rule"] == "donut:payload" and "it turns off AMSI, WLDP, ETW" in out[0]["finding"]["detail"]
    (only,) = _sweep(tmp_path, "b.bin", ms.donut_download_bin())
    assert only["finding"]["rule"] == "donut:settings" and "https://cdn-update.example.net/facturas/FACTURA1" in Path(only["path"]).read_text()


def test_sealed_with_the_key_before_it(tmp_path: Path) -> None:
    (box,) = keybeside.find(ms.donut_sealed_exe())
    assert box["how"] == "AES-128-CBC, its key is also the initial vector"
    (got,) = _sweep(tmp_path, "c.exe", ms.donut_sealed_exe())
    assert Path(got["path"]).read_bytes()[:2] == b"MZ" and "AES-128-CBC" in got["finding"]["evidence"] and "Donut" in got["finding"]["evidence"]


@pytest.mark.parametrize("order", ["key iv", "iv key"])
@pytest.mark.parametrize("bits", [128, 256])
def test_key_and_vector_apart(order: str, bits: int) -> None:
    import binkit as bk
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    key, iv = os.urandom(bits // 8), os.urandom(16)
    pe = ms._inert_pe(b"factura" * 900)
    pe += bytes(-len(pe) % 16)
    sealed = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor().update(pe)
    host = bk.pe(bits=64, imports={"bcrypt.dll": ["BCryptDecrypt"]}, sections=[(".data", bytes(0x44) + (key + iv if order == "key iv" else iv + key) + sealed, 0xC0000040)])
    (got,) = keybeside.find(host)
    assert got["data"].startswith(pe) and got["key"] == key.hex(" ", 4)


def test_what_is_not_one() -> None:
    noise = os.urandom(1 << 20)
    assert not donut.find(noise) and not keybeside.find(b"MZ" + noise + b"BCryptDecrypt") and not donut.find(b"") and not keybeside.find(b"MZ")
    twice = b"\xe8" + struct.pack("<I", 0x4000) * 2 + os.urandom(0x5000)        # the shape, and nothing under it
    assert not donut.find(twice)


def test_damaged_and_hostile_ones_are_bounded() -> None:
    whole = ms.donut_dotnet_bin()
    for n in (9, 0x100, 0x900, len(whole) // 2):
        assert not donut.find(whole[:n])
    claims = ms._donut(b"MZ" + bytes(200), packed=1)
    assert donut.find(claims)
    t = time.monotonic()
    many = (b"\xe8" + struct.pack("<I", 0x100000) * 2) * 400_000                # thousands of places that look like a start
    assert not donut.find(many) and time.monotonic() - t < 10


def test_xpress_reads_like_the_library_and_stops_at_the_size() -> None:
    from dissect.util.compression import lzxpress
    # "factura " as letters, then matches: short, with half bytes shared by two, with a byte, with a word
    flags = 0
    body = b"factura "
    bits = [0] * 8
    for m in (struct.pack("<H", 7 << 3 | 4), struct.pack("<H", 7 << 3 | 7) + b"\x35", struct.pack("<H", 7 << 3 | 7),
              struct.pack("<H", 7 << 3 | 7) + b"\xff\x20", struct.pack("<H", 7 << 3 | 7) + b"\xff" + struct.pack("<H", 1022)):
        body += m
        bits.append(1)
    for i in range(32):
        flags = flags << 1 | (bits[i] if i < len(bits) else 1)
    packed = struct.pack("<I", flags) + body
    want = lzxpress.decompress(packed)
    assert len(want) > 1000 and donut.xpress(packed, len(want)) == want and donut.xpress(packed, 100) == want[:100]
    bomb = struct.pack("<I", 0x7FFFFFFF) + b"A" + struct.pack("<H", 7) + b"\x0f\xff\0\0" + struct.pack("<I", 0xFFFFFFFF)
    assert donut.xpress(bomb, 5000) == b"A" * 5000


def test_a_program_under_xpress() -> None:
    pe = ms._inert_pe(b"factura")
    pe += bytes(-len(pe) % 32)
    packed = b"".join(bytes(4) + pe[i:i + 32] for i in range(0, len(pe), 32))      # letters only
    box = ms._donut(packed)
    assert donut._unpacked(4, packed, len(pe)) == pe and box


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    return TestClient(create_app())


def test_through_the_whole_analysis(client) -> None:
    import json
    sys.path.insert(0, str(Path(__file__).parent))
    from test_js_techniques import _analyze, _tree
    _, res = _analyze(client, "sample_donut_sealed.exe", ms.donut_sealed_exe())
    inner = next(n for n in _tree(res) if ".donut1" in n["filename"])
    assert inner["filename"].endswith(".exe") and "donut:payload" in {f["rule"] for f in inner["findings"]}
    assert not json.loads((res / "iocs.json").read_text())["iocs"]          # the key it was under is not a hash
    _, res = _analyze(client, "sample_donut_download.bin", ms.donut_download_bin())
    assert "https://cdn-update.example.net/facturas/FACTURA1" in {i["value"] for i in json.loads((res / "iocs.json").read_text())["iocs"]}
