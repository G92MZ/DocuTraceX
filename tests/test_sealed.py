"""Programs sealed by a loader next to the key that opens them (docutracex/resolve/sealed.py)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from docutracex import dotnet  # noqa: E402
from docutracex.resolve import sealed  # noqa: E402
from docutracex.resolve.padkey import pe_size  # noqa: E402


@pytest.fixture(scope="module")
def ms():
    import samplegen
    return samplegen.load()


def test_certificate_and_sections(ms):
    got = sealed.certificate(ms.havoc_sealed_exe())
    assert pe_size(got["data"]) and b"notepad" not in got["data"]
    clear = sealed.sections(got["data"])
    assert len(clear["sections"]) == 2 and len({x["key"] for x in clear["sections"]}) == 2      # the code has its own key
    assert "C:\\Windows\\System32\\notepad.exe".encode("utf-16-le") in clear["data"]


def test_a_real_certificate_is_left_alone():
    import base64
    der = b"\x30\x82\x20\x00" + os.urandom(8192)
    pem = b"-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(der) + b"-----END CERTIFICATE-----\n"
    assert sealed.certificate(pem + os.urandom(200)) is None


def test_half_bytes(ms):
    raw = ms.half_bytes_exe()
    boxes = sealed.half_bytes(raw)
    assert [b["data"][:2] for b in boxes] == [b"PK", b"MZ"]
    assert boxes[1]["data"] == ms.dotnet_keyed_resource_exe()
    # one bit of the key's seed changed: the tag no longer fits
    bad = bytearray(raw)
    bad[boxes[0]["at"] - 40] ^= 1
    assert [b["data"][:2] for b in sealed.half_bytes(bytes(bad))] == [b"MZ"]


def test_nothing_in_other_programs(ms):
    import binkit as bk
    for raw in (ms.havoc_demon_exe(), ms.plugx_dll(), bk.pe(bits=64, sections=[(".data", os.urandom(20_000), 0xC0000040)])):
        assert sealed.sections(raw) is None and sealed.certificate(raw) is None and not sealed.half_bytes(raw)


def test_key_in_base64_among_the_strings(ms):
    import base64
    key, iv = (base64.b64encode(bytes(range(a, b))).decode() for a, b in ((0x81, 0x99), (0xE1, 0xE9)))
    raw = next(x["_data"] for x in dotnet.parse(ms.dotnet_keyed_resource_exe())["resources"])
    how, plain, ext = dotnet._keyed(raw, ["Estante.zip", key, iv])
    assert ext == "dll" and plain == ms.dotnet_babel_dll() and how.startswith("3des-cbc")
    assert dotnet._keyed(raw, ["Estante.zip", iv]) is None
    assert dotnet._keyed(os.urandom(4096), [key, iv]) is None


@pytest.mark.parametrize("make,family,servers", [
    ("havoc_sealed_exe", "Havoc", ["cdn-update.example.net", "203.0.113.47"]),
    ("half_bytes_exe", "Pure family", ["203.0.113.88"])])
def test_the_whole_case(ms, make, family, servers, tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    import validate_samples
    row = validate_samples.analyse("factura.exe", getattr(ms, make)(), tmp_path)
    assert [(c["family"].split(" (")[0], c["c2"]) for c in row["c2_configs"]] == [(family, servers)]
