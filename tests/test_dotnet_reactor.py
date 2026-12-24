""".NET Reactor and Babel .NET undone by interpreting their own CIL, and what was behind them."""

from __future__ import annotations

import gzip
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
pytest.importorskip("dnfile")

from docutracex import nested
from docutracex.c2 import modern
from docutracex.dotnet import _backwards, babel, cilemu, parse, reactor


def _ms():
    import samplegen
    return samplegen.load()


def test_reactor_strings_and_payload():
    r = reactor.open_assembly(_ms().dotnet_reactor_exe())
    assert "RegAsm.exe" in r["strings"] and len(r["strings"]) == 7 and not r["error"]
    (blob, how), = r["payloads"]
    assert blob == _ms().dotnet_babel_dll() and "gzip" in how


def test_other_assemblies_are_not_reactor_nor_babel():
    for data in (_ms().dotnet_resource_strings_dll(), _ms().dotnet_loader_exe(), b"MZ nothing"):
        assert reactor.open_assembly(data) is None and babel.open_assembly(data) is None


def test_parse_reports_them():
    r = parse(_ms().dotnet_reactor_exe())
    assert [o["name"] for o in r["obfuscators"]] == [".NET Reactor"] and r["cil"]["reactor"]["payloads"] == 1
    assert any(d["output"] == "RegAsm.exe" for d in r["cil"]["decrypted"])
    b = parse(_ms().dotnet_babel_dll())
    assert [o["name"] for o in b["obfuscators"]] == ["Babel .NET"] and b["cil"]["babel"]["strings"] >= 11


def test_settings_behind_them():
    a = modern.pure(_ms().dotnet_reactor_exe())
    assert a["c2"] == ["203.0.113.87"] and a["summary"]["Ports"] == [56001, 56002]
    b = modern.pure(_ms().dotnet_babel_dll())
    assert b["summary"]["C2"] == ["203.0.113.88:8443"] and "HTTP" in b["method"]


def test_an_address_in_base64_is_not_a_configuration():
    import base64
    msg = _ms()._proto((1, "https://203.0.113.9"), (2, 443), (3, "x"), (4, "y"), (5, "z"))
    assert modern.pure(b"MZBSJB", [base64.b64encode(msg).decode()]) is None


def test_icexloader():
    r = modern.icexloader(_ms().icexloader_exe())
    assert r["c2"] == ["facturas-panel.example"] and r["fields"]["version"] == "v3.0.187"
    assert modern.icexloader(b"MZ <|> Run In Disk") is None


def test_resource_stored_backwards():
    exe = _ms().icexloader_exe()
    how, blob, ext = _backwards(gzip.compress(exe)[::-1])
    assert blob == exe and ext == "exe" and "reverse" in how
    assert _backwards(b"\x08\x8b\x1f") is None and _backwards(bytes(range(256))) is None


@pytest.mark.parametrize("first", [True, False])
def test_reactor_table_formats(first):
    texts = ["uno", "Factura", "tres"]
    raw = b"".join(struct.pack("<i", len(t) * 2) + t.encode("utf-16-le") for t in texts)
    if first:                                             # the size of the one already asked for became its number
        raw = struct.pack("<i", 0) + raw[4:]
    assert reactor.table(raw, "uno" if first else "") == texts
    numbered = b"".join(struct.pack("<i", i) + t.encode("utf-16-le") for i, t in enumerate(texts))
    assert reactor.table(numbered, "uno") == texts


def test_method_bodies_are_put_back():
    class Pe:
        @staticmethod
        def get_offset_from_rva(rva: int) -> int:
            return rva - 0x2000

    data = bytes(256)
    recs = [(0x2010 + 16 * i, struct.pack("<II", 0x1000 + i, i)) for i in range(5)]
    raw = struct.pack("<IIII", 0x0600054E, 7, 0, 1) + b"".join(struct.pack("<II", rva, 2) + b for rva, b in recs)
    fixed, n = reactor.restore(data, Pe(), [b"noise" * 20, raw])
    assert n == 5 and all(fixed[rva - 0x2000:rva - 0x2000 + 8] == b for rva, b in recs)
    assert reactor.restore(fixed, Pe(), [raw]) == (None, 0)            # already there


def test_pool_of_strings_is_cut_without_leaving_bytes_out():
    texts = ["MetaMask", " nkbi" * 8, "x" * 300, "C:\\Users", "Factura 2026-0187"]
    raw = b"".join((bytes([len(t)]) if len(t) < 128 else bytes([len(t) & 0x7F | 0x80, len(t) >> 7])) + t.encode() for t in texts)
    assert babel.strings(raw) == texts
    assert babel.strings(b"\x00\x01\x80\xca" + raw)[-5:] == texts


def test_pointers_into_arrays():
    a = cilemu.Arr("u1", 0)
    a.data = bytearray(struct.pack("<II", 0x11223344, 0x55667788))
    p = cilemu._arith("add", cilemu._conv("conv.u", cilemu.Ref(a, 0)), 4)
    assert p.read("u4") == 0x55667788
    p.write(1, 4)
    assert a.data[4:] == b"\x01\0\0\0"
    with pytest.raises(cilemu.EmuError):
        cilemu.Ptr(a, 6).read("i4")


def test_next_stage_keeps_the_one_it_came_from():
    one = {"filename": "stage1", "source": "code-resources", "decrypted_from": "x"}
    two = {"filename": "stage2", "source": "code-resources", "decrypted_from": "stage1"}
    names = lambda r: [n["filename"] for n in r["tree"]]
    assert names(nested.merge({"tree": [one]}, {"tree": [two]}, next_stage=True)) == ["stage1", "stage2"]
    assert names(nested.merge({"tree": [one]}, {"tree": [two]})) == ["stage2"]            # a new analysis replaces the old one's


def test_the_whole_case(tmp_path, monkeypatch):
    """The three stages come out one of the other and each one gives its address."""
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    import validate_samples
    row = validate_samples.analyse("factura_2026-0187_agent.exe", _ms().dotnet_reactor_exe(), tmp_path)
    got = {(c["family"].split(" (")[0], c["c2"][0]) for c in row["c2_configs"]}
    assert got == {("Pure family", "203.0.113.87"), ("Pure family", "203.0.113.88"), ("IceXLoader", "facturas-panel.example")}


@pytest.mark.parametrize("name", ["sample_dotnet_packed_array.exe", "sample_dotnet_resource_payload.dll"])
def test_a_packer_behind_reactor_goes_on_to_be_read(name, monkeypatch):
    """Reactor's strings alone do not close the case: the payload that the program itself unpacks still comes out."""
    import zipfile

    from docutracex import dotnet
    from docutracex.dotnet import reactor
    data = zipfile.ZipFile(ROOT / "samples" / "samples.zip").read(f"dotnet/{name}", pwd=b"infected")
    only = {"strings": ["factura"], "assemblies": [], "payloads": [], "decoder": "a::b", "resource": "c", "methods": 0, "how": "x", "error": None}
    monkeypatch.setattr(reactor, "open_assembly", lambda _d: only)
    assert dotnet.parse(data)["cil"]["packed_array"]
