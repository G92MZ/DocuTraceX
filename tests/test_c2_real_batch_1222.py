"""What a batch of real samples taught the C2 tab (December 2026), reproduced with inert ones: the current and the
first Havoc Demon, Kharon, Sliver under Garble, the Havoc teamserver, and disk images that are UDF only."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import samplegen  # noqa: E402

from docutracex import unlock  # noqa: E402
from docutracex.c2 import families, golang_c2, modern  # noqa: E402

ms = samplegen.load()


def _one(data: bytes) -> dict:
    (r,) = modern.extract_all(data)
    return r


# --- Havoc -----------------------------------------------------------------------------------------------

def test_demon_of_the_current_builder():
    r = _one(ms.havoc_demon_options_dll())
    s = r["summary"]
    assert r["family"] == "Havoc (Demon)" and s["C2"] == ["https://panel.factura-visor.example:443"]
    assert s["Sleep"] == "7 s, jitter 25 %" and s["Method"] == "POST" and s["URIs"] == ["/"]
    assert s["Sleep obfuscation"] == "Ekko with a jmp rbx gadget" and s["Stack spoofing"] == "yes"
    assert s["Proxy loading"] == "RtlRegisterWait" and s["AMSI / ETW patch"] == "hardware breakpoints"


def test_demon_of_the_first_builders():
    r = _one(ms.havoc_demon_first_dll())
    s = r["summary"]
    assert s["C2"] == [f"https://{ms.C2_IP}:4443"] and s["Sleep"] == "3 s" and "Method" not in s
    assert s["Spawn to (x86)"] == "C:\\Windows\\SysWOW64\\notepad.exe" and s["Headers"] == ["Content-type: */*"]


def test_demon_over_smb_shows_its_pipe():
    import struct

    def w(t: str) -> bytes:
        b = (t + "\x00").encode("utf-16-le")
        return struct.pack("<I", len(b)) + b
    cfg = (b"\x00" * 32 + struct.pack("<IIII", 2, 0, 1, 1) + w("C:\\Windows\\System32\\notepad.exe")
           + w("C:\\Windows\\SysWOW64\\notepad.exe") + struct.pack("<6I", 0, 0, 0, 0, 0, 0) + w("\\\\.\\pipe\\factura0187")
           + struct.pack("<QI", 0, 0) + b"\x00" * 64)
    r = _one(b"MZ" + b"\x00" * 62 + cfg)
    assert r["summary"]["Pipe"] == "\\\\.\\pipe\\factura0187" and r["c2"] == [] and "SMB" in r["summary"]["Note"]


def test_spawn_programs_without_a_listener_are_not_a_demon():
    data = ms.havoc_demon_options_dll()
    cut = data.index("POST".encode("utf-16-le"))
    assert modern.havoc(data[:cut] + b"\xcc" * 600) is None


# --- Kharon ----------------------------------------------------------------------------------------------

def test_kharon_web_profile():
    r = _one(ms.kharon_agent_exe())
    s = r["summary"]
    assert r["family"] == "Kharon (AdaptixC2)" and r["confidence"] == "high"
    assert s["C2"] == ["cdn-update.example.net:443", f"{ms.C2_IP}:8443"] and s["URIs"] == ["/enviar/factura"]
    assert s["Agent ID"] == "0f1e2d3c-4b5a-4678-8a9b-0187fac20260" and s["Pipe"] == "\\\\.\\pipe\\kharon_factura"


def test_kharon_needs_a_trace_of_its_own():
    data = ms.kharon_agent_exe()
    for t in (b"Kharon", b"kharon", b"MAX_DOWNLOADS_REACHED", b"Upload completed ID", b"Unable To Initialize"):
        data = data.replace(t, b"X" * len(t))
    assert modern.kharon(data) is None


# --- Go ----------------------------------------------------------------------------------------------------

def test_sliver_is_named_under_garble():
    data = ms.sliver_garble_elf()
    assert golang_c2.prefilter(data)
    (r,) = golang_c2.extract(Path("/nonexistent/x"), data)
    assert r["family"] == "Sliver" and r["kind"] == "indicators" and r["confidence"] == "high"
    assert r["c2"] == [] and "Garble" in r["summary"]["Note"]        # the plain URL is a library's, not its C2


def test_a_few_of_those_names_are_not_sliver():
    data = ms.sliver_garble_elf()
    for n in golang_c2.SLIVER_NAMES[:12]:
        data = data.replace(n, b"_" * len(n))
    assert golang_c2.sliver_names(data) == [] and golang_c2.extract(Path("/nonexistent/x"), data) == []


# --- disk images ------------------------------------------------------------------------------------------

def test_udf_only_image(tmp_path):
    p = tmp_path / "factura.iso"
    p.write_bytes(ms.udf_only_iso())
    det = unlock.detect(p)
    assert det["kind"] == "7zip:udf" and det["detail"] == "UDF disk image"
    from docutracex.parsers.unpack import sevenzip_exe
    if sevenzip_exe() is None:
        rec = unlock.extract_archive(p, tmp_path / "out", [])
        assert [f["rule"] for f in rec["findings"]] == ["archive_not_extracted"]     # said, not passed over
        pytest.skip("7-Zip not in tools/")
    rec = unlock.extract_archive(p, tmp_path / "out", [])
    assert sorted(e["name"] for e in rec["entries"]) == ["Factura_0187.lnk", "factlib.dll"]


def test_the_new_families_have_their_card():
    ids = {f["id"] for f in families.FAMILIES}
    assert {"kharon", "bumblebee"} <= ids
