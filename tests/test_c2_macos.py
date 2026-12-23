"""macOS stealers: the AppleScript ones, read from their text, and the C++ builds of Atomic, read from their code."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import samplegen  # noqa: E402

from docutracex.c2 import families, macos, stealers  # noqa: E402

ms = samplegen.load()


def test_applescript_stealer():
    (r,) = stealers.extract_all(ms.macos_applescript_sh())
    s = r["summary"]
    assert r["family"] == "MacSync Stealer" and r["kind"] == "stealer" and r["confidence"] == "high"
    assert r["c2"] == ["recogida.example"] and s["Sends what it takes to"] == ["https://recogida.example/enviar"]
    assert s["Downloads"] == ["https://monedero.example/copia/factura-0187"]
    assert s["Build"] == "factura-0187" and s["Version"] == "1.0.0_ejemplo" and s["API key"] == "0187ejemplo0187"
    assert s["Address written in the script"].startswith("203.0.113.87") and "203.0.113.87" not in r["c2"]


@pytest.mark.parametrize("text", [
    b"osascript -e 'display dialog \"Clave\" default answer \"\" with hidden answer'\nditto -c -k a b.zip\n",
    b"do shell script \"curl -L https://descargas.example/visor.dmg -o /tmp/visor.dmg\"\n",
    b"echo Login Data login.keychain-db Exodus ditto -c -k Telegram Desktop/tdata\n"])
def test_ordinary_scripts_are_not_stealers(text):
    assert macos.extract(text) is None


def test_atomic_cpp_build():
    pytest.importorskip("capstone")
    data = ms.macho_amos()
    assert b"203.0.113.87" not in data and b"POST" not in data
    (r,) = stealers.extract_all(data)
    assert r["family"] == "Atomic Stealer (AMOS)" and r["kind"] == "stealer" and r["c2"] == ["203.0.113.87:8080"]
    assert r["summary"]["C2"] == ["http://203.0.113.87:8080/recogida"]
    assert r["summary"]["Request fields"] == ["Host", "uuid", "user"]
    assert "copies the login keychain" in r["summary"]["Behaviour"]


def test_atomic_without_the_disassembler_is_still_named(monkeypatch):
    monkeypatch.setitem(sys.modules, "capstone", None)
    r = macos.extract(ms.macho_amos())
    assert r["family"] == "Atomic Stealer (AMOS)" and r["kind"] == "indicators" and r["c2"] == []


def test_other_mach_o_files_and_java_classes():
    assert macos.extract(ms.macho_stub()) is None
    assert macos.extract(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(400)) is None
    assert macos.extract(ms.macho_amos()[:0x1100]) is None


def test_family_card():
    assert any(f["id"] == "macos-stealers" and "Atomic Stealer" in f["match"] for f in families.FAMILIES)
