"""PlugX: the block of settings under RC4 with the number before it as key."""

from __future__ import annotations

import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from docutracex.c2 import native_loaders  # noqa: E402


def _ms():
    import samplegen
    return samplegen.load()


def test_settings():
    r = native_loaders.plugx(_ms().plugx_dll())
    assert r["summary"]["C2"] == ["actualiza-facturas.example:443", "203.0.113.77:8080"]
    assert r["fields"]["campaign"] == "0187" and r["fields"]["decoy"] == "Relación de facturas 2026.docx"
    assert r["fields"]["settings"] == ["FacturaMutex"] and r["fields"]["rc4_key"] == "187FAC"


def test_nothing_in_other_programs():
    import binkit as bk
    assert native_loaders.plugx(_ms().bumblebee_payload_dll()) is None
    noise = struct.pack("<II", 77, 0) + os.urandom(20_000)
    assert native_loaders.plugx(bk.pe(bits=32, dll=True, sections=[(".data", noise, 0xC0000040)])) is None


def test_the_whole_case(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    import validate_samples
    row = validate_samples.analyse("factura.dll", _ms().plugx_dll(), tmp_path)
    assert [(c["family"], c["c2"]) for c in row["c2_configs"]] == [("PlugX", ["actualiza-facturas.example", "203.0.113.77"])]
