"""GuLoader: the key of its body, the strings it builds from constants and the address behind the changed letters."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
pytest.importorskip("capstone")

from docutracex.c2 import guloader  # noqa: E402


def _ms():
    import samplegen
    return samplegen.load()


def test_configuration():
    data = _ms().guloader_body()
    assert guloader.body_key(data) == b"\x4e\xa3\x1d\x96"
    r = guloader.guloader(data)
    assert r["fields"]["url 1"] == "https://facturas-sync.example/carga_0187.bin" and r["c2"] == ["facturas-sync.example"]
    assert "Factura/151.0" in r["fields"]["user_agent"] and "Publisher" in r["fields"]["strings"]
    assert len(r["fields"]["payload_key"]) == 612 * 2


@pytest.mark.parametrize(("stored", "real"), [("Kostsabcfacturas.example/a.bin", "https://facturas.example/a.bin"),
                                              ("Skomabc203.0.113.9/a.bin", "http://203.0.113.9/a.bin"),
                                              ("https://facturas.example/a.bin", "https://facturas.example/a.bin"),
                                              ("Software\\Microsoft", ""), ("Publisher", "")])
def test_the_letters_of_the_address(stored, real):
    assert guloader.address(stored) == real


def test_other_data_is_not_guloader():
    assert guloader.guloader(os.urandom(120_000)) is None
    assert guloader.guloader(b"Factura 2026-0187 " * 8000) is None
    assert guloader.guloader(_ms().latrodectus_dll()) is None


def test_the_whole_case(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    import validate_samples
    row = validate_samples.analyse("Facturas.dat", _ms().guloader_body(), tmp_path)
    assert [(c["family"], c["c2"]) for c in row["c2_configs"]] == [("GuLoader", ["facturas-sync.example"])]
