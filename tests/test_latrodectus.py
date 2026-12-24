"""Latrodectus: the payload in a resource whose key its zeros give away, and its encrypted strings."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from docutracex.c2 import native_loaders  # noqa: E402
from docutracex.resolve import padkey  # noqa: E402


def _ms():
    import samplegen
    return samplegen.load()


def _xor(data: bytes, key: bytes) -> bytes:
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(data))


@pytest.mark.parametrize("old", [False, True])
def test_configuration(old):
    r = native_loaders.latrodectus(_ms().latrodectus_dll(old))
    assert r["c2"] == ["facturas-sync.example", "pagos-sync.example"] and r["fields"]["campaign"] == "Factura"
    assert r["fields"]["rc4_key"] == "Fct0187TrafficKey" and ("AES" in r["method"]) is not old


def test_other_programs_are_not_latrodectus():
    assert native_loaders.latrodectus(_ms().kharon_agent_exe()) is None
    assert native_loaders.latrodectus(b"MZ" + bytes(100)) is None


@pytest.mark.parametrize("key", [b"ab", b"Fct$0187!Inerte?xQ2026\0", bytes(range(1, 200)), b"kk7"])
@pytest.mark.parametrize("front", [0, 516, 3])
def test_the_padding_gives_the_key(key, front):
    pe = _ms().latrodectus_dll()
    got = padkey.find(_xor(bytes(range(7, 7 + front % 249)).ljust(front, b"\x90") + pe, key))
    assert got and got[0] == key and padkey.programs(got[1])[0] == (front, len(pe))


def test_nothing_without_a_program_behind():
    assert padkey.find(os.urandom(50_000)) is None
    assert padkey.find(_xor(b"Factura 2026-0187 " * 900, b"clave")) is None
    assert padkey.find(_ms().latrodectus_dll()) is None                  # not encrypted


def test_the_whole_case(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    import validate_samples
    row = validate_samples.analyse("vcfactura.dll", _ms().latrodectus_sideload_dll(), tmp_path)
    assert [(c["family"], c["c2"][0]) for c in row["c2_configs"]] == [("Latrodectus", "facturas-sync.example")]
