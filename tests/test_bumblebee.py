"""Bumblebee: the payload kept as arrays of numbers under a growing key, and its settings."""

from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]

from docutracex.c2 import native_loaders  # noqa: E402
from docutracex.resolve import arrays  # noqa: E402


def _ms():
    import samplegen
    return samplegen.load()


def test_settings():
    r = native_loaders.bumblebee(_ms().bumblebee_payload_dll())
    assert r["fields"]["servers"] == ["198.51.100.24:443", "192.0.2.77:443"] and r["fields"]["botnet"] == "factura0187"
    assert len(r["fields"]["decoys"]) == 3 and r["fields"]["rc4_key"] == "Fct0187Bee"
    assert native_loaders.bumblebee(_ms().latrodectus_dll()) is None


def test_the_constant_of_an_array_is_its_divisor():
    values = random.Random(237).randbytes(3000)
    raw = b"\1\2\3\4" * 40 + b"".join(struct.pack("<I", v * 237) for v in values) + b"\xff\xff\xff\x7f" * 30
    (k, got), = arrays.multiples(raw)
    assert k == 237 and values in got
    for at in (1, 5, 14, 15):                              # with zeros near its start, it is still whole
        for n in (1, 2, 3):
            odd = b"\x07" + bytes(b or 1 for b in values[1:at]) + bytes(n) + values[at + n:]
            (k, got), = arrays.multiples(b"\1\2\3\4" * 40 + b"".join(struct.pack("<I", v * 237) for v in odd))
            assert k == 237 and got == odd
    assert arrays.multiples(b"".join(struct.pack("<I", i * 8) for i in range(5000))) == []          # a table of offsets
    assert arrays.multiples(random.Random(40).randbytes(40_000)) == []


def test_the_pieces_go_where_their_key_says():
    r = arrays.find(_ms().bumblebee_arrays_dll())
    assert sorted(r["arrays"]) == [13, 41, 1187] and r["step"] == 0x2A19B400
    (at, size), = r["programs"]
    assert r["plain"][at:at + size] == _ms().bumblebee_payload_dll()


def test_nothing_in_other_programs():
    assert arrays.find(_ms().latrodectus_sideload_dll()) is None and arrays.find(b"MZ" + bytes(5000)) is None


def test_the_whole_case(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    import validate_samples
    row = validate_samples.analyse("factura_tools.dll", _ms().bumblebee_arrays_dll(), tmp_path)
    assert [(c["family"], c["c2"]) for c in row["c2_configs"]] == [("Bumblebee", ["198.51.100.24", "192.0.2.77"])]
