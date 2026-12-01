"""MSAP payloads bigger than one 64 KB XPRESS Huffman chunk are decompressed whole."""

from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms  # noqa: E402

from docutracex import msap  # noqa: E402


def _plain(payload: bytes) -> bytes:
    capi = (b"\x0a\x51\xe5\xc0" + bytes([0x18, 0, 0, 4]) + struct.pack("<QQ", len(payload), len(payload))
            + b"\x00" * 4 + _ms()._xpress_huffman_literals(payload))
    return b"\x01" + struct.pack("<I", len(payload)) + capi


def test_three_chunks_come_out_whole() -> None:
    rnd = random.Random(187)
    payload = b"MZ" + bytes(rnd.randrange(256) for _ in range(2 * 65536 + 2558))     # 133 632 bytes
    data, how = msap._decompress(_plain(payload))
    assert data == payload and any("Huffman" in h for h in how)


def test_container_round_trip_with_a_large_payload() -> None:
    rnd = random.Random(2026)
    payload = b"MZ" + bytes(rnd.randrange(256) for _ in range(100_000))
    key = "factura-0187-msap-key"
    box = msap.encrypt(key.encode(), b"Fct0187\x01", _plain(payload))
    loader = _ms().MZ_STUB + b"\x00" * 16 + _ms()._stack_string_x64(key) + b"\xc9\xc3"   # the key built on the stack
    assert msap.open_container(box, loader)["data"] == payload
