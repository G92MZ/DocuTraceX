"""The quick test before the Cobalt Strike tools: it says no only when neither of them can find anything."""

from __future__ import annotations

import random
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
ms = pytest.importorskip("make_samples", reason="scripts/make_samples.zip not unpacked")

from docutracex.c2 import cobalt, cobalt_quick as q  # noqa: E402

R = random.Random(20260187)


def _x(b: bytes, key: bytes) -> bytes:
    return bytes(c ^ key[i % len(key)] for i, c in enumerate(b))


CONFIG = _x(ms.cs_beacon_blob()[len(ms.C2_STUB):], b"\x2e")


def _pe(section: bytes, cert: bytes = b"") -> bytes:
    """A 64-bit program with one section and, after it, a certificate table."""
    n = (len(section) + 511) // 512 * 512
    h = bytearray(0x400)
    h[:2] = b"MZ"
    struct.pack_into("<I", h, 0x3C, 0x80)
    h[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", h, 0x84, 0x8664, 1, 0x60000000, 0, 0, 240, 0x22)
    struct.pack_into("<H", h, 0x98, 0x20B)
    struct.pack_into("<I", h, 0x98 + 108, 16)
    if cert:
        struct.pack_into("<II", h, 0x98 + 112 + 32, 0x400 + n, len(cert))
    struct.pack_into("<8sIIII", h, 0x98 + 240, b".data", n, 0x1000, n, 0x400)
    return bytes(h) + section.ljust(n, b"\0") + cert


def _chain(b: bytes, key: int) -> bytes:
    b += b"\0" * (-len(b) % 4)
    out, p = [], key
    for (d,) in struct.iter_unpack("<I", b):
        p ^= d
        out.append(p)
    return struct.pack("<II", key, key ^ len(b)) + struct.pack(f"<{len(out)}I", *out)


NOISE = R.randbytes(700)


@pytest.mark.parametrize("key", [0, 0x2E, 0x69, 0x90, 0xFF])
def test_a_configuration_under_any_byte(key: int) -> None:
    block = _x(CONFIG, bytes([key]))
    assert q.possible(NOISE + block) and q.possible(_pe(NOISE + block))
    without_header = bytes(6) + CONFIG[6:]                      # settings renumbered: the RSA key is still there
    assert q.possible(NOISE + _x(without_header, bytes([key])))


@pytest.mark.parametrize("n", [4, 5, 11, 16])
def test_a_configuration_under_a_longer_key(n: int) -> None:
    assert q.possible(NOISE + _x(CONFIG, R.randbytes(n)))


def test_the_layers_around_a_beacon() -> None:
    inner, key = _pe(NOISE + _x(CONFIG, b"\x2e")), R.randbytes(4)
    assert q.possible(_pe(struct.pack("<II", 1, len(inner)) + key + bytes(4) + _x(inner, key)))
    assert q.possible(_pe(bytes(range(40)) + _chain(inner, 0x5A17C3E9)))
    assert q.possible(NOISE[:90] + _chain(inner, 0x5A17C3E9))
    kit = _chain(inner, 0x01020304)
    assert q.possible(_pe(struct.pack("<II", 0x400 + 16, len(kit)) + key + bytes(8) + _x(kit, key)))
    # 4.11: the settings of the obfuscation, with sizes that add up; 4.8: the guardrails, mirrored on what precedes them
    assert q.possible(NOISE + struct.pack("<3H", 1, 0, 1) + struct.pack("<IIIIII", 9000, 8016 + 64, 2, 64, 8900, 8000) + NOISE)
    before = R.randbytes(6)
    assert q.possible(NOISE + before + _x(before[::-1], _x(b"\0\6\0\1\0\2", b"\x8a")) + NOISE)


def test_the_samples_of_the_repo() -> None:
    for make in (ms.cs_beacon_blob, ms.cs_stager_license_bin):
        assert q.possible(make())


def test_ordinary_files_are_let_through() -> None:
    words = b"Factura de prueba, sin nada dentro. " * 400
    oid = b"\x30\x0d" + q._OID + b"\x05\x00"
    assert not q.possible(_pe(words)) and not q.possible(_pe(R.randbytes(40000))) and not q.possible(words)
    assert not q.possible(_pe(words, cert=NOISE + oid + NOISE))              # signed: its certificate has an RSA key
    assert q.possible(_pe(words + oid))                                      # the same outside of it
    # a table of offsets, and zeros
    assert not q.possible(_pe(b"".join(struct.pack("<II", 0x400 + 8 * i + 16, 40) for i in range(500)) + bytes(3000)))


def test_the_tools_are_not_started_for_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def no(*_a, **_k):  # noqa: ANN002, ANN003, ANN202
        raise AssertionError("a tool was started")
    monkeypatch.setattr(cobalt.subprocess, "run", no)
    p = tmp_path / "a.exe"
    p.write_bytes(_pe(b"Factura de prueba. " * 200))
    assert cobalt.extract(p, p.read_bytes()) is None
