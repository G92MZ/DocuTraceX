"""A payload under AES with its key right before it, in the data of a program that decrypts it with the functions of Windows.

A common shape in small loaders: the key (often used as the initial vector too), then the data. Each place where data can start is
tried with what goes before it, and the result counts only when a program or a Donut comes out. Nothing runs."""

from __future__ import annotations

import struct
from typing import Any

MAX_SIZE = 64 * 1024 * 1024
MIN_DATA = 0x1000
WINDOW = 0x8000                 # of each section, from its start: where the key is looked for


def _starts(head: bytes) -> bool:
    if head[:1] == b"\xe8" and head[1:5] == head[5:9] and 0x400 <= struct.unpack_from("<I", head, 1)[0] <= MAX_SIZE:
        return True                                                        # a Donut: its size, twice
    return head[:2] == b"MZ" and len(head) >= 0x40 and head[0x3A:0x3C] == b"\0\0" and 0x40 <= struct.unpack_from("<I", head, 0x3C)[0] < 0x400


def find(pe: bytes) -> list[dict[str, Any]]:
    """[{data, key, offset, how}] of what is under AES-CBC in the data sections of a program that imports the decryption."""
    if len(pe) > MAX_SIZE or not (b"BCryptDecrypt" in pe or b"CryptDecrypt" in pe):
        return []
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    import pefile
    try:
        sections = [(s.PointerToRawData, s.SizeOfRawData) for s in pefile.PE(data=pe, fast_load=True).sections if not s.Characteristics & 0x20000000]
    except Exception:  # noqa: BLE001  (a damaged PE)
        return []
    out: list[dict[str, Any]] = []
    for start, size in sections[:16]:
        end = min(start + size, len(pe))
        for at in range(start + 16, min(start + WINDOW, end - MIN_DATA), 4):
            before = pe[max(at - 48, 0):at]
            tries = [(before[-16:], before[-16:], "its key is also the initial vector")]
            if len(before) == 48:
                tries += [(before[-32:-16], before[-16:], "key and initial vector before it"), (before[-16:], before[-32:-16], "initial vector and key before it"),
                          (before[-48:-16], before[-16:], "key and initial vector before it"), (before[-32:], before[-48:-32], "initial vector and key before it")]
            for key, iv, how in tries:
                if len(set(key)) < 8:                                      # padding, text of one letter: not a key
                    continue
                head = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(pe[at:at + 0x40])
                if not _starts(head):
                    continue
                data = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor().update(pe[at:at + (end - at) // 16 * 16])
                if data[:1] == b"\xe8" and struct.unpack_from("<I", data, 1)[0] + 5 > len(data):
                    continue
                out.append({"data": data, "key": key.hex(" ", 4), "offset": at, "how": f"AES-{len(key) * 8}-CBC, {how}"})
                break
            if out and out[-1]["offset"] == at or len(out) >= 8:
                break                                                      # one for each section
    return out
