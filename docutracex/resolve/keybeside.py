"""A payload with its key beside it, in the data of the program that opens it.

A common shape in small loaders: the key, then the data. Under AES (the key is often the initial vector too) with the functions of
Windows; under RC4 with code of their own; or under AES with a password that is one of the texts the loader keeps as lists of numbers.
Each place where data can start is tried with what goes before it, and the result counts only when a program comes out. Nothing runs."""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections import Counter
from typing import Any

MAX_SIZE = 64 * 1024 * 1024
MIN_DATA = 0x1000
WINDOW = 0x8000                 # of each section, from its start: where the key is looked for


def _starts(head: bytes) -> bool:
    if head[:1] == b"\xe8" and head[1:5] == head[5:9] and 0x400 <= struct.unpack_from("<I", head, 1)[0] <= MAX_SIZE:
        return True                                                        # a Donut: its size, twice
    return head[:2] == b"MZ" and len(head) >= 0x40 and head[0x3A:0x3C] == b"\0\0" and 0x40 <= struct.unpack_from("<I", head, 0x3C)[0] < 0x400


def _entropy(raw: bytes) -> float:
    return -sum(n / len(raw) * math.log2(n / len(raw)) for n in Counter(raw).values()) if raw else 0.0


def find(pe: bytes) -> list[dict[str, Any]]:
    """[{data, key, offset, how}] of the programs kept next to their key in the data sections of a PE."""
    if len(pe) > MAX_SIZE:
        return []
    import pefile
    try:
        sections = [(s.PointerToRawData, min(s.SizeOfRawData, len(pe) - s.PointerToRawData)) for s in pefile.PE(data=pe, fast_load=True).sections
                    if not s.Characteristics & 0x20000000 and s.PointerToRawData < len(pe)]
    except Exception:  # noqa: BLE001  (a damaged PE)
        return []
    return [*_aes(pe, sections), *_rc4(pe, sections), *_listed_password(pe, sections)]


RC4_MIN = 0x8000                # of data, for a key of any kind to be looked for before it
RC4_WINDOW = 0x1000


def _rc4(pe: bytes, sections: list[tuple[int, int]]) -> list[dict[str, Any]]:
    """A program under RC4, right after its key (5 to 64 bytes, with zeros up to where the data starts)."""
    from .transforms import rc4
    out = []
    for start, size in sections[:16]:
        end = start + size
        if size < RC4_MIN or _entropy(pe[start + RC4_MIN // 2:start + RC4_MIN]) < 7.6:
            continue
        for k in range(start, min(start + RC4_WINDOW, end - RC4_MIN), 16):
            tried = set()
            for at in range(k + 8, k + 68, 4):
                beside = pe[k:at]
                for key in {beside, beside.rstrip(b"\0")}:
                    if len(key) < 5 or key in tried or len(beside) - len(key) > 15 or len(set(key)) < 4:
                        continue
                    tried.add(key)
                    if rc4(pe[at:at + 2], key) != b"MZ" or not _starts(rc4(pe[at:at + 0x40], key)):
                        continue
                    data = _program(rc4(pe[at:end], key))
                    if data:
                        out.append({"data": data, "key": _shown(key), "offset": at, "how": "RC4, its key goes right before it"})
                        break
                else:
                    continue
                break
            else:
                continue
            break                                                          # one for each section
    return out


def _shown(key: bytes) -> str:
    return key.decode() if all(32 <= b < 127 for b in key) else key.hex(" ", 4)


def _program(data: bytes) -> bytes:
    """The PE that the data starts with, without what goes after it; nothing when it is not one."""
    import pefile
    try:
        p = pefile.PE(data=data, fast_load=True)
        size = max((s.PointerToRawData + s.SizeOfRawData for s in p.sections), default=0)
    except Exception:  # noqa: BLE001  (not a PE)
        return b""
    return data[:size] if 0x200 <= size <= len(data) + 0x200 else b""


_LIST = re.compile(rb"(?<![0-9a-fA-F,])(?:[0-9a-fA-F]{1,2},){5,300}(?:[0-9a-fA-F]{1,2})?(?![0-9a-fA-F,])")
_API = re.compile(r"(?:Nt|Zw|Rtl|Ldr|Virtual|Create|Get|Load|Write)[A-Z][A-Za-z]{4,40}|[A-Za-z]:\\[\w\\ .]{4,120}|\w{3,20}\.(?:dll|exe)")
_BLOCK2 = re.compile(rb"[\x8b\xb8]\0{7}\x40\0{7}", re.S)                   # bytes 16 to 32 of every program that a linker writes
MAX_LISTS = 400


def _listed_password(pe: bytes, sections: list[tuple[int, int]]) -> list[dict[str, Any]]:
    """A loader that keeps its texts as lists of numbers (``28,14,36,…``), each number a byte to which its position was added and an XOR with a
    key of 16 bytes was given. The key is a little before the first list, and one of the texts is the password of the program in its data (AES-256-CBC,
    SHA-256 of the password)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    for start, size in sections[:16]:
        rows = [m for _n, m in zip(range(MAX_LISTS), _LIST.finditer(pe, start, start + size))]
        if len(rows) < 4:
            continue
        lists = [bytes(int(x, 16) for x in m[0].split(b",") if x) for m in rows]

        def text(row: bytes, key: bytes) -> str:
            return bytes((c - i & 255) ^ key[i % 16] for i, c in enumerate(row)).decode("latin-1")
        at = rows[0].start()
        key = next((pe[q:q + 16] for q in (start, *range(at - 16, max(start, at - 512) - 1, -1))
                    if q + 16 <= at and sum(bool(_API.fullmatch(text(r, pe[q:q + 16]).rstrip("\0"))) for r in lists[:12]) >= 2), b"")
        if not key:
            continue
        texts = list(dict.fromkeys(t for t in (text(r, key).rstrip("\0") for r in lists) if t.isprintable()))
        for word in [t for t in reversed(texts) if not _API.fullmatch(t)][:40]:
            secret = hashlib.sha256(word.encode("latin-1")).digest()
            for s0, length in sections[:16]:
                head = pe[s0:s0 + min(length, WINDOW)]
                for off in range(0, 16, 4):
                    blocks = head[off:off + (len(head) - off) // 16 * 16]
                    plain = Cipher(algorithms.AES(secret), modes.CBC(bytes(16))).decryptor().update(blocks)
                    hit = next((m for m in _BLOCK2.finditer(plain) if not m.start() % 16 and m.start()), None)
                    if not hit:
                        continue
                    pos = s0 + off + hit.start() - 16
                    body = pe[pos:pos + (s0 + length - pos) // 16 * 16]
                    data = Cipher(algorithms.AES(secret), modes.CBC(bytes(16))).decryptor().update(body)
                    data = _program(bytes.fromhex("4d5a90000300000004000000ffff0000") + data[16:])      # the vector is made when it runs: its first bytes, as usual
                    if data:
                        return [{"data": data, "key": word, "offset": pos, "texts": texts,
                                 "how": "AES-256-CBC, its password is one of the texts the loader keeps as lists of numbers"}]
    return []


def _aes(pe: bytes, sections: list[tuple[int, int]]) -> list[dict[str, Any]]:
    """What is under AES-CBC in the data of a program that imports the decryption."""
    if not (b"BCryptDecrypt" in pe or b"CryptDecrypt" in pe):
        return []
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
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
