"""Data XORed with a short repeating key that gives the key away: where the original was zero, the key is in clear.

A program has long runs of zeros (the padding of its sections, its empty tables), and so has what a loader keeps next to
it. So the encrypted data repeats itself at the length of the key, and the commonest byte of each column is the key.
Nothing is guessed: the result counts only when a program that was not there before comes out."""

from __future__ import annotations

import struct

MIN_SIZE = 4096
MAX_SIZE = 64 * 1024 * 1024
MAX_KEY = 512
_LOOK = 512 * 1024                     # how much of it tells the length of the key


def programs(data: bytes, limit: int = 8) -> list[tuple[int, int]]:
    """(offset, size) of the PE files inside, by their headers; the ones inside another one too."""
    out: list[tuple[int, int]] = []
    at = data.find(b"MZ")
    while at >= 0 and len(out) < limit:
        size = pe_size(data, at)
        if size:
            out.append((at, size))
        at = data.find(b"MZ", at + 2)
    return out


def pe_size(data: bytes, at: int = 0) -> int:
    """The size on disk of the PE at ``at`` (its last section), or 0."""
    try:
        e = struct.unpack_from("<I", data, at + 0x3C)[0]
        if not 0x40 <= e <= 0x1000 or data[at + e:at + e + 4] != b"PE\0\0":
            return 0
        n, opt = struct.unpack_from("<H", data, at + e + 6)[0], struct.unpack_from("<H", data, at + e + 20)[0]
        if not 1 <= n <= 96 or opt not in range(0xE0, 0x200):
            return 0
        end = 0
        for i in range(n):
            raw_size, raw = struct.unpack_from("<II", data, at + e + 24 + opt + 40 * i + 16)
            end = max(end, raw + raw_size if raw_size else 0)
        return end if 0 < end <= len(data) - at else 0
    except struct.error:
        return 0


def _period(raw: bytes) -> int:
    """The shift at which the data repeats itself most, or 0."""
    import numpy as np
    a = np.frombuffer(raw[-_LOOK:], dtype=np.uint8)
    top = min(MAX_KEY, len(a) // 8)
    same = np.array([0.0, 0.0] + [float(np.mean(a[p:] == a[:-p])) for p in range(2, top)])
    best = float(same.max(initial=0.0))
    if best < 0.03:                               # random data: 0.004
        return 0
    return next(p for p in range(2, top) if same[p] >= 0.85 * best)


def xor(data: bytes, key: bytes) -> bytes:
    import numpy as np
    a = np.frombuffer(data, dtype=np.uint8)
    return (a ^ np.resize(np.frombuffer(key, dtype=np.uint8), len(a))).tobytes()


def find(raw: bytes) -> tuple[bytes, bytes] | None:
    """(key, plain) when the data is a program, or has one in it, under a repeating XOR key."""
    if not MIN_SIZE <= len(raw) <= MAX_SIZE or raw[:2] == b"MZ" or programs(raw, 1):
        return None
    import numpy as np
    p = _period(raw)
    if not p:
        return None
    look = np.frombuffer(raw[len(raw) % p:][-(_LOOK // p) * p:] if len(raw) > _LOOK else raw[:len(raw) // p * p], dtype=np.uint8)
    shift = (len(raw) - len(look)) % p if len(raw) > _LOOK else 0
    table = look.reshape(-1, p)
    column = [int(np.bincount(table[:, i], minlength=256).argmax()) for i in range(p)]
    key = bytes(column[(i - shift) % p] for i in range(p))
    if not any(key):
        return None
    key = next(key[:q] for q in range(1, p + 1) if p % q == 0 and key[:q] * (p // q) == key)
    plain = xor(raw, key)
    return (key, plain) if programs(plain, 1) else None
