"""A program kept as arrays of numbers: how a family of crypters (Bumblebee's among them) hides its payload in the data of
a program without any encrypted-looking block.

Each number of an array is one, two or three bytes of the payload multiplied by a constant, a different one per array: the
greatest common divisor of the array *is* the constant. What comes out is under a key of 32 bits that grows by the same
amount from each dword to the next: where the payload is zero the key is in clear, so the commonest difference gives the
step, and the value of the key at the start of each array says where in the payload that array goes.

Arithmetic on the bytes of the file, nothing else; it counts only when a program comes out."""

from __future__ import annotations

import struct
from typing import Any

from .padkey import programs

MIN_VALUES = 1000
MIN_TOTAL = 32 * 1024
MAX_SECTION = 32 * 1024 * 1024
_WINDOW = 64


def _data_sections(data: bytes) -> list[bytes]:
    try:
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if data[e:e + 4] != b"PE\0\0":
            return []
        n, opt = struct.unpack_from("<H", data, e + 6)[0], struct.unpack_from("<H", data, e + 20)[0]
        out = []
        for i in range(min(n, 96)):
            at = e + 24 + opt + 40 * i
            size, raw = struct.unpack_from("<II", data, at + 16)
            flags = struct.unpack_from("<I", data, at + 36)[0]
            if not flags & 0x20000000 and 4 * MIN_VALUES <= size <= MAX_SECTION:
                out.append(data[raw:raw + size])
        return out
    except struct.error:
        return []


def multiples(raw: bytes) -> list[tuple[int, bytes]]:
    """(constant, bytes) of each array of dwords that are all multiples of one constant."""
    import numpy as np
    a = np.frombuffer(raw[:len(raw) // 4 * 4], dtype="<u4")
    out: list[tuple[int, bytes]] = []
    i = 0
    while i + _WINDOW <= len(a):
        w = a[i:i + _WINDOW]
        g = int(np.gcd.reduce(w)) if np.count_nonzero(w) >= _WINDOW // 2 else 0
        if g < 3 or g & (g - 1) == 0:                       # (a table of offsets has a power of two)
            i += _WINDOW // 4
            continue
        start, end = i, i + _WINDOW
        while start:                                       # a zero is a value too, if there are more of them before it
            j = next((j for j in range(start - 1, max(start - 5, -1), -1) if a[j]), -1)
            if j < 0 or a[j] % g:
                break
            start = j
        while end < len(a):                                 # in blocks: arrays have hundreds of thousands
            block = a[end:end + 4096] % g != 0
            n = int(block.argmax()) if block.any() else len(block)
            end += n
            if n < len(block):
                break
        values = a[start:end] // g
        top = int(values.max())
        width = (top.bit_length() + 7) // 8
        # bytes: the largest value of a real array is close to 255, 65535 or 16777215
        if len(values) >= MIN_VALUES and 1 <= width <= 3 and top >= (1 << 8 * width) * 0.98 - 1:
            out.append((g, values.astype(">u4").view("u1").reshape(-1, 4)[:, 4 - width:].tobytes()))
        i = end
    return out


def _step(raw: bytes) -> tuple[int, int]:
    """(step, how many times) of the commonest difference between consecutive dwords."""
    import numpy as np
    best = (0, 0)
    for shift in range(4):
        a = np.frombuffer(raw[shift:shift + (len(raw) - shift) // 4 * 4], dtype="<u4")
        if len(a) < 64:
            continue
        v, c = np.unique(a[1:] - a[:-1], return_counts=True)
        j = int(c.argmax())
        if v[j] and c[j] > best[1]:
            best = (int(v[j]), int(c[j]))
    return best


def _first(raw: bytes, step: int) -> tuple[int, int, int]:
    """(times, shift, key at the first dword after the shift) with that step."""
    import numpy as np
    best = (0, 0, 0)
    for shift in range(4):
        a = np.frombuffer(raw[shift:shift + (len(raw) - shift) // 4 * 4], dtype="<u4")
        if len(a) < 64:
            continue
        v, c = np.unique(a - np.arange(len(a), dtype=np.uint32) * np.uint32(step), return_counts=True)
        j = int(c.argmax())
        best = max(best, (int(c[j]), shift, int(v[j])))
    return best


def join(pieces: list[bytes]) -> tuple[bytes, int] | None:
    """(payload, step): the pieces under one key that grows, each put where its key says."""
    import numpy as np
    steps = sorted((_step(p)[::-1] for p in pieces), reverse=True)
    if not steps or steps[0][0] < 32:
        return None
    step = steps[0][1]
    low = (step & -step).bit_length() - 1
    turn = 1 << (32 - low)                                  # after so many dwords the key repeats
    back = pow(step >> low, -1, turn)
    firsts = [_first(p, step) for p in pieces]
    total = sum(len(p) for p in pieces)
    for _t0, shift0, k0 in firsts:                          # one of them is the first
        places = []
        for (_t, shift, k), p in zip(firsts, pieces, strict=True):
            gap = (k - k0) & 0xFFFFFFFF
            places.append((gap >> low) * back % turn * 4 - shift + shift0 if not gap & ((1 << low) - 1) else -1)
        if min(places) < 0 or max(at + len(p) for at, p in zip(places, pieces, strict=True)) > total + 4096 + 64 * len(pieces):
            continue
        buf = bytearray(total + 4096 + 64 * len(pieces))
        for at, p in sorted(zip(places, pieces, strict=True), key=lambda x: x[0]):
            buf[at:at + len(p)] = p
        end = max(at + len(p) for at, p in zip(places, pieces, strict=True))
        body = np.frombuffer(bytes(buf[shift0:end + 3])[:(end + 3 - shift0) // 4 * 4], dtype="<u4")
        key = np.uint32(k0) + np.arange(len(body), dtype=np.uint32) * np.uint32(step)
        return bytes(buf[:shift0]) + (body ^ key).astype("<u4").tobytes(), step
    return None


def find(data: bytes) -> dict[str, Any] | None:
    """{"plain", "arrays", "step", "programs"} when a program comes out of the arrays of a PE."""
    if data[:2] != b"MZ":
        return None
    got = [x for raw in _data_sections(data) for x in multiples(raw)]
    if sum(len(b) for _g, b in got) < MIN_TOTAL or len(got) > 64:
        return None
    joined = join([b for _g, b in got])
    if not joined:
        return None
    found = programs(joined[0])
    return {"plain": joined[0], "arrays": [g for g, _b in got], "step": joined[1], "programs": found} if found else None
