"""Functions of an x64 PE that its exception directory (.pdata) leaves out: leaf functions.

A function that calls nothing and saves no register needs no unwind information, so the compiler gives it no
.pdata entry; small helpers (a check, a hash, a table lookup) are often such. They are found here by the calls
that reach them. Only the bytes are read: nothing is disassembled or run."""

from __future__ import annotations

import bisect
import re
import struct

_CALL = re.compile(rb"\xe8(?=(.{4}))", re.DOTALL)
_PADDING = b"\xcc\xc3\x90"
_THUNK = (b"\xff\x25", b"\x48\xff\x25")           # jmp [import]: an import's stub, not a function of the program
SCAN_MAX = 64 << 20


def leaf_starts(data: bytes, limit: int = 20000) -> list[int]:
    """RVAs, in order, that a direct call inside a .pdata function reaches, in the same code section and outside
    every .pdata function. A target counts when a function can start there: at a 16-byte boundary, or right after
    the padding or ``ret`` of the one before. [] for anything but a PE32+ with a .pdata."""
    try:
        if data[:2] != b"MZ":
            return []
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        opt = pe + 24
        if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, opt)[0] != 0x20B:
            return []
        if struct.unpack_from("<I", data, opt + 108)[0] <= 3:
            return []
        exc, size = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
        sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
        secs = []
        for i in range(struct.unpack_from("<H", data, pe + 6)[0]):
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, sh + 40 * i + 8)
            secs.append((va, min(rsize, vsize or rsize), raw, bool(struct.unpack_from("<I", data, sh + 40 * i + 36)[0] & 0x20000000)))
        table = next((raw + exc - va for va, n, raw, _x in secs if exc and va <= exc < va + n), None)
        if table is None:
            return []
        # what .pdata covers, chained parts included, as merged ranges
        spans: list[list[int]] = []
        for begin, end in sorted(struct.unpack_from("<II", data, table + 12 * i) for i in range(min(size // 12, 1 << 20))):
            if end <= begin:
                continue
            if spans and begin <= spans[-1][1]:
                spans[-1][1] = max(spans[-1][1], end)
            else:
                spans.append([begin, end])
    except struct.error:
        return []
    starts = [s[0] for s in spans]

    def covered(rva: int) -> bool:
        k = bisect.bisect_right(starts, rva) - 1
        return k >= 0 and rva < spans[k][1]
    found: set[int] = set()
    # the program's own code: the first executable section that .pdata describes (a protector adds others)
    for va, n, raw, x in secs:
        if not x or not any(va <= s < va + n for s in starts):
            continue
        code = data[raw:raw + min(n, SCAN_MAX)]
        for m in _CALL.finditer(code):
            t = m.start() + 5 + struct.unpack("<i", m.group(1))[0]
            if not 0 <= t < len(code) or va + t in found:
                continue
            if t % 16 and code[t - 1] not in _PADDING:
                continue
            if covered(va + t) or not covered(va + m.start()) or code[t] in b"\xcc\x00" or code.startswith(_THUNK, t):
                continue
            found.add(va + t)
        break
    return sorted(found)[:limit]
