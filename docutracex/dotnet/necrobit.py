""".NET Reactor's NecroBit: the program with its methods back, from the table its start-up routine opens.

NecroBit leaves a body of four bytes in each method and keeps the real one in an encrypted resource. When the program starts, the
routine Reactor adds opens that resource and hands every body to the .NET compiler as it asks for it: they are never written
back, so a copy of the memory does not have them either. The table, once open, reads::

    … header … [count]  [RVA][value]×count          the signature of the locals of each method
           or  [count]  [RVA][length][bytes]×count  that, and their exception clauses
    [number]  ([length][RVA][flags] [body])…        the three in any order, each one under its own XOR in the last versions

Neither the order nor the XOR values are looked for in the code: the lengths have to lead from one record to the next up to the
end of the table, and the addresses have to be those of methods of the assembly. The bodies go to the end of the file, and the
row of each method points to its own.
"""
from __future__ import annotations

import struct
from collections.abc import Iterator
from typing import Any

MIN_RECORDS = 4
MAX_FIRST = 60_000                    # length of the first body, at most, when the lengths are under a XOR
_ORDERS = ((0, 1), (0, 2), (2, 0), (2, 1), (1, 0), (1, 2))          # (which of the three is the length, which the address)


def _methods(data: bytes, pe: Any) -> dict[int, tuple[int, int, int]]:
    """RVA of the code → (row, file offset of the header, its size)."""
    out: dict[int, tuple[int, int, int]] = {}
    for i, m in enumerate(pe.net.mdtables.MethodDef or [], 1):
        if not m.Rva:
            continue
        try:
            o = pe.get_offset_from_rva(m.Rva)
            kind = data[o] & 3
        except Exception:  # noqa: BLE001  (a row that points nowhere)
            continue
        size = 1 if kind == 2 else 12 if kind == 3 else 0
        if size:
            out[m.Rva + size] = (i, o, size)
    return out


def _patches(s: bytes, start: int, top: int) -> Iterator[tuple[list[tuple[int, bytes]], int]]:
    n = struct.unpack_from("<I", s, start)[0]
    if not MIN_RECORDS <= n <= 200_000:
        return
    for gap in (0, 4):
        for sized in (True, False):
            at, out = start + 4 + gap, []
            for _ in range(n):
                if at + 8 > len(s):
                    break
                rva, second = struct.unpack_from("<II", s, at)
                if not 0x1000 < rva < top or (sized and not 0 < second <= min(1 << 16, len(s) - at - 8)):
                    break
                size = second if sized else 4
                at += 8 if sized else 4
                out.append((rva, s[at:at + size]))
                at += size
            else:
                yield out, at


def _records(s: bytes, at: int, code: dict[int, Any]) -> list[tuple[int, bytes]] | None:
    if at + 12 > len(s):
        return None
    head = struct.unpack_from("<III", s, at)
    unpack = struct.Struct("<III").unpack_from
    for li in (0, 2, 1):
        for size in range(min(MAX_FIRST, len(s) - at)):
            key = head[li] ^ size if size else 0
            a, recs = at, []
            while a + 12 <= len(s):
                three = unpack(s, a)
                n = three[li] ^ key
                if not 0 < n <= len(s) - a - 12:
                    break
                recs.append((three, s[a + 12:a + 12 + n]))
                a += 12 + n
            if len(s) - a >= 12 or len(recs) < MIN_RECORDS:
                continue
            for ri in (r for x, r in _ORDERS if x == li):
                if len({r[0][ri] for r in recs}) < len(recs):          # the flags, not an address
                    continue
                for k in {0} | {recs[0][0][ri] ^ c for c in code}:
                    if all((r[0][ri] ^ k) in code for r in recs[:MIN_RECORDS]) and sum((r[0][ri] ^ k) in code for r in recs) >= 0.9 * len(recs):
                        return [(r[0][ri] ^ k, r[1]) for r in recs]
    return None


def read(s: bytes, code: dict[int, Any], top: int) -> tuple[list[tuple[int, bytes]], list[tuple[int, bytes]]] | None:
    """(patches, bodies) of an open table, or None when it is not one."""
    for start in range(0, min(64, len(s) - 16), 4):
        for patches, end in _patches(s, start, top):
            for gap in (4, 0, 8):
                if recs := _records(s, end + gap, code):
                    return patches, recs
    return None


def _clauses(data: bytes, at: int) -> bytes:
    """The exception sections of a fat method, from their aligned beginning."""
    out = b""
    for _ in range(16):
        if at + 4 > len(data):
            break
        kind = data[at]
        size = int.from_bytes(data[at + 1:at + 4], "little") if kind & 0x40 else data[at + 1]
        if kind & 0x3F != 1 or not 4 <= size <= 1 << 16:
            break
        out += data[at:at + size].ljust((size + 3) & ~3, b"\0")
        at += (size + 3) & ~3
        if not kind & 0x80:
            break
    return out


def rebuild(data: bytes, pe: Any, streams: list[bytes]) -> tuple[bytes | None, int]:
    """(the assembly with its method bodies, how many)."""
    code = _methods(data, pe)
    top = pe.OPTIONAL_HEADER.SizeOfImage
    table = pe.net.mdtables.MethodDef
    got = next((r for s in streams if len(s) >= 64 and (r := read(s, code, top))), None) if code else None
    if not got:
        return None, 0
    patches, bodies = got
    out = bytearray(data)
    for rva, new in patches:
        try:
            o = pe.get_offset_from_rva(rva)
        except Exception:  # noqa: BLE001
            continue
        if o is not None and o + len(new) <= len(out):
            out[o:o + len(new)] = new
    last = max(pe.sections, key=lambda x: x.PointerToRawData + x.SizeOfRawData)
    start = last.PointerToRawData + max(last.SizeOfRawData, last.Misc_VirtualSize)
    if len(out) > start and any(out[start:]):         # what follows the sections stays where it is, after them
        start = len(out)
    out.extend(bytes(max(0, ((start + 15) & ~15) - len(out))))
    base = last.VirtualAddress - last.PointerToRawData
    done = 0
    for rva, body in bodies:
        if rva not in code:
            continue
        row, header, size = code[rva]
        out.extend(bytes(-len(out) % 4))
        if size == 12:
            flags = struct.unpack_from("<H", out, header)[0]
            old = struct.unpack_from("<I", out, header + 4)[0]
            more = _clauses(bytes(out[header + 12 + old + (-(header + 12 + old + pe.get_rva_from_offset(header) - header) % 4):][:1 << 17]), 0) if flags & 8 else b""
            fat = struct.pack("<HHI", flags if more else flags & ~8, struct.unpack_from("<H", out, header + 2)[0], len(body)) + out[header + 8:header + 12]
        else:
            more, fat = b"", struct.pack("<HHII", 0x3003, 8, len(body), 0)
        where = len(out) + base
        out += fat + body
        if more:
            out.extend(bytes(-len(out) % 4))
            out += more
        struct.pack_into("<I", out, table.file_offset + (row - 1) * table.row_size, where)
        done += 1
    end = (len(out) + 0x1FF) & ~0x1FF
    out.extend(bytes(end - len(out)))
    head = last.get_file_offset()
    grown = end - last.PointerToRawData
    struct.pack_into("<I", out, head + 8, grown)
    struct.pack_into("<I", out, head + 16, grown)
    align = max(pe.OPTIONAL_HEADER.SectionAlignment, 0x1000)
    struct.pack_into("<I", out, pe.OPTIONAL_HEADER.get_file_offset() + 56, (last.VirtualAddress + grown + align - 1) & ~(align - 1))
    return bytes(out), done
