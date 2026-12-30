"""32-bit programs packed with EXE32Pack 1.42 (SteelBytes), unpacked by reading: nothing is run or emulated.

Its loader is always the same, full of jumps into the middle of an instruction. After it comes a list of blocks, each with the place
where it goes, packed with LZRW1 or, in the programs made with its best compression, with Deflate. The import table is the program's,
as it was (the loader spoils it, but only after using it).
"""

from __future__ import annotations

import re
import struct
import zlib
from typing import Any

from .aspack import own_imports
from .fsg import Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# (cmp reg, reg · je +1 or +2, over bytes that are never reached, between the pushes and call $+5) … pop ebp · … · sub ebp, 403AECh
_START = re.compile(rb"\x3b\xc0\x74\x02\x81\x83\x55\x3b\xc0\x74\x02\x81\x83\x53\x3b\xc9\x74\x01\xbc\x56\x3b\xd2\x74\x02\x81\x85\x57\xe8\0{4}"
                    rb"\x3b\xdb\x74\x01.\x5d\x8b\xd5\x81\xed\xec\x3a\x40\0", re.S)
# from the entry point: its data
_LOADER, _OEP, _BASE, _TABLE, _DEFLATE, _BLOCKS = 0x131, 0x135, 0x139, 0x13D, 0x15A, 0x22F


def detect(pe: Any | None) -> str:
    """The evidence that this is EXE32Pack, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of EXE32Pack at the entry point" if _START.match(_entry(pe, 0x40)) else ""


def _lzrw1(data: bytes, limit: int) -> bytes:
    """A first byte that says whether it is packed, and then sixteen things for each word of flags: a byte, or a copy of up to
    sixteen from the last 4 KB."""
    if not data:
        raise Unreadable("a block is empty")
    if data[0] == 1:
        return data[1:]
    out, p, left, flags = bytearray(), 1, 0, 0
    while p < len(data):
        if not left:
            flags, left = int.from_bytes(data[p:p + 2], "little"), 16
            p += 2
            if p >= len(data):
                break
        if flags & 1:
            if p + 1 >= len(data):
                raise Unreadable("a block is cut short")
            back, size = (data[p] & 0xF0) << 4 | data[p + 1], (data[p] & 0x0F) + 1
            if not 0 < back <= len(out):
                raise Unreadable("a block copies from before its start")
            for _ in range(size):
                out.append(out[-back])
            p += 2
        else:
            out.append(data[p])
            p += 1
        flags, left = flags >> 1, left - 1
        if len(out) > limit:
            raise Unreadable("a block does not fit in the program")
    return bytes(out)


def _inflate(data: bytes, limit: int) -> bytes:
    d = zlib.decompressobj(-15)
    try:
        out = d.decompress(data, limit + 1)
    except zlib.error as exc:
        raise Unreadable(f"a block does not unpack: {exc}") from exc
    if len(out) > limit or not d.eof:
        raise Unreadable("a block does not fit in the program or is cut short")
    return out


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of EXE32Pack")
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)

    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]
    loader, entry, table = value(at + _LOADER), value(at + _OEP), value(at + _TABLE)
    if loader > at or at - loader > 0x1000 or value(at + _BASE) != pe.OPTIONAL_HEADER.ImageBase:
        raise Unreadable("the data of the loader are not the known ones")
    read = _inflate if m[at + _DEFLATE] else _lzrw1
    packed = bytes(m[loader:])                                  # (the program goes before it)
    p, total = at - loader + _BLOCKS, 0
    for _ in range(96):
        if p + 8 > len(packed):
            raise Unreadable("the list of blocks has no end")
        size, place = struct.unpack_from("<2I", packed, p)
        if not size:
            break
        if not 0x1000 <= place < loader or size > len(packed) - p - 8:
            raise Unreadable("a block outside the program")
        data = read(packed[p + 8:p + 8 + size], loader - place)
        m[place:place + len(data)] = data
        total += len(data)
        p += 8 + size
    else:
        raise Unreadable("the list of blocks has no end")
    if not total or not 0x1000 <= entry < loader:
        raise Unreadable("the original entry point is not in the program")
    imports, length = own_imports(m, table)
    m[loader:] = bytes(len(m) - loader)
    return {"data": _rebuild(pe, m, entry, [], (table, length)), "entry": entry, "size": total, "version": "version 1.42", "imports": imports}
