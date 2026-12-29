"""32-bit programs packed with BeRoEXEPacker 1.00 (Benjamin Rosseaux), unpacked by reading: nothing is run or emulated.

The program is one LZMA block with the usual header (properties, dictionary, size), its calls and jumps changed to
addresses, and its import table is among what comes out. The loader's own code says where each thing is.
"""

from __future__ import annotations

import lzma
import re
import struct
from typing import Any

from .aspack import own_imports
from .fsg import MAX_IMAGE, Unreadable, _entry, _image, _rebuild
from .mpress import _lzma1

__all__ = ["Unreadable", "detect", "unpack"]

# pushal · push size · push where it goes · push the block · call the decoder · cld
_START = re.compile(rb"\x60\x68(....)\x68(....)\x68(....)\xe8....\xfc", re.S)
# mov esi, start · mov ecx, 4 · sub ecx, esi · cmp esi, end · ja · lodsb · add al, 18h · sub al, 2 …
_FILTER = re.compile(rb"\xbe(....)\xb9\x04\0\0\0\x2b\xce\x81\xfe(....)\x77.\xac\x04\x18\x2c\x02\x72", re.S)
# mov edx, base · lea esi, [edx + imports] · mov eax, [esi + 0Ch] · test eax, eax · je
_IMPORTS = re.compile(rb"\xba(....)\x8d\xb2(....)\x8b\x46\x0c\x85\xc0(?:\x74|\x0f\x84)", re.S)
_OUT = re.compile(rb"\x61\xe9(....)", re.S)
_BRANCH = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]")


def detect(pe: Any | None) -> str:
    """The evidence that this is BeRoEXEPacker, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    code = _entry(pe, 0x100)
    return "the loader of BeRoEXEPacker at the entry point" if _START.match(code) and (_FILTER.search(code) or _IMPORTS.search(code)) else ""


def _relative(m: bytearray, at: int, end: int) -> None:
    """Calls and jumps to an address (from the start of the block), to a distance again."""
    start = at
    while (found := _BRANCH.search(m, at, end + 2)) and found.start() <= end:
        at = found.end()
        if at + 4 > len(m):
            return
        struct.pack_into("<I", m, at, struct.unpack_from("<I", m, at)[0] - (at - start) - 4 & 0xFFFFFFFF)
        at += 4


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of BeRoEXEPacker")
    base, ep = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
    code = _entry(pe, 0x200)
    m = _image(blob, pe)

    def number(raw: bytes) -> int:
        return struct.unpack("<I", raw)[0]
    start, filt, table, out = _START.match(code), _FILTER.search(code), _IMPORTS.search(code), _OUT.search(code)
    if not start or not out:
        raise Unreadable("the loader is not the known one")
    dest, src = number(start[2]) - base, number(start[3]) - base
    if not (0 < dest < len(m) and 0 < src < len(m) - 13):
        raise Unreadable("a pointer outside the program")
    props, size = m[src], number(m[src + 5:src + 9])
    lc, lp, pb = props % 9, props // 9 % 5, props // 45
    if pb > 4 or not 0 < size <= min(len(m) - dest, MAX_IMAGE):
        raise Unreadable("the compressed block is not the known one")
    packed = bytes(m[src + 13:])
    try:
        data = _lzma1(packed, size, lc, lp, pb) if lc + lp > 4 else lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": max(size, 4096)}]).decompress(packed, size)
    except (lzma.LZMAError, ValueError, IndexError) as exc:
        raise Unreadable(f"the compressed block does not unpack: {exc}") from exc
    if len(data) != size:
        raise Unreadable("the compressed block is cut short")
    entry = ep + out.end() + number(out[1]) & 0xFFFFFFFF
    if not dest <= entry < dest + size:
        raise Unreadable("the original entry point is not in what was unpacked")
    m[dest:dest + size] = data
    if filt:
        first, last = number(filt[1]) - base, number(filt[2]) - base
        if not 0 < first <= last < len(m):
            raise Unreadable("a pointer outside the program")
        _relative(m, first, last)
    imports, own = [], None
    if table:
        at = number(table[2]) + number(table[1]) - base & 0xFFFFFFFF
        imports, length = own_imports(m, at)
        own = (at, length)
    return {"data": _rebuild(pe, m, entry, [], own), "entry": entry, "size": size, "version": "version 1.00", "imports": imports}
