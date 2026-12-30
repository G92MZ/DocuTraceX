"""32-bit programs packed with eXPressor (1.6), unpacked by reading: nothing is run or emulated.

Its loader is compiled C and keeps a table with everything it needs: where each section of the program goes, its LZMA data (with the
usual filter for the calls), the import table (the program's, as it was) and the start. The resources stay in a section of their own.
"""

from __future__ import annotations

import lzma
import re
import struct
from typing import Any

from .aspack import own_imports
from .fsg import Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# push ebp · mov ebp, esp · sub esp, … · its name jumped over · mov eax, [table] · add eax, table · mov […], eax
_START = re.compile(rb"\x55\x8b\xec\x81\xec..\x00\x00\x53\x56\x57\x83\xa5....\x00\xf3\xeb\x0ceXPr-v\.([\d.]{4})\.?\x00*\xa1(....)\x05(....)\xa3", re.S)
_CALL = re.compile(rb"[\xe8\xe9]")


def detect(pe: Any | None) -> str:
    """The evidence that this is eXPressor, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of eXPressor at the entry point" if _START.match(_entry(pe, 0x60)) else ""


def _calls(b: bytearray) -> None:
    """The x86 filter of LZMA undone: the targets of the calls and jumps, from absolute to relative."""
    mask, last, at, end = 0, -5, 0, len(b) - 5
    while (hit := _CALL.search(b, at)) and hit.start() <= end:
        i = hit.start()
        gone, last = i - last, i
        if gone > 5:
            mask = 0
        else:
            for _ in range(gone):
                mask = (mask & 0x77) << 1
        top = b[i + 4]
        which = mask >> 1
        if top in (0, 0xFF) and which & 7 in (0, 1, 2, 4) and which < 0x10:
            value = int.from_bytes(b[i + 1:i + 5], "little")
            while True:
                value = (value - i - 5) & 0xFFFFFFFF
                if not mask:
                    break
                shift = 8 * (3 - (0, 1, 2, 2, 3, 3, 3, 3)[which])
                if (value >> shift) & 0xFF not in (0, 0xFF):
                    break
                value ^= (1 << (shift + 8)) - 1
            value = value & 0x1FFFFFF | (0xFE000000 if value & 0x1000000 else 0)
            b[i + 1:i + 5] = value.to_bytes(4, "little")
            at, mask = i + 5, 0
        else:
            mask |= 0x11 if top in (0, 0xFF) else 1
            at = i + 1


def _lzma(src: bytes, room: int) -> bytearray:
    if len(src) < 10 or src[0] >= 9 * 5 * 5:
        raise Unreadable("the packed data are not the known ones")
    pb, rest = divmod(src[0], 45)
    lp, lc = divmod(rest, 9)
    dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": max(room, 4096)}])
    try:
        out = dec.decompress(src[5:], room + 1)
    except (lzma.LZMAError, ValueError) as exc:
        raise Unreadable("the packed data are broken") from exc
    if len(out) > room or not dec.eof:                         # they have an end mark
        raise Unreadable("the packed data have no end or do not fit")
    data = bytearray(out)
    _calls(data)
    return data


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    start = _START.match(_entry(pe, 0x60)) if detect(pe) else None
    if not start or start[2] != start[3]:
        raise Unreadable("not the loader of eXPressor")
    m = _image(blob, pe)
    var = struct.unpack("<I", start[2])[0] - pe.OPTIONAL_HEADER.ImageBase
    if not 0x1000 <= var <= len(m) - 4:
        raise Unreadable("the table of the loader is not where it should be")
    t = var + struct.unpack_from("<I", m, var)[0]
    if t + 0xA8 > len(m):
        raise Unreadable("the table of the loader is not where it should be")

    def field(at: int) -> int:
        return struct.unpack_from("<I", m, t + at)[0]

    entry, table, count = field(0x6C), field(0x84), field(0xA4) & 0xFFFF
    if field(0x98):
        raise Unreadable("all its sections are packed as one, a way of packing that is not known here")
    if not 0 < count <= 96 or t + 0xA8 + 24 * count > len(m) or not 0x1000 <= entry < var:
        raise Unreadable("the table of the loader is not the known one")
    rows = [struct.unpack_from("<6I", m, t + 0xA8 + 24 * i) for i in range(count)]
    packed = field(0x68) - field(0x64) + rows[0][1] % max(pe.OPTIONAL_HEADER.FileAlignment, 1)
    done: list[tuple[int, bytearray]] = []
    for flag, where, length, place, size, _kind in rows:
        if not flag or not length:
            continue
        src = packed + where
        if not (0x1000 <= place < var and size <= var - place and 0 < src and src + length <= len(m)):
            raise Unreadable("a section is outside the program")
        done.append((place, _lzma(bytes(m[src:src + length]), var - place)))
    if not done:
        raise Unreadable("there is nothing packed in it")
    for place, data in done:
        m[place:place + len(data)] = data
    imports, length = own_imports(m, table)
    return {"data": _rebuild(pe, m, entry, [], (table, length)), "entry": entry, "size": sum(len(d) for _, d in done),
            "version": start[1].decode().strip("."), "imports": imports}
