"""32-bit programs packed with Packman 1.0 (Brandon LaCombe), unpacked by reading: nothing is run or emulated.

Each section is an aPLib block in its own place, with its calls and jumps changed as the x86 filter of LZMA does. The
import table of the program stays in its section, and the loader's data, just before the entry point, say where.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .aspack import own_imports
from .evb_read import APLibError, aplib_depack
from .fsg import Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# pushal · call $+5 · pop ebx · lea ebx, [ebx - 3Ah] · add [ebx], ebx · … · the jump to the program is written over it
_START = bytes.fromhex("60e8000000005b8d5bc6011b8b138d73146a08590116ad4975fa8be8c606e98b430c894601")
_DATA = 0x34                                                   # what the data take before the entry point
_BRANCH = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]")


def detect(pe: Any | None) -> str:
    """The evidence that this is Packman, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of Packman 1.0 at the entry point" if _entry(pe, len(_START)) == _START else ""


def _relative(o: bytearray, place: int) -> None:
    """Targets of calls and jumps, from an address to a distance again: the x86 filter of LZMA. Only those whose high
    byte is 0 or FFh; one that starts inside the four bytes of the last is told apart by that byte."""
    at, last, end = 0, -4, len(o) - 5
    while (found := _BRANCH.search(o, at, end + 1)) and found.start() < end:
        at = found.end() - 1
        near, last = (at - last) ^ 3, at
        if o[at + 4] not in (0, 0xFF):
            at += 1
            continue
        at += 1
        v = int.from_bytes(o[at:at + 4], "little")
        while True:
            v = v - place - at & 0xFFFFFFFF
            if near > 3 or v >> 8 * near & 0xFF not in (0, 0xFF):
                break
            v ^= 0xFF << 8 * near & 0xFFFFFFFF
        o[at:at + 4] = (v & 0xFFFFFF | (0xFF000000 if v >> 24 & 1 else 0)).to_bytes(4, "little")
        at += 4


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of Packman 1.0")
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)

    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]
    data = at - _DATA
    entry = at + 5 + value(data + 0xC) & 0xFFFFFFFF
    table, names = value(data + 0x18), value(data + 0x20)
    done: list[tuple[int, int]] = []
    while place := value(table):
        if place >= len(m):
            raise Unreadable("a pointer outside the program")
        try:
            out = bytearray(aplib_depack(bytes(m[place:]), max_size=len(m) - place))
        except (APLibError, IndexError) as exc:
            raise Unreadable(f"a compressed section does not unpack: {exc}") from exc
        _relative(out, place)
        m[place:place + len(out)] = out
        done.append((place, len(out)))
        table += 4
        if len(done) > 96:
            raise Unreadable("the list of sections has no end")
    if not done:
        raise Unreadable("no compressed section")
    if not any(s.VirtualAddress <= entry < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections):
        raise Unreadable("the original entry point is not in the program")
    first = names - 12                                         # (it starts by the name in the first row)
    imports, length = own_imports(m, first) if names > 12 else ([], 0)
    return {"data": _rebuild(pe, m, entry, [], (first, length)), "entry": entry, "size": sum(n for _, n in done), "version": "version 1.0",
            "imports": imports}
