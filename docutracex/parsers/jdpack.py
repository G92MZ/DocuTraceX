"""32-bit programs packed with JDPack 1.01 (Tlzj18), unpacked by reading: nothing is run or emulated.

The loader hides most of itself with a XOR of each byte with the one before it. Its data, at the end, say which sections
are packed: each one is a block of an early aPLib in its own place, which can have a XOR as well. The import table is the program's.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .aspack import own_imports
from .evb_read import APLibError, aplib_depack
from .fsg import Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# pushal · call $+5 · pop ebp · mov edx, ebp · sub ebp, … · … · mov ecx, 788h · lea esi, … · the loop of the XOR
_START = re.compile(rb"\x60\xe8\0{4}\x5d\x8b\xd5\x81\xed\xc6\x2b\x40\0\x2b\x95\x61\x34\x40\0\x81\xea\x06\0\0\0\x89\x95\x65\x34\x40\0\x83\xbd\x69\x34\x40\0\0"
                    rb"\x0f\x85.{4}\xc7\x85\x69\x34\x40\0\x01\0\0\0\xb9\x88\x07\0\0\x8d\xb5\x18\x2c\x40\0\x8a\x85\x60\x34\x40\0\x8a\x1e\x32\xc3\x88\x06", re.S)
_HIDDEN, _LENGTH, _KEY = 0x58, 0x788, 0x8A0                    # from the entry point: what is hidden, and its first key
_XOR, _ENTRY, _IMPORTS, _COUNT, _LIST = 0x417, 0x62D, 0x631, 0x641, 0x645


def detect(pe: Any | None) -> str:
    """The evidence that this is JDPack, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of JDPack 1.01 at the entry point" if _START.match(_entry(pe, 0x58)) else ""


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of JDPack 1.01")
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    if at + _KEY >= len(m):
        raise Unreadable("the loader is cut short")
    key = m[at + _KEY]
    for i in range(at + _HIDDEN, at + _HIDDEN + _LENGTH):
        m[i], key = m[i] ^ key, m[i]

    def value(offset: int) -> int:
        return struct.unpack_from("<I", m, at + offset)[0]
    if m[at + _HIDDEN:at + _HIDDEN + 5] != b"\x9c\x58\xf6\xc4\x01":     # (pushfd · pop eax · test ah, 1)
        raise Unreadable("the loader is not the known one")
    count, mask, entry, table = value(_COUNT), m[at + _XOR], value(_ENTRY), value(_IMPORTS)
    # (the list ends before the texts of the loader, which begin at 68Dh)
    if not 0 < count <= 96 or at + _LIST + 8 * count > len(m):
        raise Unreadable("the list of sections is not the known one")
    parts = [struct.unpack_from("<2I", m, at + _LIST + 8 * i) for i in range(count)]
    if parts[-1] == (0, 0):                                    # (it counts one too many in some programs)
        parts.pop()
    total = 0
    for place, size in parts:
        if not 0x1000 <= place < len(m) or not 0 < size <= len(m) - place or place < at + _LIST < place + size:
            raise Unreadable("a pointer outside the program")
        packed = bytes(m[place:place + size])
        if mask:
            packed = packed.translate(bytes(b ^ mask for b in range(256)))
        try:
            data = aplib_depack(packed, max_size=len(m) - place, nspack=True)
        except (APLibError, IndexError) as exc:
            raise Unreadable(f"a compressed section does not unpack: {exc}") from exc
        m[place:place + len(data)] = data
        total += len(data)
    if not any(s.VirtualAddress <= entry < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections) or entry == at:
        raise Unreadable("the original entry point is not in the program")
    imports, length = own_imports(m, table)
    return {"data": _rebuild(pe, m, entry, [], (table, length)), "entry": entry, "size": total, "version": "version 1.01", "imports": imports}
