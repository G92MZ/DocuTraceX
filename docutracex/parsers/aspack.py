"""Programs packed with ASPack 2.12 to 2.42, unpacked by reading: nothing is run or emulated.

The packer keeps the sections of the program in their place, each compressed on its own (an LZ77 with Huffman codes, close
to LZX), and adds two at the end, with its loader. In the first section the targets of calls and jumps are changed before.
The program's own import table stays, inside its section: the loader only holds where it is, and the entry point.
"""

from __future__ import annotations

import re
import struct
from itertools import accumulate
from typing import Any

from .fsg import MAX_IMAGE, Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

_START = bytes.fromhex("60e803000000e9eb045d4555c3e801000000eb5dbbedffffff03dd81eb")     # then its own address
_BASE = 0x12                                  # what the loader counts its addresses from, after the entry point
_SECTIONS = _BASE + 0x5C5                     # address · size · characteristics, of each compressed section
_PATCHES = _BASE + 0x5A5
_FILTER = 0x101                               # 0: the first section has its calls and jumps changed
_KEY = re.compile(rb"\x8b\x06\xeb([\0\x0a])\x80\x3e(.)\x75\xf3\x24\x00\xc1\xc0\x18\x2b\xc3", re.S)
_IMPORTS = re.compile(rb"\xbe(.{4})\x8b\x95\x88\x04\x00\x00\x03\xf2\x8b\x46\x0c\x85\xc0", re.S)
_OEP = re.compile(rb"\xb8(.{4})\x50\x03\x85\x88\x04\x00\x00\x59\x0b\xc9", re.S)

_LEN_BASE = (0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224)
_LEN_BITS = (0,) * 8 + tuple(n for n in range(1, 6) for _ in range(4))
_DIST_BITS = (0,) * 4 + tuple(n for n in range(1, 17) for _ in range(2)) + (17,) * 14 + (18,) * 8
_DIST_BASE = tuple(accumulate((1 << n for n in _DIST_BITS), initial=0))
_MAIN, _LENS, _ALIGN = 0x2D1, 28, 8


def detect(pe: Any | None) -> str:
    """The evidence that this is ASPack, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of ASPack 2.12 to 2.42 at the entry point" if _entry(pe, 32).startswith(_START) else ""


def _codes(lengths: bytes | bytearray | list[int]) -> list[int]:
    """Symbol << 4 | length, for every value of the next 15 bits."""
    table: list[int] = []
    for n in range(1, 16):
        for sym, length in enumerate(lengths):
            if length == n:
                table += [sym << 4 | n] * (1 << (15 - n))
        if len(table) > 0x8000:
            break
    if len(table) != 0x8000:
        raise Unreadable("a compressed section does not unpack: its codes are not usable")
    return table


def _decompress(src: bytes, size: int) -> bytearray:
    """One section. ``size``: what it takes at most when unpacked."""
    end = len(src)
    src += bytes(16)
    out = bytearray()
    pos = hold = have = 0
    known = [0] * (_MAIN + _LENS + _ALIGN)
    main: list[int] = []
    lens: list[int] = []
    align: list[int] = []
    aligned = False

    def bits(n: int) -> int:
        nonlocal pos, hold, have
        if have < n:
            hold = (hold & (1 << have) - 1) << 32 | int.from_bytes(src[pos:pos + 4].ljust(4, b"\0"), "big")
            pos += 4
            have += 32
        have -= n
        return hold >> have & (1 << n) - 1

    def symbol(table: list[int]) -> int:
        nonlocal have
        v = table[bits(15)]
        have += 15 - (v & 15)
        return v >> 4

    def trees() -> None:
        nonlocal main, lens, align, aligned, known
        old = known if bits(1) else [0] * len(known)
        pre = _codes([bits(4) for _ in range(19)])
        new: list[int] = []
        while len(new) < len(old):
            s = symbol(pre)
            if s < 16:
                new.append(old[len(new)] + s & 15)
            elif s == 16:
                if not new:
                    raise Unreadable("a compressed section does not unpack")
                new += [new[-1]] * (3 + bits(2))
            else:
                new += [0] * (3 + bits(3) if s == 17 else 11 + bits(7))
        known = new[:len(old)]
        main, lens, align = _codes(known[:_MAIN]), _codes(known[_MAIN:_MAIN + _LENS]), _codes(known[-_ALIGN:])
        aligned = any(n != 3 for n in known[-_ALIGN:])
    trees()
    r0 = r1 = r2 = 0
    empty = 0
    while len(out) < size:
        if pos > end + 12:
            raise Unreadable("a compressed section is cut short")
        s = symbol(main)
        if s < 0x100:
            out.append(s)
            empty = 0
            continue
        if s == 0x2D0:
            empty += 1
            if empty > 64:
                raise Unreadable("a compressed section does not unpack")
            trees()
            continue
        empty = 0
        slot, length = s - 0x100 >> 3, (s & 7) + 2
        if length == 9:
            i = symbol(lens)
            length += _LEN_BASE[i] + bits(_LEN_BITS[i])
        n, d = _DIST_BITS[slot], _DIST_BASE[slot]
        if aligned and n >= 3:
            d += bits(n - 3) << 3
            d += symbol(align)
        elif n:
            d += bits(n)
        if d >= 3:
            r0, r1, r2 = d - 3, r0, r1
        elif d == 1:
            r0, r1 = r1, r0
        elif d == 2:
            r0, r2 = r2, r0
        off = r0 + 1
        at = len(out) - off
        if at < 0:
            raise Unreadable("a compressed section does not unpack: a match before the start")
        out += out[at:at + length] if off >= length else (out[at:] * (length // off + 1))[:length]
    return out


def _relative(o: bytearray, key: int | None) -> None:
    """Targets of call / jmp, from an address to a distance again: of three bytes, marked with ``key``, or all of them."""
    at, end = 0, len(o) - 5
    while at < end:
        a, b = o.find(0xE8, at, end), o.find(0xE9, at, end)
        at = min(x for x in (a, b, end) if x >= 0)
        if at >= end:
            return
        if key is None:
            v = int.from_bytes(o[at + 1:at + 5], "little") - at
        elif o[at + 1] == key:
            v = int.from_bytes(o[at + 2:at + 5], "little") - at
        else:
            at += 1
            continue
        o[at + 1:at + 5] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        at += 5


def own_imports(m: bytes | bytearray, table: int) -> tuple[list[dict[str, str]], int]:
    """The import table of a program still in its place: [{dll, name}] and its size."""
    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]

    def text(p: int) -> str:
        end = m.find(b"\0", p, p + 1024)
        t = bytes(m[p:end]) if 0 < p < end else b""
        if not t or not all(0x20 <= c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t.decode()
    imports: list[dict[str, str]] = []
    n = 0
    while table and value(table + 20 * n + 12):
        look, dll = value(table + 20 * n) or value(table + 20 * n + 16), text(value(table + 20 * n + 12))
        while v := value(look):
            imports.append({"dll": dll, "name": f"ordinal {v & 0xFFFF}" if v >> 31 else text(v + 2)})
            look += 4
            if len(imports) > 65536:
                raise Unreadable("the import list has no end")
        n += 1
        if n > 2048:
            raise Unreadable("the import list has no end")
    return imports, 20 * (n + 1)


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of ASPack 2.12 to 2.42")
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    if at + 0x1000 > len(m) or len(m) > MAX_IMAGE:
        raise Unreadable("the loader is cut short")
    code = bytes(m[at:at + 0x480])
    key, imp, oep = _KEY.search(code), _IMPORTS.search(code), _OEP.search(code)
    if not imp or not oep:
        raise Unreadable("the loader is not the known one")

    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]
    row, total, first = at + _SECTIONS, 0, True
    for _ in range(96):
        rva, size = value(row), value(row + 4)
        if not rva:
            break
        row += 12
        if size == 0xFFFFFEF2:                                  # nothing to unpack in it, for the loader
            continue
        if not 0 < size <= len(m) - rva:
            raise Unreadable("the size of a section is not usable")
        out = _decompress(bytes(m[rva:rva + size + (size >> 3) + 0x1000]), size)     # (what does not compress takes more)
        if first and key and code[_FILTER] == 0:
            _relative(out, key[2][0] if key[1] == b"\0" else None)
        first = False
        m[rva:rva + len(out)] = out[:len(m) - rva]
        total += len(out)
    if not total:
        raise Unreadable("no compressed section")
    p = value(at + _PATCHES)
    while p and (target := value(p)):                           # words put back one by one
        if target + 2 > len(m):
            raise Unreadable("a pointer outside the program")
        value(p + 4)
        m[target:target + 2] = m[p + 4:p + 6]
        p += 6

    entry, table = struct.unpack("<I", oep[1])[0], struct.unpack("<I", imp[1])[0]
    if not 0 < entry < len(m):
        raise Unreadable("the original entry point is outside the program")

    imports, length = own_imports(m, table)
    return {"data": _rebuild(pe, m, entry, [], (table, length)), "entry": entry, "size": total, "version": "version 2.12 to 2.42",
            "imports": imports}
