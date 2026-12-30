"""32-bit programs under Yoda's Crypter 1.3 (Danilo Bzdok), opened by reading: nothing is run or emulated.

It encrypts byte by byte, with a series of small sums, XORs and rotations that it makes up for each program and that go by how many
bytes are left. Such a series is read from the loader, checked to have only those operations, and undone here: one hides the loader and
another the sections. The names of the imports have their halves swapped, and the entry point is kept in the data of the loader.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .fsg import Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# push ebp · mov ebp, esp · push ebx, esi, edi · pushal · call $+5 · pop ebp · sub ebp, … · mov ecx, … · sub ecx, … · mov edx, ebp ·
# add edx, … · lea edi, [edx] · mov esi, edi · xor eax, eax
_START = re.compile(rb"\x55\x8b\xec\x53\x56\x57\x60\xe8\0{4}\x5d\x81\xed(....)\xb9(....)\x81\xe9(....)\x8b\xd5\x81\xc2(....)\x8d\x3a\x8b\xf7\x33\xc0", re.S)
_LOOP = 0x2C                                                   # from the entry point: the series that hides the loader
# from the first byte that it hides: the series of the sections, and its data
_SECTIONS, _BASE, _OEP, _FLAGS, _IMPORTS = 0x38A, 0x945, 0x949, 0x94D, 0x95D
_INNER = b"\x8b\xd5\x81\xc2\x1f\x32\x40\0"                     # mov edx, ebp · add edx, 40321Fh
# the sections it leaves as they are, by the first four letters
_PLAIN = (b"rsrc", b".rsr", b"relo", b".rel", b"yC\0\0", b".eda", b".rda", b".ida", b".tls")
_MAX_OPS = 400


def detect(pe: Any | None) -> str:
    """The evidence that this is Yoda's Crypter, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of Yoda's Crypter at the entry point" if _START.match(_entry(pe, 0x40)) else ""


def _series(m: bytearray, p: int) -> list[bytes]:
    """The operations from ``p`` until its loop closes, only those on a byte that Yoda's Crypter makes up, as :func:`_tables`."""
    out: list[tuple[str, int]] = []
    for _ in range(_MAX_OPS):
        if not 0 <= p < len(m) - 4:
            break
        op, arg = m[p], m[p + 1]
        if op == 0xEB:                                         # jumps over a byte that is never reached
            p += 2 + (arg - 256 if arg > 127 else arg)
        elif op in (0x90, 0xF8, 0xF9):                         # nop · clc · stc
            p += 1
        elif op == 0xAC and not out:                           # lodsb: the loop starts here
            p += 1
        elif op == 0xAA and m[p + 1] == 0xE2:                  # stosb · loop
            return _tables(out)
        elif op in (0x04, 0x2C, 0x34):
            out.append(({0x04: "add", 0x2C: "sub", 0x34: "xor"}[op], arg))
            p += 2
        elif (op, arg) in ((0x02, 0xC1), (0x2A, 0xC1), (0x32, 0xC1), (0xFE, 0xC0), (0xFE, 0xC8)):
            out.append({0x02: ("addc", 0), 0x2A: ("subc", 0), 0x32: ("xorc", 0)}.get(op, ("add", 1 if arg == 0xC0 else 255)))
            p += 2
        elif op == 0xC0 and arg in (0xC0, 0xC8):
            turn = (m[p + 2] & 31) % 8
            out.append(("rol", turn if arg == 0xC0 else -turn % 8))
            p += 3
        else:
            break
    raise Unreadable("the series that decrypts it is not the known kind")


def _tables(ops: list[tuple[str, int]]) -> list[bytes]:
    """What each byte becomes, for each of the 256 values that the low part of the counter can have."""
    tables = []
    for left in range(256):
        row = bytearray(range(256))
        for op, v in ops:
            if op in ("addc", "subc", "xorc"):
                op, v = op[:3], left
            if op == "xor":
                row = bytearray(b ^ v for b in row)
            elif op == "rol":
                row = bytearray(((b << v) | (b >> (8 - v))) & 0xFF for b in row)
            else:
                row = bytearray((b + v if op == "add" else b - v) & 0xFF for b in row)
        tables.append(bytes(row))
    return tables


def _decrypt(m: bytearray, at: int, size: int, tables: list[bytes]) -> None:
    if not 0 < at < len(m) or not 0 < size <= len(m) - at:
        raise Unreadable("an encrypted part is outside the program")
    data = bytes(m[at:at + size])
    for step in range(min(256, size)):                         # one byte of each 256 has the same counter
        m[at + step:at + size:256] = data[step::256].translate(tables[(size - step) & 0xFF])


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    start = _START.match(_entry(pe, 0x40)) if detect(pe) else None
    if not start:
        raise Unreadable("not the loader of Yoda's Crypter")
    delta, end, first, begin = (struct.unpack("<I", g)[0] for g in start.groups())
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    inner = at + 0xC - delta + begin
    if first != begin or not at < inner < at + 0x400 or not 0 < end - begin < 0x4000:
        raise Unreadable("the loader is not the known one")
    _decrypt(m, inner, end - begin, _series(m, at + _LOOP))
    if m[inner:inner + len(_INNER)] != _INNER:
        raise Unreadable("the loader is not the known one")

    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]
    entry = value(inner + _OEP)
    if value(inner + _BASE) != pe.OPTIONAL_HEADER.ImageBase or not 0x1000 <= entry < len(m) or entry == at:
        raise Unreadable("the original entry point is not in the program")
    tables = _series(m, inner + _SECTIONS)
    total = 0
    for s in pe.sections:
        if s.Name[:4] in _PLAIN or not s.PointerToRawData or not s.SizeOfRawData:
            continue
        # (the counter starts at the size in the file, also when less of it fits in memory)
        _decrypt(m, s.VirtualAddress, s.SizeOfRawData, tables)
        total += s.SizeOfRawData

    names: dict[int, bytes] = {}                               # (two imports can share one)

    def name(rva: int) -> bytes:
        """A text with the halves of each byte swapped, put right in its place."""
        if rva not in names:
            stop = m.find(b"\0", rva, rva + 1024)
            t = bytes((b >> 4 | b << 4) & 0xFF for b in m[rva:stop]) if 0 < rva < stop else b""
            if not t or not all(0x20 <= c < 0x7F for c in t):
                raise Unreadable("a name of the import list is not text")
            m[rva:stop] = names[rva] = t
        return names[rva]
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    row = inner + _IMPORTS
    while thunk := value(row + 4):
        look = value(row + 8) or thunk
        dll, fns = name(value(row)), []
        while v := value(look):
            fns.append(v & 0xFFFF if v >> 31 else name(v + 2))
            look += 4
            if len(fns) > 65536:
                raise Unreadable("the import list has no end")
        if fns:
            dlls.append((thunk, dll, fns))
        row += 12
        if len(dlls) > 2048:
            raise Unreadable("the import list has no end")
    imports = [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _t, d, fns in dlls for f in fns]
    # the loader's own section goes, so that the program inside is not taken for an encrypted one again
    m[at:at + 0x1000] = bytes(len(m[at:at + 0x1000]))
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": total, "version": "version 1.3", "imports": imports}
