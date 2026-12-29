"""32-bit programs packed with WinUpack 0.39 (Dwing), unpacked by reading: nothing is run or emulated.

The program is one LZMA block (lc 3, lp 0, pb 0) without its header. A small table, in the headers of the
file, says where it is, where it goes, how many calls and jumps were changed and where the imports are listed.
"""

from __future__ import annotations

import lzma
import re
import struct
from typing import Any

from .fsg import MAX_IMPORTS, Unreadable, _entry, _image, _rebuild
from .nspack import _relative

__all__ = ["Unreadable", "detect", "unpack"]

# pushal · call over nine bytes (the distance back to the table and the way out) · xor ecx, ecx · pop esi · …
_MOVED = re.compile(rb"\x60\xe8\x09\0{3}(.{4})\xe9(.{4})\x33\xc9\x5e\x87\x0e\xe3\xf4\x2b\xf1\x8b\xde\xad\x2b\xd8\xad\x03\xc3", re.S)
# mov esi, table · lodsd · push eax · push [esi+34h] · jmp … and, there, … · mov esi, code · push 27h · pop ecx · rep movsd
_FIXED = re.compile(rb"\xbe(.{4})\xad\x50\xff\x76\x34\xeb\x7c", re.S)
_COPY = re.compile(rb"\xff\x76\x38\xad\x50\x8b\x3e\xbe(.{4})\x6a\x27\x59\xf3\xa5\xff\x76\x04", re.S)
_MARK = re.compile(rb"\x8a\x07\x47\x04\x18\x3c\x02\x73\xf7\x8b\x07\x3c(.)\x75", re.S)


def detect(pe: Any | None) -> str:
    """The evidence that this is WinUpack, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    code = _entry(pe, 0xA0)
    return "the loader of WinUpack at the entry point" if _MOVED.match(code) or _FIXED.match(code) and _COPY.match(code, 0x88) else ""


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of WinUpack")
    base, at = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    code = bytes(m[at:at + 0x300])

    def values(rva: int, n: int = 1) -> tuple[int, ...]:
        if not 0 <= rva <= len(m) - 4 * n:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from(f"<{n}I", m, rva)
    # src, dest, end: the block and its place · calls: how many were changed · names: the import list · entry
    if moved := _MOVED.match(code):                            # for a program that can be loaded anywhere
        head = at + 6 - struct.unpack("<I", moved[1])[0]
        _, place, words = values(head, 3)
        place -= base
        if not 21 <= words <= 0x1000:
            raise Unreadable("the loader is not the known one")
        t = values(head + 12, words)
        if t[0] + 7 > words or t[0] < 14 or not 0 <= place < len(m):
            raise Unreadable("the loader is not the known one")
        dest, end, names, calls, src = t[1] - base, t[11] - base, t[13] - base, t[18], t[t[0] + 6] - base
        out = at + 15 + struct.unpack("<i", moved[2])[0]
        if out < 0 or m[out:out + 2] != b"\x61\xe9":
            raise Unreadable("the loader is not the known one")
        entry = out + 6 + values(out + 2)[0] & 0xFFFFFFFF
        mark = _MARK.search(code)
    else:
        fixed, copy = _FIXED.match(code), _COPY.match(code, 0x88)
        if not fixed or not copy:
            raise Unreadable("the loader is not the known one")
        entry, names = (v - base for v in values(struct.unpack("<I", fixed[1])[0] - base, 2))
        t = values(struct.unpack("<I", copy[1])[0] - base, 53)
        src, calls, dest, end = t[38] - base, t[40], t[42] - base, t[52] - base
        mark = _MARK.search(struct.pack("<53I", *t))
    minor = pe.OPTIONAL_HEADER.MinorImageVersion or pe.OPTIONAL_HEADER.MinorLinkerVersion     # (it writes its own there)
    size = end - dest
    if not (0 < dest < len(m) and 0 < size <= len(m) - dest and 0 < src < len(m)) or calls and not mark:
        raise Unreadable("the loader is not the known one")
    try:
        data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 0, "dict_size": max(size, 4096)}]).decompress(b"\0" + bytes(m[src:]), size)
    except lzma.LZMAError as exc:
        raise Unreadable(f"the compressed block does not unpack: {exc}") from exc
    if len(data) != size:
        raise Unreadable("the compressed block is cut short")
    part = bytearray(data)
    if calls and mark:
        _relative(part, calls, mark[1][0], 4)
    m[dest:dest + size] = part
    if not dest <= entry < dest + size:
        raise Unreadable("the original entry point is not in what was unpacked")

    def text(p: int) -> tuple[bytes, int]:
        end = m.find(b"\0", p, p + 1024)
        t = bytes(m[p:end]) if end > p else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t, end + 1
    # the list of imports: address of the slots, name of the DLL and its functions, a name or 80h and an ordinal; a 0 ends
    # a DLL, and an address of 0 the list
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    p = first = names + 1
    total = 0
    while slots := values(p)[0]:
        slots -= base
        dll, p = text(p + 4)
        fns: list[bytes | int] = []
        while p < len(m) - 4 and m[p]:
            if m[p] & 0x80:
                fns.append(m[p + 1] | m[p + 2] << 8)
                p = m.find(b"\0", p + 3) + 1
            else:
                name, p = text(p)
                fns.append(name)
            total += 1
            if not p or total > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        p += 1
        if slots < 0x1000 or slots + 4 * len(fns) + 4 > len(m):
            raise Unreadable("a pointer outside the program")
        dlls.append((slots, dll, fns))
    if dlls:                                                   # (the lists, of imports and addresses, are not the program's)
        end = max(end, p + 4)
        m[first:end] = bytes(end - first)
    new = bytearray(_rebuild(pe, m, entry, dlls))
    if not moved:                                              # (the directories, from the fourth, were the code of the loader)
        o = struct.unpack_from("<I", new, 0x3C)[0] + 24 + 96
        new[o + 24:o + 128] = bytes(104)
    return {"data": bytes(new), "entry": entry, "size": size, "version": f"version 0.{minor:x}" if 0x20 <= minor <= 0x60 else "an unnamed version",
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}
