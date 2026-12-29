"""32-bit programs packed with NSPack 2.x and 3.x (North Star), unpacked by reading: nothing is run or emulated.

The program is one LZMA block (or one for each section) and its loader is another, small, with the LZMA decoder in a
variant of aPLib. The loader keeps its data at distances that change from file to file: they are read from its
instructions. The names of the imports are together, one after another, with their lengths apart.
"""

from __future__ import annotations

import lzma
import re
import struct
from typing import Any

from .evb_read import APLibError, aplib_depack
from .fsg import MAX_IMPORTS, Unreadable, _image, _rebuild
from .mpress import _lzma1

__all__ = ["Unreadable", "detect", "unpack"]

_START = bytes.fromhex("9c60e8000000005db8070000002be8")         # pushfd · pushal · call $+5 · pop ebp · its own start
_BLOCK = re.compile(rb"\x8d\xb5(.{4})\x01\x16\x8b\x36\x8b\xfd\x60", re.S)
_LOADER = re.compile(rb"\xe8\0{4}\x5b\xb9(.{4})\x03\xd9\x50\x53\xe8.{4}\x61\x03\xbd(.{4})\x8b\xdf\x83\x3f\0", re.S)
_DECODER = re.compile(rb"\x05(.{4})\xff\xd0\x5b\x5a\x59\x5f", re.S)
_CALLS = re.compile(rb"\x8d\xb5(.{4})\x8b\x4e\x08\x8d\x56\x10\x8b\x36\x8b\xfe", re.S)
_JUMP = re.compile(rb"\x61\x9d\xe9(.{4})", re.S)
_IMPORTS = re.compile(rb"\x8b\xb5(.{4})\x0b\xf6\x0f\x84", re.S)
_NAMES = re.compile(rb"\x8d\xbd(.{4})\x03\x7e\x04\x83\xc6\x0c", re.S)
_LZMA = bytes.fromhex("bb00030000d3e3")                          # 300h << (lc + lp)


def _bytes(pe: Any, rva: int, n: int) -> bytes:
    """What is at ``rva`` in memory. NSPack leaves its first section at a place of the file that is not a multiple of
    200h: Windows takes it from the multiple before."""
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            at = (s.PointerToRawData & ~0x1FF) + rva - s.VirtualAddress
            return bytes(pe.__data__[at:at + n])
    return b""


def _loader(pe: Any) -> int:
    """Where the loader is, which the entry point jumps to; 0 when it is not NSPack's."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return 0
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    e = _bytes(pe, at, 5)
    if len(e) == 5 and e[0] == 0xE9:
        at = (at + 5 + struct.unpack("<i", e[1:])[0]) & 0xFFFFFFFF
    return at if _bytes(pe, at, len(_START)) == _START else 0


def detect(pe: Any | None) -> str:
    """The evidence that this is NSPack, or nothing."""
    return "the loader of NSPack, where the entry point jumps" if _loader(pe) else ""


def _relative(o: bytearray, count: int, mark: int | None, back: int = 0) -> None:
    """Targets of the first ``count`` calls and jumps, from an address with its high byte first to a distance again."""
    at, end = 0, len(o)
    while count:
        a, b = o.find(0xE8, at), o.find(0xE9, at)
        at = min(x for x in (a, b, end) if x >= 0) + 1
        if at + 4 > end:
            return
        if mark is not None and o[at] != mark:
            continue
        v = int.from_bytes(o[at:at + 4] if mark is None else o[at + 1:at + 4], "big") - at - back
        o[at:at + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        at += 4
        count -= 1


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    ldr = _loader(pe)
    if not ldr:
        raise Unreadable("not the loader of NSPack")
    m = _image(blob, pe)
    code = bytes(m[ldr:ldr + 0x400])

    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]

    def field(where: re.Pattern[bytes], n: int = 1) -> int:
        got = where.search(code)
        if not got:
            raise Unreadable("the loader is not the known one")
        return struct.unpack("<i", got[n])[0]
    call = _LOADER.search(code)
    if not call:
        raise Unreadable("the loader is not the known one")
    try:
        inner = aplib_depack(bytes(m[ldr + call.start() + 5 + field(_LOADER):]), max_size=1 << 16, nspack=True)
    except (APLibError, IndexError) as exc:
        raise Unreadable(f"the second loader does not unpack: {exc}") from exc
    if _LZMA not in inner[field(_DECODER):][:0x100]:
        raise Unreadable("its codec is not the known one")

    # one block (a 0 before it), or the distance to the first and a list: address, distance from the block before
    p = plan = ldr + value(ldr + field(_LOADER, 2))
    blocks: list[tuple[int, int]] = []
    if not value(p):
        blocks.append((value(ldr + field(_BLOCK)), p + 4))
    else:
        src = p + value(p)
        plan += 4
        while dest := value(plan):
            src += value(plan + 4)
            blocks.append((dest, src))
            plan += 8
            if len(blocks) > 96:
                raise Unreadable("the list of sections has no end")
    done: list[tuple[int, int]] = []
    for dest, src in blocks:
        packed, size = value(src + 5), value(src + 9)
        props = m[src]
        if props >= 225 or not 0 < size <= len(m) - dest or packed > len(m) - src - 13:
            raise Unreadable("the size of a compressed block is not usable")
        lc, lp, pb = props % 9, props // 9 % 5, props // 45
        raw = bytes(m[src + 13:src + 13 + packed])
        if lc + lp > 4:
            data: bytes | bytearray = _lzma1(raw, size, lc, lp, pb)
        else:
            try:
                data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                    {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": max(size, 4096)}]).decompress(raw, size)
            except lzma.LZMAError as exc:
                raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
        m[dest:dest + len(data)] = data
        done.append((dest, len(data)))
    calls = ldr + field(_CALLS)
    start, count = value(calls), value(calls + 8)
    if count:
        if not 0 < start < len(m):
            raise Unreadable("a pointer outside the program")
        end = next((a + n for a, n in done if a <= start < a + n), len(m))
        part = m[start:end]
        _relative(part, count, m[calls + 16] if m[calls + 17] else None)
        m[start:end] = part
    jump = _JUMP.search(code)
    if not jump:
        raise Unreadable("the loader is not the known one")
    entry = (ldr + jump.end() + struct.unpack("<i", jump[1])[0]) & 0xFFFFFFFF
    if not any(a <= entry < a + n for a, n in done):
        raise Unreadable("the original entry point is not in what was unpacked")

    # the list of imports: a number, the name of the DLL, the address of its slots, how far from this are the names of its functions, and
    # a byte for each one with the length of its name (one that starts by FFh is an ordinal); 0 ends a DLL
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    p = first = value(ldr + field(_IMPORTS))
    names, total, last = ldr + field(_NAMES), 0, first

    def text(at: int, n: int) -> bytes:
        t = bytes(m[at:at + n]) if 0 < at < len(m) else b""
        if len(t) != n or not n or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t
    while first and any(m[p:p + 12]):
        slots, dll_at = value(p + 8), names + value(p + 4)
        end = m.find(b"\0", dll_at, dll_at + 256) if 0 < dll_at < len(m) else -1
        dll = text(dll_at, end - dll_at)
        at = p + value(p + 12)
        p += 16
        if at >= len(m):
            raise Unreadable("a pointer outside the program")
        fns: list[bytes | int] = []
        while p < len(m) and (n := m[p]):
            if m[at] == 0xFF:
                fns.append(value(at + 1) & 0xFFFF)
            else:
                fns.append(text(at, n))
            at += n
            p += 1
            total += 1
            if total > MAX_IMPORTS or at >= len(m):
                raise Unreadable("the import list has no end")
        p += 1
        if not 0 < slots <= len(m) - 4 * len(fns) - 4:
            raise Unreadable("a pointer outside the program")
        dlls.append((slots, dll, fns))
        last = max(last, p + 12, at)
        if len(dlls) > 2048:
            raise Unreadable("the import list has no end")
    m[first:last] = bytes(last - first)                         # (the list is not the program's)
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": sum(n for _, n in done), "version": "LZMA",
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}
