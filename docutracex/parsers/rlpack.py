"""32-bit programs packed with RLPack (ReversingLabs), unpacked by reading: nothing is run or emulated.

Every section is compressed on its own, with LZMA or aPLib, and left one after the other; a last block holds the list of imports.
Of each function that list only keeps a hash of the name (or the ordinal), which the loader looks for among the exports
of the DLL: here it is looked up among the names Windows DLLs are known to export.
"""

from __future__ import annotations

import re
import struct
from functools import lru_cache
from pathlib import Path
from typing import Any

from .evb_read import APLibError, aplib_depack
from .fsg import MAX_IMPORTS, Unreadable, _entry, _image, _rebuild
from .mpress import _lzma1

__all__ = ["Unreadable", "detect", "unpack"]

_START = bytes.fromhex("60e8000000008b2c2483c404837c242801750c8b4424248985")
# what follows the start of the loader: where its data are, from the address after the call
_FIELDS = re.compile(rb"\xeb\x0c\x8b\x85(.{4})\x89\x85.{4}\xe8.{4}\x8d\xb5(.{4})\x8d\x9d(.{4})", re.S)
_JUMP = re.compile(rb"\xe8.{4}\xe8.{4}\x61\xe9(.{4})\x90\x61\xc3", re.S)
_APLIB = bytes.fromhex("fcb28033dba4b302")
_LZMA = bytes.fromhex("36070300")                              # the room for LZMA with lc 8


def detect(pe: Any | None) -> str:
    """The evidence that this is RLPack, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of RLPack at the entry point" if _entry(pe, len(_START)) == _START else ""


@lru_cache(maxsize=1)
def _names() -> dict[int, bytes]:
    """Hash → name of the functions of the DLLs of Windows."""
    known: dict[int, bytes] = {}
    for file in ("winapi_names.txt", "winapi_more.txt"):
        for name in Path(__file__).with_name(file).read_bytes().split():
            h = 0
            for c in name:
                h = (h << 7 | h >> 25) & 0xFFFFFFFF ^ c
            known.setdefault(h, name)
    return known


def _relative(o: bytearray, mark: int) -> None:
    """Targets of call / jmp, from an address with its high byte first to a distance again."""
    at, end = 0, len(o)
    while at < end:
        a, b = o.find(0xE8, at), o.find(0xE9, at)
        at = min(x for x in (a, b, end) if x >= 0)
        if at + 5 > end:
            return
        if not mark:
            v = int.from_bytes(o[at + 1:at + 5], "big") - at - 1
        elif o[at + 1] == mark:
            v = int.from_bytes(o[at + 2:at + 5], "big") - at - 5
        else:
            at += 5
            continue
        o[at + 1:at + 5] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        at += 5


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}], unnamed}, as parsers/fsg.py. ``unnamed``: functions whose hash
    is of no known name."""
    if not detect(pe):
        raise Unreadable("not the loader of RLPack")
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    code = bytes(m[at:at + 0x900])
    fields, jump = _FIELDS.search(code), _JUMP.search(code)
    if not fields or not jump:
        raise Unreadable("the loader is not the known one")
    base = at + 6
    ours, table, decoder = (base + struct.unpack("<I", x)[0] for x in fields.groups())

    def value(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]
    codec = "LZMA" if _LZMA in m[decoder:decoder + 0x40] else "aPLib" if _APLIB in m[decoder:decoder + 0x20] else ""
    if not codec:
        raise Unreadable("its codec is not a known one")

    def block(src: int, room: int) -> bytes | bytearray:
        if not 0 < src < len(m) or room <= 0:
            raise Unreadable("a pointer outside the program")
        if codec == "LZMA":
            return _lzma1(bytes(m[src:]), room, 8, 0, 2)
        try:
            return aplib_depack(bytes(m[src:]), max_size=room)
        except (APLibError, IndexError) as exc:
            raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
    done: list[tuple[int, int]] = []
    while src := value(table):
        dest = value(table + 4)
        out = block(src, len(m) - dest)
        m[dest:dest + len(out)] = out
        done.append((dest, len(out)))
        table += 8
        if len(done) > 96:
            raise Unreadable("the list of sections has no end")
    entry = (at + jump.end(1) + struct.unpack("<i", jump[1])[0]) & 0xFFFFFFFF
    if not any(a <= entry < a + n for a, n in done):
        raise Unreadable("the original entry point is not in what was unpacked")
    start, size, mark = value(ours + 0x10), value(ours + 0x14), value(ours + 0x18)
    if start and size:                                         # the section whose calls and jumps were changed
        if start > len(m) or size > len(m) - start:
            raise Unreadable("a pointer outside the program")
        part = m[start:start + size]
        _relative(part, mark & 0xFF)
        m[start:start + size] = part

    # the list of imports: the names of the DLLs, a byte 1, and for each DLL the address of its slots and its functions,
    # with a 0 at the end: 80h and an ordinal, or the hash of a name
    lst = bytes(block(table + 4, 1 << 22))
    known, unnamed = _names(), 0
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    cut = lst.find(b"\1")
    head = lst[:cut].split(b"\0")[:-1] if cut > 0 else []
    if not all(n and all(0x20 < c < 0x7F for c in n) for n in head):
        head = []                                              # (the packer leaves it broken at times: the code still counts)
    p, total = cut + 1, 0
    try:
        for dll in head:
            slots = struct.unpack_from("<I", lst, p)[0]
            p += 4
            fns: list[bytes | int] = []
            while v := struct.unpack_from("<I", lst, p)[0]:
                p += 4
                if v >> 24 == 0x80 and v & 0x7FFFFFFF <= 0x10000:
                    fns.append(v & 0xFFFF)
                elif name := known.get(v):
                    fns.append(name)
                else:
                    fns.append(b"hash_%08X" % v)
                    unnamed += 1
                total += 1
                if total > MAX_IMPORTS:
                    raise Unreadable("the import list has no end")
            p += 4
            if not 0 < slots <= len(m) - 4 * len(fns) - 4:
                raise Unreadable("a pointer outside the program")
            dlls.append((slots, dll, fns))
    except struct.error as exc:
        raise Unreadable("the import list is cut short") from exc
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": sum(n for _, n in done), "version": codec if head else f"{codec}, its import list is broken", "unnamed": unnamed,
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}
