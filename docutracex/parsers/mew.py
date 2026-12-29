"""Programs packed with MEW 11 SE (Northfox), unpacked by reading: nothing is run or emulated.

A stub of some 170 bytes in the headers unpacks aPLib blocks, each after the address it goes to. When the program was
packed with LZMA, those blocks are only the list of imports and an LZMA decoder, and the program comes next in blocks of
its own. The list of imports and the original entry point are followed as the stub does.
"""

from __future__ import annotations

import lzma
import struct
from typing import Any

from .evb_read import APLibError, aplib_depack
from .fsg import MAX_IMPORTS, Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# the stub after mov esi, <table>: as far as its first call, and from there to the end of the blocks
_START = bytes.fromhex("8bdeadad50ad97b280a4b680ff1373f933c9ff13731633c0ff137321b68041b010ff1312c073fa753eaaebe0e8")
_BLOCKS = bytes.fromhex("02f683d901750eff53fceb26acd1e8742f13c9eb1a9148c1e008acff53fc3d007d0000730a80fc05730683f87f770241"
                        "41958bc5b600568bf72bf0f3a45eeb9bad85c07590")
_LZMA = bytes.fromhex("558bec83ec4053ad8945d8")
_SIZE = 5 + len(_START) + 4 + len(_BLOCKS)


def _stub(pe: Any) -> int:
    """Where the stub is, which the entry point jumps to; 0 when it is not MEW's."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return 0
    e = _entry(pe, 5)
    if len(e) < 5 or e[0] != 0xE9:
        return 0
    at = (pe.OPTIONAL_HEADER.AddressOfEntryPoint + 5 + struct.unpack("<i", e[1:])[0]) & 0xFFFFFFFF
    try:
        code = bytes(pe.__data__[at:at + _SIZE]) if at < pe.OPTIONAL_HEADER.SizeOfHeaders else bytes(pe.get_data(at, _SIZE))
    except Exception:  # noqa: BLE001  (outside the file)
        return 0
    return at if code[:1] == b"\xbe" and code[5:5 + len(_START)] == _START and code[-len(_BLOCKS):] == _BLOCKS else 0


def detect(pe: Any | None) -> str:
    """The evidence that this is MEW, or nothing."""
    return "the unpacking stub of MEW 11 in the headers, where the entry point jumps" if _stub(pe) else ""


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    stub = _stub(pe)
    if not stub:
        raise Unreadable("not the stub of MEW 11")
    base = pe.OPTIONAL_HEADER.ImageBase
    m = _image(blob, pe)

    def value(at: int, fmt: str = "<I") -> int:
        if not 0 <= at <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from(fmt, m, at)[0]

    def rva(va: int) -> int:
        if not 0 < va - base < len(m):
            raise Unreadable("a pointer outside the program")
        return va - base
    table = rva(value(stub + 1))
    entry = rva(value(table + 4))
    p, places = table + 8, []
    while dest := value(p):
        dest = rva(dest)
        used: list[int] = []
        try:
            data = aplib_depack(bytes(m[p + 4:]), max_size=len(m) - dest, used=used)
        except (APLibError, IndexError) as exc:
            raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
        m[dest:dest + len(data)] = data
        places.append((dest, len(data)))
        p += 4 + used[0]
        if len(places) > 256:
            raise Unreadable("the list of blocks has no end")
    p += 4
    names = bytes(m)                                           # (the program can go over the end of the list of imports)
    version = "aPLib"
    call = stub + _SIZE
    if m[call] == 0xE8:                                        # a function inside one of the blocks: LZMA
        fn = (call + 5 + value(call + 1, "<i")) & 0xFFFFFFFF
        if m[fn:fn + len(_LZMA)] != _LZMA:
            raise Unreadable("the second stage is not the known one")
        version = "LZMA"
        p += 4
        while size := value(p):
            dest, packed = rva(value(p + 4)), value(p + 8)
            p += 13
            if size > len(m) - dest or packed > len(m) - p:
                raise Unreadable("the size of a compressed block is not usable")
            try:
                data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                    {"id": lzma.FILTER_LZMA1, "lc": 4, "lp": 0, "pb": 2, "dict_size": max(size, 4096)}]).decompress(bytes(m[p:p + packed]), size)
            except lzma.LZMAError as exc:
                raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
            if len(data) != size:
                raise Unreadable("a compressed block is cut short")
            m[dest:dest + size] = data
            places.append((dest, size))
            p += packed
            if len(places) > 256:
                raise Unreadable("the list of blocks has no end")
        p += 4
    if not any(a <= entry < a + n for a, n in places):
        raise Unreadable("the original entry point is not in what was unpacked")

    def word(at: int, fmt: str = "<I") -> int:
        if at > len(names) - 4:
            raise Unreadable("the import list has no end")
        return struct.unpack_from(fmt, names, at)[0]

    def text(at: int) -> tuple[bytes, int]:
        end = names.find(b"\0", at, at + 1024)
        t = names[at:end] if end > at else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t, end + 1
    # the list of imports: address of the slots, name of the DLL and its functions: 80h and a name, or an ordinal less
    # one with its high byte first. FFFFFFFF ends a DLL, and a function with no name the list
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    first = at = rva(value(p))
    clear = m[first:first + 64] == names[first:first + 64]
    total = 0
    last = False
    while not last:
        slots = word(at)
        thunk = rva(slots)
        dll, at = text(at + 4)
        fns: list[bytes | int] = []
        while (v := word(at, ">I")) != 0xFFFFFFFF:
            if v >> 16 == 0x8000:
                last = True
                break
            if v >> 31:
                name, at = text(at + 1)
                fns.append(name)
            elif v < 0xFFFF:
                fns.append(v + 1)
                at += 4
            else:
                raise Unreadable("the import list is not the known one")
            total += 1
            if total > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        at += 4
        if thunk + 4 * len(fns) + 4 > len(m):
            raise Unreadable("a pointer outside the program")
        dlls.append((thunk, dll, fns))
    if clear:                                                  # (the list is not the program's)
        m[first:at] = bytes(at - first)
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": sum(n for _, n in places), "version": version,
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}
