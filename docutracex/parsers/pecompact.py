"""32-bit programs packed with PECompact 2 and 3 (Bitsum), unpacked by reading: nothing is run or emulated.

The entry point raises an exception on purpose, and its handler unpacks a second loader with a small codec. That loader
holds the plan: which section is compressed and with which codec (LZMA in most), what is moved to its place, where the
targets of calls and jumps were changed, and where the import table of the program is. All of it is read from there.
"""

from __future__ import annotations

import lzma
import re
import struct
from typing import Any

from .aspack import own_imports
from .evb_read import APLibError, aplib_depack
from .fsg import MAX_IMAGE, Unreadable, _entry, _image, _rebuild
from .mpress import _lzma1

__all__ = ["Unreadable", "detect", "unpack"]

# mov eax, <handler> · push eax · push fs:[0] · mov fs:[0], esp · xor eax, eax · mov [eax], ecx
_START = re.compile(rb"\xb8(.{4})\x50\x64\xff\x35\0{4}\x64\x89\x25\0{4}\x33\xc0\x89\x08", re.S)
_HANDLER = re.compile(rb"\xb8(.{4})\x8d\x88.{4}\x89\x41\x01\x8b\x54\x24\x04\x8b\x52\x0c\xc6\x02\xe9", re.S)
_TABLE = re.compile(rb"\x55\x53\x51\x57\x56\x52\x8d\x98(.{4})\x8b\x53\x18", re.S)
_APLIB = bytes.fromhex("fcb28033dba4b302")
_FIBO = bytes.fromhex("fcad33c985c0")
_LZMA = bytes.fromhex("36070000")                              # 1846: the first literal of LZMA
_COMPRESSED, _MOVED, _CALLS, _PATCH = 0x10, 0x02, 0x08, 0x200


def detect(pe: Any | None) -> str:
    """The evidence that this is PECompact, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    m = _START.match(_entry(pe, 32))
    if not m:
        return ""
    at = struct.unpack("<I", m[1])[0] - pe.OPTIONAL_HEADER.ImageBase
    try:
        ok = at > 0 and _HANDLER.match(bytes(pe.get_data(at, 32)))
    except Exception:  # noqa: BLE001  (outside the file)
        return ""
    return "the loader of PECompact at the entry point, with its exception handler" if ok else ""


def _fibonacci(src: bytes, limit: int) -> bytearray:
    """The small codec: size · literals and matches, the offsets in Fibonacci code, tags of 32 bits from the top."""
    size = int.from_bytes(src[:4], "little")
    if not 0 < size <= limit:
        raise Unreadable("the size of a compressed block is not usable")
    end = len(src)
    src += bytes(8)
    out = bytearray(src[4:5])
    pos, tag, left = 5, 0, 0

    def bit() -> int:
        nonlocal pos, tag, left
        if not left:
            if pos > end:
                raise Unreadable("a compressed block is cut short")
            tag, left = int.from_bytes(src[pos:pos + 4], "little"), 32
            pos += 4
        left -= 1
        return tag >> left & 1

    def gamma() -> int:
        v = 1
        while True:
            v = v << 1 | bit()
            if not bit():
                return v
            if v >> 28:
                raise Unreadable("a compressed block does not unpack")
    low, last = 3, 0
    while True:
        if not bit():
            if pos > end or len(out) > size:
                raise Unreadable("a compressed block is cut short")
            out.append(src[pos])
            pos += 1
            low = 3
            continue
        if len(out) >= size:
            return out
        v, a, b = 1, 0, 1
        while True:
            a, b = b, a + b
            if not bit():
                continue
            v += b
            a, b = b, a + b
            if bit():
                break
            if v >> 31:
                raise Unreadable("a compressed block does not unpack")
        v -= low
        if v < 0:
            off, n = last, gamma()
        else:
            for _ in range(6):
                v = v << 1 | bit()
            off = last = v + 1
            n = gamma() + (off >= 0x8001) + (off >= 0x781)
        at = len(out) - off
        if at < 0 or not off or len(out) + n > size:
            raise Unreadable("a compressed block does not unpack")
        out += out[at:at + n] if off >= n else (out[at:] * (n // off + 1))[:n]
        low = 2


def _codec(code: bytes, src: bytes, limit: int) -> tuple[str, bytes]:
    """What ``src`` holds, unpacked with the codec whose code this is."""
    if _FIBO in code[:64]:
        return "own LZ", bytes(_fibonacci(src, limit))
    if _APLIB in code[:64]:
        try:
            return "aPLib", aplib_depack(src, max_size=limit)
        except (APLibError, IndexError) as exc:
            raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
    if _LZMA in code and len(src) > 14:                        # size · settings · dictionary · data
        size, props = struct.unpack_from("<IB", src)
        if not 0 < size <= limit or props >= 225:
            raise Unreadable("the size of a compressed block is not usable")
        lc, lp, pb = props % 9, props // 9 % 5, props // 45
        if lc + lp > 4:
            return "LZMA", bytes(_lzma1(src[9:], size, lc, lp, pb))
        try:
            data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": max(size, 4096)}]).decompress(src[9:], size)
        except lzma.LZMAError as exc:
            raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
        if len(data) != size:
            raise Unreadable("a compressed block is cut short")
        return "LZMA", data
    raise Unreadable("its codec is not a known one")


def _relative(o: bytearray, call: int, jump: int) -> None:
    """Targets of call / jmp, from an address with its high byte first, after a mark, to a distance again."""
    at, end = 0, len(o) - 4
    while at < end:
        a, b = o.find(0xE8, at, end), o.find(0xE9, at, end)
        at = min(x for x in (a, b, end) if x >= 0)
        if at >= end:
            return
        if o[at + 1] == (call if o[at] == 0xE8 else jump):
            v = int.from_bytes(o[at + 2:at + 5], "big") - at
            o[at + 1:at + 5] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        at += 5


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if not detect(pe):
        raise Unreadable("not the loader of PECompact")
    base, at = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)

    def span(rva: int, size: int) -> slice:
        if not (0 < rva < len(m) and 0 <= size <= len(m) - rva):
            raise Unreadable("a pointer outside the program")
        return slice(rva, rva + size)
    handler = struct.unpack_from("<I", m[span(at, 5)], 1)[0] - base
    code = bytes(m[span(handler, 0x60)])
    key, tab = _HANDLER.match(code), _TABLE.search(code)
    if not key or not tab:
        raise Unreadable("the loader is not the known one")
    table = (struct.unpack("<I", key[1])[0] + struct.unpack("<I", tab[1])[0] - base) & 0xFFFFFFFF
    src, room, start, decoder = struct.unpack("<4I", m[span(table, 16)])
    span(src, 16)
    if not 0x100 < room <= 1 << 20:
        raise Unreadable("the size of the second loader is not usable")
    _, loader = _codec(bytes(m[span(decoder, 0xA0)]), bytes(m[src:src + 2 * room]), room)

    # the plan: a header of 50h bytes and 1Ch for each step
    try:
        back = struct.unpack_from("<I", loader, start - 4)[0]
        plan = start - 4 - back
        if plan < 0:
            raise Unreadable("the second loader is not the known one")
        head = struct.unpack_from("<20I", loader, plan)
        steps = [struct.unpack_from("<4IHH2I", loader, plan + 0x50 + 0x1C * i) for i in range(min(head[15], 256))]
        first, codecs = plan - head[12], []
        while first >= 0 and (c := struct.unpack_from("<I", loader, first + 4 * len(codecs))[0]):
            codecs.append(first + c)
            if len(codecs) > 16:
                raise Unreadable("the second loader is not the known one")
    except struct.error as exc:
        raise Unreadable("the second loader is not the known one") from exc
    if head[0] & 0xFFFF != 0x50 or not steps:
        raise Unreadable("the second loader is not the known one")
    entry, table, passes = head[3], head[13], head[0] >> 16
    if head[17] and head[18] != 1:                             # what the loader's own start was written over
        m[span(head[16], 0x23)] = m[span(head[17], 0x23)]
    done: list[tuple[int, int]] = []
    used: list[str] = []
    for dest, frm, size, _room, flags, _key, extra, _ in steps:
        if flags & _COMPRESSED:
            data = bytes(m[span(dest, (size - extra) & 0xFFFFFFFF)])
            for n in reversed(range(passes)):
                if n >= len(codecs):
                    raise Unreadable("its codec is not a known one")
                name, data = _codec(loader[codecs[n]:plan], data, min(len(m) - frm, MAX_IMAGE) if 0 < frm < len(m) else 0)
                used.append(name)
            m[span(frm, len(data))] = data
            done.append((frm, len(data)))
    for dest, frm, size, *_, in (s for s in steps if s[4] & _MOVED):
        data = m[span(frm, size)]
        m[span(frm, size)] = bytes(size)
        m[span(dest, size)] = data
    for dest, _frm, size, _room, flags, mark, *_ in steps:
        if flags & _PATCH:                                      # a word written at each address of a list
            while target := int.from_bytes(m[span(dest, 4)], "little"):
                m[span(target, 2)] = struct.pack("<H", mark)
                dest += 4
        elif flags & _CALLS:
            place = span(dest, min(size + 4, len(m) - dest))    # (the last one may end after the section)
            part = bytearray(m[place])
            _relative(part, mark & 0xFF, mark >> 8)
            m[place] = part
    if not done:
        raise Unreadable("no compressed section")
    span(entry, 1)
    imports, length = own_imports(m, table)
    return {"data": _rebuild(pe, m, entry, [], (table, length)), "entry": entry, "size": sum(n for _, n in done),
            "version": " + ".join(dict.fromkeys(used)), "imports": imports}
