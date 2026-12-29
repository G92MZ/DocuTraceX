"""Programs packed with FSG 2.0 (Fast Small Good, bart/xt), unpacked by reading: nothing is run or emulated.

The packer compresses the whole program with aPLib into one block and leaves a stub of some 200 bytes that starts by
swapping the stack for a table of its own: from it come the address of the compressed block, where it is unpacked to
and the list of imports. The functions are kept as names, each address slot holding a pointer to its name minus one;
the original entry point is a word of the same table. So everything the stub does can be done by following pointers.

Other versions (1.x) have another stub and are not read here.
"""

from __future__ import annotations

import struct
from typing import Any

from .evb_read import APLibError, aplib_depack

MAX_IMAGE = 256 * 1024 * 1024
MAX_IMPORTS = 65536
# xchg [table], esp · popad · xchg eax, esp · push ebp · movsb · mov dh, 80h · call [ebx] · jnc
_STUB = (b"\x87\x25", b"\x61\x94\x55\xa4\xb6", b"\xff\x13\x73\xf9")


class Unreadable(ValueError):
    """The stub or its tables are not as expected: nothing is recovered."""


def _entry(pe: Any) -> bytes:
    """The code at the entry point, which FSG often leaves inside the headers."""
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if at < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return bytes(pe.__data__[at:at + 16])
    try:
        return bytes(pe.get_data(at, 16))
    except Exception:  # noqa: BLE001  (an entry point outside the file)
        return b""


def detect(pe: Any | None) -> str:
    """The evidence that this is FSG 2.0, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    e = _entry(pe)
    return "the unpacking stub of FSG 2.0 at the entry point" if (e[:2], e[6:11], e[12:16]) == _STUB else ""


def _image(blob: bytes, pe: Any) -> bytearray:
    """The file as it is in memory, before the stub runs."""
    size = pe.OPTIONAL_HEADER.SizeOfImage
    if not 0 < size <= MAX_IMAGE:
        raise Unreadable("the size of the image is not usable")
    m = bytearray(size)
    n = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(blob), size)
    m[:n] = blob[:n]
    for s in pe.sections:
        va, raw = s.VirtualAddress, s.PointerToRawData & ~0x1FF
        data = blob[raw:raw + min(s.SizeOfRawData, max(0, size - va))]
        m[va:va + len(data)] = data
    return m


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, imports [{dll, name}]}: the program as it was in memory when the stub jumped to it, with an
    import table of its own. Raises :class:`Unreadable` when any pointer leads nowhere."""
    if not detect(pe):
        raise Unreadable("not the stub of FSG 2.0")
    base = pe.OPTIONAL_HEADER.ImageBase
    m = _image(blob, pe)

    def dword(rva: int) -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from("<I", m, rva)[0]

    def rva(va: int) -> int:
        if not 0 < va - base < len(m):
            raise Unreadable("a pointer outside the program")
        return va - base

    def text(at: int) -> bytes:
        end = m.find(b"\0", at, at + 512)
        t = bytes(m[at:end]) if end > at else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t
    regs = rva(dword(rva(struct.unpack("<I", _entry(pe)[2:6])[0])))       # what popad takes: edi esi ebp · ebx edx ecx eax
    dest, src, names, table = (rva(dword(regs + o)) for o in (0, 4, 8, 16))
    try:
        data = aplib_depack(bytes(m[src:]), max_size=len(m) - dest)
    except (APLibError, IndexError) as exc:
        raise Unreadable(f"the compressed block does not unpack: {exc}") from exc
    if len(data) < 16:
        raise Unreadable("the compressed block is empty")
    m[dest:dest + len(data)] = data
    entry = rva(dword(table + 12))
    if not dest <= entry < dest + len(data):
        raise Unreadable("the original entry point is not in what was unpacked")

    # the list of imports: address slots, name of the DLL; a slot is the name's address less one, 7FFFFFFF ends a DLL
    # and FFFFFFFF the list
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    total, last = 0, False
    while not last:
        thunk, dll = rva(dword(names)), text(rva(dword(names + 4)))
        names += 8
        fns: list[bytes | int] = []
        at = thunk
        while True:
            v = (dword(at) + 1) & 0xFFFFFFFF
            if not v or v >> 31:
                last = not v
                break
            fns.append(v if v < 0x10000 else text(rva(v)))
            at += 4
            total += 1
            if total > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        dlls.append((thunk, dll, fns))
        if len(dlls) > 2048:
            raise Unreadable("the import list has no end")
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": len(data),
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}


def _rebuild(pe: Any, m: bytearray, entry: int, dlls: list[tuple[int, bytes, list[bytes | int]]]) -> bytes:
    """A PE with the sections as in memory and one more, at the end, with the import table."""
    page = 0x1000
    new = (len(m) + page - 1) & ~(page - 1)
    desc = bytearray(20 * (len(dlls) + 1))
    body = bytearray()

    def put(b: bytes) -> int:
        body.extend(b)
        at = new + len(desc) + len(body) - len(b)
        body.extend(bytes(-len(body) % 4))
        return at
    for i, (thunk, dll, fns) in enumerate(dlls):
        row = [f | 0x80000000 if isinstance(f, int) else put(b"\0\0" + f + b"\0") for f in fns] + [0]
        words = struct.pack(f"<{len(row)}I", *row)
        lookup = put(words)
        m[thunk:thunk + len(words)] = words
        struct.pack_into("<5I", desc, 20 * i, lookup, 0, 0, put(dll + b"\0"), thunk)
    extra = bytes(desc + body)
    extra += bytes(-len(extra) % page)

    # headers of its own: FSG overlaps its own with the DOS header, and leaves its stub in them
    o = pe.OPTIONAL_HEADER
    secs = [(s.Name, s.VirtualAddress, s.Characteristics) for s in sorted(pe.sections, key=lambda s: s.VirtualAddress)]
    first = secs[0][1] if secs else page
    ends = [va for _, va, _ in secs[1:]] + [new]
    rows = [(n, va, end - va, ch) for (n, va, ch), end in zip(secs, ends, strict=True) if end > va]
    rows = [(n if n.strip(b"\0") else f".fsg{i}".encode(), va, size, ch) for i, (n, va, size, ch) in enumerate(rows)]
    rows.append((b".imports", new, len(extra), 0xC0000040))
    nt, dirs = 0x80, 16
    head = bytearray(b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", nt)).ljust(nt, b"\0")
    fh = pe.FILE_HEADER
    head += b"PE\0\0" + struct.pack("<HHIIIHH", fh.Machine, len(rows), fh.TimeDateStamp, 0, 0, 96 + 8 * dirs, fh.Characteristics)
    head += struct.pack("<HBB9I", 0x10B, 0, 0, 0, 0, 0, entry, 0, 0, o.ImageBase, page, page)
    head += struct.pack("<6H4I2H", 4, 0, 0, 0, 4, 0, 0, new + len(extra), page, 0, o.Subsystem, 0)
    head += struct.pack("<6I", 0x100000, 0x1000, 0x100000, 0x1000, 0, dirs)
    table = [(d.VirtualAddress, d.Size) for d in o.DATA_DIRECTORY[:dirs]]
    table += [(0, 0)] * (dirs - len(table))
    table[1] = (new, len(desc))
    for i in (4, 5, 11, 12):                              # signature, relocations, bound imports and slots: gone or changed
        table[i] = (0, 0)
    for va, size in table:
        head += struct.pack("<II", va, size)
    for n, va, size, ch in rows:
        head += n[:8].ljust(8, b"\0") + struct.pack("<IIIIIIHHI", size, va, size, va, 0, 0, 0, 0, ch)
    if len(head) > first or first < page:
        raise Unreadable("too many sections")
    out = bytearray(head.ljust(first, b"\0"))
    out += m[first:]
    return bytes(out.ljust(new, b"\0") + extra)
