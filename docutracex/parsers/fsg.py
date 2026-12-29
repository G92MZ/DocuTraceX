"""Programs packed with FSG 2.0 and 1.0 (Fast Small Good, bart/xt), unpacked by reading: nothing is run or emulated.

The packer compresses the whole program with aPLib into one block and leaves a stub of some 200 bytes that starts by
swapping the stack for a table of its own: from it come the address of the compressed block, where it is unpacked to
and the list of imports. The functions are kept as names, each address slot holding a pointer to its name minus one;
the original entry point is a word of the same table. So everything the stub does can be done by following pointers.

FSG 1.0 has another stub: one aPLib block per section, one after the other, with the place of each in a table left in the
headers, and a list of imports that keeps each name as text with its first letter changed. The jump to the original entry
point is an instruction of the stub. The versions between the two (1.1 to 1.33) have other stubs and are not read here.
"""

from __future__ import annotations

import struct
from typing import Any

from .evb_read import APLibError, aplib_depack
from .pe_rules import packer_of

MAX_IMAGE = 256 * 1024 * 1024
MAX_IMPORTS = 65536
# xchg [table], esp · popad · xchg eax, esp · push ebp · movsb · mov dh, 80h · call [ebx] · jnc
_STUB = (b"\x87\x25", b"\x61\x94\x55\xa4\xb6", b"\xff\x13\x73\xf9")

# FSG 1.0, after mov ebx, table · mov edi, destination · mov esi, block. The whole stub is compared, except for the
# address of its functions and the distance of the jump to the program: the same bytes in every file.
_STUB1 = bytes.fromhex(
    "53e80a00000002d275058a164612d2c3fcb280a46a025bff142473f733c9ff1424731833c0ff14247321b30241b010ff142412c073f9753f"
    "aaebdce8430000002bcb7510e838000000eb28acd1e8744113c9eb1c9148c1e008ace8220000003d007d0000730a80fc05730683f87f7702"
    "4141958bc5b301568bf72bf0f3a45eeb9633c941ff54240413c9ff54240472f4c35f5b0fb73b4f74084f7413c1e70ceb078b7b025783c304"
    "4343e951ffffff5fbb")
_STUB1_IMPORTS = bytes.fromhex("478b37af57ff139533c0ae75fdfe0f74effe0f750647ff37afeb09fe0f0f84")
_AT_IMPORTS = 15 + len(_STUB1) + 4
_AT_JUMP = _AT_IMPORTS + len(_STUB1_IMPORTS)


class Unreadable(ValueError):
    """The stub or its tables are not as expected: nothing is recovered."""


def _entry(pe: Any, n: int = 16) -> bytes:
    """The code at the entry point, which FSG often leaves inside the headers."""
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    if at < pe.OPTIONAL_HEADER.SizeOfHeaders:
        return bytes(pe.__data__[at:at + n])
    try:
        return bytes(pe.get_data(at, n))
    except Exception:  # noqa: BLE001  (an entry point outside the file)
        return b""


def detect(pe: Any | None) -> str:
    """The evidence that this is FSG 2.0 or 1.0, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    e = _entry(pe, _AT_JUMP + 4)
    if _is_1(e):
        return "the unpacking stub of FSG 1.0 at the entry point"
    return "the unpacking stub of FSG 2.0 at the entry point" if (e[:2], e[6:11], e[12:16]) == _STUB else ""


def _is_1(e: bytes) -> bool:
    return (e[:1], e[5:6], e[10:11]) == (b"\xbb", b"\xbf", b"\xbe") and e[15:_AT_IMPORTS - 4] == _STUB1 \
        and e[_AT_IMPORTS:_AT_JUMP] == _STUB1_IMPORTS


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
        n = s.SizeOfRawData if raw == s.PointerToRawData else (s.SizeOfRawData + 0x1FF) & ~0x1FF     # (as Windows does)
        data = blob[raw:raw + min(n, max(0, size - va))]
        m[va:va + len(data)] = data
    return m


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, imports [{dll, name}]}: the program as it was in memory when the stub jumped to it, with an
    import table of its own. Raises :class:`Unreadable` when any pointer leads nowhere."""
    if not detect(pe):
        raise Unreadable("not the stub of FSG 2.0 or 1.0")
    if _is_1(_entry(pe, _AT_JUMP + 4)):
        return _unpack_1(blob, pe)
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
    return _result(pe, m, entry, dlls, len(data), "version 2.0")


def _result(pe: Any, m: bytearray, entry: int, dlls: list[tuple[int, bytes, list[bytes | int]]], size: int, version: str) -> dict[str, Any]:
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": size, "version": version,
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}


def _unpack_1(blob: bytes, pe: Any) -> dict[str, Any]:
    """The same for FSG 1.0."""
    base, at = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    e = _entry(pe, _AT_JUMP + 4)

    def rva(va: int) -> int:
        if not 0 < va - base < len(m) - 6:
            raise Unreadable("a pointer outside the program")
        return va - base

    def text(at: int) -> tuple[bytes, int]:
        end = m.find(b"\0", at, at + 512)
        t = bytes(m[at:end]) if end > at else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t, end + 1
    table, dest, src = (rva(struct.unpack_from("<I", e, o)[0]) for o in (1, 6, 11))
    names = 0
    blocks: list[tuple[int, int]] = []
    while True:                                          # a word per block: 1 the list of imports, at the address that
        used: list[int] = []                             # follows; 2 the end; more, the page of the next section, plus 2
        try:
            data = aplib_depack(bytes(m[src:]), max_size=len(m) - dest, used=used)
        except (APLibError, IndexError) as exc:
            raise Unreadable(f"a compressed block does not unpack: {exc}") from exc
        m[dest:dest + len(data)] = data
        blocks.append((dest, len(data)))
        src += used[0]
        if table > len(m) - 6:
            raise Unreadable("a pointer outside the program")
        word = struct.unpack_from("<H", m, table)[0]
        if word == 2:
            break
        if word == 1:
            dest = names = rva(struct.unpack_from("<I", m, table + 2)[0])
            table += 6
        else:
            dest = rva(((word - 2) & 0xFFFFF) << 12)
            table += 2
        if len(blocks) > 96:
            raise Unreadable("the list of sections has no end")
    entry = (at + _AT_JUMP + 4 + struct.unpack_from("<i", e, _AT_JUMP)[0]) & 0xFFFFFFFF
    if not names or not any(a <= entry < a + n for a, n in blocks):
        raise Unreadable("the original entry point is not in what was unpacked")

    # the list of imports: a byte to skip, the address of the slots and the name of the DLL. Then a byte before each
    # entry: 1 another DLL, 2 an ordinal, 3 the end; any other is the first letter of a name, plus 3
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    total, mark, at = 0, 1, names
    while mark != 3:
        if at > len(m) - 6:
            raise Unreadable("a pointer outside the program")
        thunk = rva(struct.unpack_from("<I", m, at + 1)[0])
        dll, at = text(at + 5)
        fns: list[bytes | int] = []
        while at < len(m) - 6 and (mark := m[at]) not in (1, 3):
            if mark == 2:
                fns.append(struct.unpack_from("<I", m, at + 1)[0] & 0xFFFF)
                at = m.find(b"\0", at + 5) + 1
            else:
                m[at] = (mark - 3) & 0xFF
                name, at = text(at)
                fns.append(name)
            total += 1
            if not at or total > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        if at >= len(m) - 6 or thunk + 4 * len(fns) + 4 > len(m):
            raise Unreadable("the import list has no end")
        dlls.append((thunk, dll, fns))
    return _result(pe, m, entry, dlls, sum(n for _, n in blocks), "version 1.0")


def _rebuild(pe: Any, m: bytearray, entry: int, dlls: list[tuple[int, bytes, list[bytes | int]]],
             own: tuple[int, int] | None = None) -> bytes:
    """A PE with the sections as in memory and one more, at the end, with the import table (``own``: the place and size of
    the program's, when it is still there)."""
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
    # (a name of the packer would have the program inside taken for a packed one again; and WinUpack puts code in them)
    def named(n: bytes) -> bool:
        n = n.rstrip(b"\0")
        return bool(n) and all(0x20 <= c < 0x7F for c in n) and not packer_of(n.decode("ascii"))
    rows = [(n if named(n) else f".sect{i}".encode(), va, size, ch) for i, (n, va, size, ch) in enumerate(rows)]
    if own:
        extra = b""
    else:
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
    table[1] = own or (new, len(desc))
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
