"""32-bit programs packed with PEtite 2.x (Ian Luck), 2.4 included, unpacked by reading: nothing is run or emulated.

Each section is a Deflate stream which marks its dynamic blocks with a 1 instead of a 2. A table says what goes where.
The last step of the loader is compressed with the program: it writes over the headers on purpose, and the handler of
that error, inside what was just unpacked, puts back calls and jumps, fills the import table and jumps to the original
entry point, whose address is masked with a checksum of the handler's own code and with the number of imports.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .fsg import MAX_IMPORTS, Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# mov eax, <section> · push 0 · push <handler> · push fs:[0] · mov fs:[0], esp · pushf · pushal · push eax · mov ebx, eax …
_START = re.compile(rb"\xb8(.{4})\x6a\0\x68(.{4})\x64\xff\x35\0{4}\x64\x89\x25\0{4}\x66\x9c\x60\x50\x8b\xd8\x03\0\x68", re.S)
_TABLE = re.compile(rb"\x58\x8d\x98(.{4})\x50\x80\x04\x24\x08", re.S)
_DLLS = re.compile(rb"\x59\xf3\xa5\x59\x66\x83\xc7\x68\x81\xc6(.{4})\xf3\xa5", re.S)
# the handler: its checksum, and where the list of imports is
_SUM = re.compile(rb"\x33\xdb\x68(.{4})\x8b\x0c\x24\x0f\xba\xe3\0.{0,40}?\x32\x1c\x11\xc1\xc3(.)\x49", re.S)
_IMPORTS = re.compile(rb"\xbe(.{4})\x03\xf5\x8d\x8d.{4}\x8b\xd8\x83\x3e\0", re.S)

# PEtite 2.4: mov eax, <section> · pushal · lea ebp, [eax - <its place>] · push <checksum> · … · mov ebx, <size> ·
# lea esi, [ebp + <the rest of the loader>] · mov edi, eax · push eax · call <its small codec>
_START4 = re.compile(rb"\xb8.{4}\x60\x8d\xa8(.{4})\x68.{4}\x6a\x40\x68\0\x30\0\0\x68.{4}\x6a\0\xff\x90.{4}\x89\x44\x24\x1c"
                     rb"\xbb(.{4})\x8d\xb5(.{4})\x8b\xf8\x50\xe8", re.S)
_THUNKS4 = re.compile(rb"\x8b\x9d(.{4})\x8b\xb5", re.S)
_TABLE4 = re.compile(rb"\x81\xc2(.{4})\x8d\x74\x2e", re.S)
_MARK4 = re.compile(rb"\x66\x3d\xe8(.)\x74", re.S)
_IMPORTS4 = re.compile(rb"\xc7\x44\x24\x18(.{4})\x57\x8d\xb5(.{4})\x83\x3e\0", re.S)
_PLACES4 = re.compile(rb"\x8d\x8d(.{4})\x8b\xf9\x8b\xd5\x8b\x01\x85\xc0", re.S)
_JUMP4 = re.compile(rb"\x61\x8d\x54\x10(.)\x68\0\x80\0\0", re.S)

_ORDER = (16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15)
_LEN = (3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258)
_LEN_BITS = (0,) * 8 + tuple(n for n in range(1, 6) for _ in range(4)) + (0,)
_DIST = (1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
         12289, 16385, 24577)
_DIST_BITS = (0,) * 4 + tuple(n for n in range(1, 14) for _ in range(2))


def detect(pe: Any | None) -> str:
    """The evidence that this is PEtite, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    e = _entry(pe, 80)
    return "the loader of PEtite 2 at the entry point" if _START.match(e) else \
        "the loader of PEtite 2.4 at the entry point" if _START4.match(e) else ""


def _codes(lengths: list[int]) -> list[int]:
    """Symbol << 4 | length, for every value of the next 15 bits (the first in the lowest)."""
    code, table = 0, [0] * 0x8000
    for n in range(1, 16):
        for sym, length in enumerate(lengths):
            if length == n:
                if code >> n:
                    raise Unreadable("a compressed section does not unpack: its codes are not usable")
                table[int(f"{code:0{n}b}"[::-1], 2)::1 << n] = [sym << 4 | n] * (0x8000 >> n)
                code += 1
        code <<= 1
    return table


def _inflate(src: bytes, size: int) -> bytearray:
    """Deflate with its dynamic blocks marked 1 (there are no fixed ones)."""
    end = len(src)
    src += bytes(16)
    out = bytearray()
    pos = hold = have = 0

    def fill(n: int) -> None:
        nonlocal pos, hold, have
        while have < n:
            if pos > end + 8:
                raise Unreadable("a compressed section is cut short")
            hold |= int.from_bytes(src[pos:pos + 4], "little") << have
            pos += 4
            have += 32

    def bits(n: int) -> int:
        nonlocal hold, have
        fill(n)
        v = hold & (1 << n) - 1
        hold >>= n
        have -= n
        return v

    def symbol(table: list[int]) -> int:
        nonlocal hold, have
        fill(15)
        v = table[hold & 0x7FFF]
        n = v & 15
        if not n:
            raise Unreadable("a compressed section does not unpack")
        hold >>= n
        have -= n
        return v >> 4
    while True:
        last, kind = bits(1), bits(2)
        if kind == 0:
            bits(have & 7)
            n = bits(16)
            if bits(16) != n ^ 0xFFFF:
                raise Unreadable("a compressed section does not unpack")
            pos -= have // 8
            hold = have = 0
            if n > end - pos:
                raise Unreadable("a compressed section is cut short")
            out += src[pos:pos + n]
            pos += n
        elif kind == 1:
            n_len, n_dist, n_code = bits(5) + 257, bits(5) + 1, bits(4) + 4
            pre = [0] * 19
            for i in range(n_code):
                pre[_ORDER[i]] = bits(3)
            table, lengths = _codes(pre), []
            while len(lengths) < n_len + n_dist:
                s = symbol(table)
                if s < 16:
                    lengths.append(s)
                elif s == 16:
                    if not lengths:
                        raise Unreadable("a compressed section does not unpack")
                    lengths += [lengths[-1]] * (3 + bits(2))
                else:
                    lengths += [0] * (3 + bits(3) if s == 17 else 11 + bits(7))
            literals, distances = _codes(lengths[:n_len]), _codes(lengths[n_len:n_len + n_dist])
            while (s := symbol(literals)) != 256:
                if s < 256:
                    out.append(s)
                    if len(out) > size:
                        break
                    continue
                if s > 285:
                    raise Unreadable("a compressed section does not unpack")
                n = _LEN[s - 257] + bits(_LEN_BITS[s - 257])
                if (d := symbol(distances)) > 29:
                    raise Unreadable("a compressed section does not unpack")
                off = _DIST[d] + bits(_DIST_BITS[d])
                at = len(out) - off
                if at < 0:
                    raise Unreadable("a compressed section does not unpack: a match before the start")
                out += out[at:at + n] if off >= n else (out[at:] * (n // off + 1))[:n]
                if len(out) > size:
                    break
        else:
            raise Unreadable("a compressed section does not unpack")
        if len(out) > size:
            raise Unreadable("a compressed section is larger than its place")
        if last:
            return out


def _relative(o: bytearray) -> None:
    """Targets of call, jmp and the long conditional jumps, from an address to a distance again."""
    at, end = 0, len(o) - 5
    while at < end:
        b = o[at]
        if b in (0xE8, 0xE9):
            n = 1
        elif b == 0x0F and 0x80 <= o[at + 1] <= 0x8F:
            n = 2
        else:
            at += 1
            continue
        v = int.from_bytes(o[at + n:at + n + 4], "little") - at
        o[at + n:at + n + 4] = (v & 0xFFFFFFFF).to_bytes(4, "little")
        at += n + 4


def _checksum(code: bytes, turn: int) -> int:
    """What the handler masks its last jump with; ``turn``: the bits it rotates, another number in each file. (The test it makes for a debugger gives a 1 in the lowest bit.)"""
    v = 0
    for c in reversed(code):
        v = (v | 1) ^ c
        v = (v << turn | v >> 32 - turn) & 0xFFFFFFFF
    return v


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    if detect(pe) and (four := _START4.match(_entry(pe, 80))):
        return _unpack_4(blob, pe, four)
    start = _START.match(_entry(pe, 80)) if detect(pe) else None
    if not start:
        raise Unreadable("not the loader of PEtite 2")
    base, at = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
    m = _image(blob, pe)
    section, handler = (struct.unpack("<I", x)[0] - base for x in start.groups())
    code = bytes(m[at:at + 0x100])
    tab, dll_at = _TABLE.search(code), _DLLS.search(code)
    if not tab or not dll_at:
        raise Unreadable("the loader is not the known one")

    def values(rva: int, n: int) -> tuple[int, ...]:
        if not 0 <= rva <= len(m) - 4 * n:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from(f"<{n}I", m, rva)

    # the table: 80000000h + n · from · to, a move of n words that ends there; or where the data are · their size · where
    # they go · twice the zeros after them, plus 1 when their calls and jumps were changed
    p = section + struct.unpack("<I", tab[1])[0]
    done: list[tuple[int, int, int]] = []
    for _ in range(256):
        src, *_rest = values(p, 1)
        if src >> 31:
            n, (_, frm, to) = 4 * (src & 0x7FFFFFFF), values(p, 3)
            if not (n <= frm + 4 <= len(m) and n <= to + 4 <= len(m)):
                raise Unreadable("a pointer outside the program")
            m[to + 4 - n:to + 4] = m[frm + 4 - n:frm + 4]
            p += 12
            continue
        if not src:
            break
        src, size, dest, extra = values(p, 4)
        p += 16
        if not size:
            continue
        if not (0 < dest < len(m) and size <= len(m) - dest and src < len(m)):
            raise Unreadable("a pointer outside the program")
        out = _inflate(bytes(m[src:]), size)
        done.append((dest, len(out), extra))
        m[dest:dest + len(out)] = out
    else:
        raise Unreadable("the list of sections has no end")
    where = next(((a, n) for a, n, _ in done if a <= handler < a + n), None)
    if not where:
        raise Unreadable("the last step of the loader is not in what was unpacked")
    code = bytes(m[handler:handler + 0x600])
    check, lst = _SUM.search(code), _IMPORTS.search(code)
    if not check or not lst:
        raise Unreadable("the last step of the loader is not the known one")
    first, n = handler + 5 + 14, struct.unpack("<I", check[1])[0]
    if n > 0x800:
        raise Unreadable("the last step of the loader is not the known one")
    mask = _checksum(bytes(m[first:first + n + 1]), check[2][0] & 31)
    # its last call goes to 14 bytes it leaves in its own section, at 102h, masked too: they end with the jump
    if (first + n + 5 + (values(first + n + 1, 1)[0] ^ mask)) & 0xFFFFFFFF != section + 0x102:
        raise Unreadable("the last step of the loader is not the known one")
    last = bytes(c ^ mask >> 8 * (i + 2 & 3) & 0xFF for i, c in enumerate(m[handler + 5:first]))
    if last[9] != 0xE9:
        raise Unreadable("the last step of the loader is not the known one")
    m[handler:sum(where)] = bytes(sum(where) - handler)         # (it is not the program's)
    for dest, size, extra in done:
        if extra & 1:
            part = m[dest:dest + size]
            _relative(part)
            m[dest:dest + size] = part
        zeros = min(extra >> 1, len(m) - dest - size)
        m[dest + size:dest + size + zeros] = bytes(zeros)

    def text(rva: int) -> tuple[bytes, int]:
        end = m.find(b"\0", rva, rva + 1024) if 0 < rva < len(m) else -1
        t = bytes(m[rva:end]) if end > rva else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t, end + 1
    # the list of imports: the address of the slots of each DLL (a slot is the address of a name, or an ordinal), and 0;
    # the names of the DLLs are one after another in the loader
    p, dll = struct.unpack("<I", lst[1])[0], section + values(section, 1)[0] + 6 * 4 + struct.unpack("<I", dll_at[1])[0]
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    total = 0
    while slots := values(p, 1)[0]:
        name, dll = text(dll)
        fns: list[bytes | int] = []
        while v := values(slots + 4 * len(fns), 1)[0]:
            fns.append(v & 0xFFFF if v >> 31 else text(v)[0])
            total += 1
            if total > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        dlls.append((slots, name, fns))
        p += 4
        if len(dlls) > 2048:
            raise Unreadable("the import list has no end")
    # the distance of the jump: 1 less and three bits to the right for each function, when none of them is hooked
    jump = int.from_bytes(last[10:], "little")
    for _ in range(total):
        jump = jump - 1 & 0xFFFFFFFF
        jump = jump >> 3 | (jump & 7) << 29
    entry = section + 0x110 + jump & 0xFFFFFFFF
    if not any(s.VirtualAddress <= entry < s.VirtualAddress + s.Misc_VirtualSize for s in pe.sections) or not m[entry]:
        raise Unreadable("the original entry point is not in the program")
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": sum(n for _, n, _ in done), "version": "version 2.x",
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}


def _small(src: bytes, size: int) -> bytearray:
    """The codec of PEtite 2.4: literals masked with what is left to write, and matches; tags of 32 bits from the top."""
    end = len(src)
    src += bytes(8)
    wide, near, far = (5, 0x39F, 0x3F9F) if size < 0x10000 else (8, 0x4FF, 0x7CFF)
    out = bytearray()
    pos = tag = have = 0
    last = 0

    def bit() -> int:
        nonlocal pos, tag, have
        if not have:
            if pos > end:
                raise Unreadable("a compressed section is cut short")
            tag, have = int.from_bytes(src[pos:pos + 4], "little"), 32
            pos += 4
        have -= 1
        return tag >> have & 1

    def gamma() -> int:
        v = 1
        while True:
            v = v << 1 | bit()
            if not bit():
                return v
            if v >> 30:
                raise Unreadable("a compressed section does not unpack")
    while True:
        if pos > end:
            raise Unreadable("a compressed section is cut short")
        out.append(src[pos] ^ (size - len(out)) & 0xFF)
        pos += 1
        if len(out) >= size:
            return out
        while bit():
            v, extra = gamma() - 3, 0
            if v < 0:
                n = 0                                          # the last distance again
            else:
                for _ in range(wide):
                    v = v << 1 | bit()
                last, n = v, 0
                extra = 1 + (v > near) + (v > far)
            n = bit() << 1 | bit()
            if not n:
                n = gamma() + 2
            n += extra
            off = last + 1
            at = len(out) - off
            if at < 0 or n > size - len(out):
                raise Unreadable("a compressed section does not unpack")
            out += out[at:at + n] if off >= n else (out[at:] * (n // off + 1))[:n]
            if len(out) >= size:
                return out


def _relative_4(o: bytearray, mark: int) -> None:
    """The same as :func:`_relative` for PEtite 2.4: with a mark, and the high byte first."""
    at, end = 0, len(o) - 6
    while at < end:
        b = o[at]
        n = 1 if b in (0xE8, 0xE9) else 2 if b == 0x0F and 0x80 <= o[at + 1] <= 0x8F else 0
        if not n or o[at + n] != mark:
            at += 1
            continue
        at += n + 4
        v = int.from_bytes(o[at - 3:at], "big") - at
        o[at - 4:at] = (v & 0xFFFFFFFF).to_bytes(4, "little")


def _unpack_4(blob: bytes, pe: Any, start: re.Match[bytes]) -> dict[str, Any]:
    m = _image(blob, pe)

    def values(rva: int, n: int) -> tuple[int, ...]:
        if not 0 <= rva <= len(m) - 4 * n:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from(f"<{n}I", m, rva)
    section, size, src = (struct.unpack("<I", x)[0] for x in start.groups())
    section = -section & 0xFFFFFFFF
    if not 0x100 < size < 0x10000 or src >= len(m):
        raise Unreadable("the loader is not the known one")
    code = bytes(_small(bytes(m[src:src + 2 * size]), size))
    found = [x.search(code) for x in (_THUNKS4, _TABLE4, _MARK4, _IMPORTS4, _JUMP4)]
    if not all(found):
        raise Unreadable("the loader inside is not the known one")
    thunk_at, table_at, mark, lst, jump = (f.groups() for f in found if f)
    thunks = values(struct.unpack("<I", thunk_at[0])[0], 1)[0]

    # the table: where the data are · their size · where they go · twice what they take in memory, plus 1 when their calls
    # and jumps were changed · the words to move out of the way first · the protection
    p, done = struct.unpack("<I", table_at[0])[0], []
    while p + 4 <= len(code) and code[p:p + 4] != bytes(4):
        if p + 21 > len(code) or len(done) > 96:
            raise Unreadable("the list of sections has no end")
        src, size, dest, room, _words = struct.unpack_from("<5I", code, p)
        p += 21
        total = room >> 1
        if not (0 < dest < len(m) and size <= total and src < len(m)):
            raise Unreadable("a pointer outside the program")
        part = _small(bytes(m[src:]), size) if size else bytearray()
        if room & 1:
            _relative_4(part, mark[0][0])
        done.append((dest, size))
        part += bytes(min(total, len(m) - dest) - len(part))
        m[dest:dest + len(part)] = part
    if not done:
        raise Unreadable("no compressed section")

    def text(rva: int) -> bytes:
        end = m.find(b"\0", rva, rva + 1024) if 0 < rva < len(m) else -1
        t = bytes(m[rva:end]) if end > rva else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t
    # the list of imports: the address of the slots of each DLL and its name. A slot is twice the address of the name of a
    # function or an ordinal, plus 1 for the ones it calls through a piece of code of its own. The distance to the
    # original entry point changes with each function
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    at, seen = struct.unpack("<I", lst[1])[0], 0
    away = struct.unpack("<I", lst[0])[0]
    while (row := values(at, 2))[0]:
        fns: list[bytes | int] = []
        while (v := values(row[0] + 4 * len(fns), 1)[0]) >> 1:
            fns.append(v >> 1 & 0xFFFF if v >> 31 else text(v >> 1))
            away = away - 1 - (v & 1) & 0xFFFFFFFF
            away = away >> 3 | (away & 7) << 29
            seen += 1
            if seen > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        dlls.append((row[0], text(thunks + row[1]), fns))
        at += 8
        if len(dlls) > 2048:
            raise Unreadable("the import list has no end")
    if places := _PLACES4.search(code):                         # addresses, with their high byte first and no base: a byte
        base = pe.OPTIONAL_HEADER.ImageBase                    # for each with the distance from the last (0: three more)
        p = first = struct.unpack("<I", places[1])[0]
        at = 0
        while v := values(p, 1)[0]:
            p, step = (p + 1, v & 0xFF) if v & 0xFF else (p + 4, v >> 8)
            at += step
            if at > len(m) - 4:
                raise Unreadable("a pointer outside the program")
            struct.pack_into("<I", m, at, int.from_bytes(m[at:at + 4], "big") + base & 0xFFFFFFFF)
        m[first:p] = bytes(p - first)
    entry = section + away + jump[0][0] & 0xFFFFFFFF
    if not any(s.VirtualAddress <= entry < s.VirtualAddress + s.Misc_VirtualSize for s in pe.sections) or not m[entry]:
        raise Unreadable("the original entry point is not in the program")
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": sum(n for _, n in done), "version": "version 2.4",
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}
