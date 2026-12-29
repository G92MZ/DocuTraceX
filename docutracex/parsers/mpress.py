"""32-bit programs packed with MPRESS 2.x (MATCODE), unpacked by reading: nothing is run or emulated.

The packer joins every section into one, compresses it with LZMA (or with LZMAT, its own LZ77, when that comes out
smaller) and turns the targets of calls and jumps into absolute addresses first, as they compress better so. A second
loader, compressed with the program, fills the import table from a list of its own and jumps to the original entry
point; both are read from that loader's instructions.

64-bit programs have another loader, and .NET ones are kept inside a launcher: neither is read here.
"""

from __future__ import annotations

import lzma
import re
import struct
from typing import Any

from .fsg import MAX_IMAGE, MAX_IMPORTS, Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# pushal · call $+5 · pop eax · add eax, <distance to the data> · … · the block is moved to the end of its place
_START = re.compile(rb"\x60\xe8\0{4}\x58\x05(.{4})\x8b\x30\x03\xf0\x2b\xc0\x8b\xfe\x66\xad\xc1\xe0\x0c\x8b\xc8\x50\xad\x2b\xc8\x03\xf1"
                    rb"\x8b\xc8\x57\x51\x49\x8a\x44\x39\x06\x88\x04\x31\x75\xf6(?:(\x2b\xc0\xac\x8b\xc8\x80\xe1\xf0)|\x8b\xd6\x8b\xcf\xe8)", re.S)
# the second loader: where its list of imports is, and its jump to the program
_LIST = re.compile(rb"\xe8\0{4}\x58\x05(.{4})\x8b\x30\x03\xf0\x01\x40\x06\x01\x40\x0c", re.S)
_JUMP = re.compile(rb"\xb0\xe9\xaa\xb8.{4}\xab\x61\xe9(.{4})", re.S)


def detect(pe: Any | None) -> str:
    """The evidence that this is MPRESS for 32-bit programs, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    m = _START.match(_entry(pe, 80))
    return f"the loader of MPRESS at the entry point ({'LZMA' if m[1] else 'LZMAT'})" if m else ""


def _lzma1(src: bytes, size: int, lc: int, lp: int, pb: int) -> bytearray:
    """Raw LZMA1 for the settings the standard library does not take (lc + lp over 4; MPRESS uses lc 5 for the larger
    programs). ``size`` is what is written at most; the block may also end by itself."""
    if len(src) < 5 or src[0] or lc > 8 or lp > 4 or pb > 4:
        raise Unreadable("the compressed block does not unpack")
    half, top = 1024, 1 << 24
    n, src = len(src), src + bytes(16)
    rng, code, pos = 0xFFFFFFFF, int.from_bytes(src[1:5], "big"), 5
    out = bytearray()
    literal = [half] * (0x300 << (lc + lp))
    is_match, is_long0 = [half] * 192, [half] * 192
    is_rep, is_g0, is_g1, is_g2 = ([half] * 12 for _ in range(4))
    slots = [[half] * 64 for _ in range(4)]
    special, align = [half] * 128, [half] * 16
    lengths = [([half] * 2, [[half] * 8 for _ in range(16)], [[half] * 8 for _ in range(16)], [half] * 256) for _ in range(2)]

    def bit(probs: list[int], i: int) -> int:
        nonlocal rng, code, pos
        p = probs[i]
        bound = (rng >> 11) * p
        if code < bound:
            rng = bound
            probs[i] = p + ((2048 - p) >> 5)
            b = 0
        else:
            rng -= bound
            code -= bound
            probs[i] = p - (p >> 5)
            b = 1
        if rng < top:
            rng <<= 8
            code = code << 8 | src[pos]
            pos += 1
        return b

    def tree(probs: list[int], bits: int) -> int:
        m = 1
        for _ in range(bits):
            m = m << 1 | bit(probs, m)
        return m - (1 << bits)

    def reverse(probs: list[int], base: int, bits: int) -> int:
        m, v = 1, 0
        for i in range(bits):
            b = bit(probs, base + m)
            m = m << 1 | b
            v |= b << i
        return v

    def length(which: int, ps: int) -> int:
        choice, low, mid, high = lengths[which]
        if not bit(choice, 0):
            return tree(low[ps], 3)
        if not bit(choice, 1):
            return 8 + tree(mid[ps], 3)
        return 16 + tree(high, 8)
    state = r0 = r1 = r2 = r3 = prev = 0
    lp_mask, pb_mask, shift = (1 << lp) - 1, (1 << pb) - 1, 8 - lc
    while (at := len(out)) < size:
        if pos > n + 8:
            raise Unreadable("the compressed block is cut short")
        ps = at & pb_mask
        if not bit(is_match, state * 16 + ps):
            base = 0x300 * (((at & lp_mask) << lc) + (prev >> shift))
            m = 1
            if state >= 7:                                      # after a match, the byte it would have gone on with helps
                like = out[-r0 - 1]
                while m < 0x100:
                    like <<= 1
                    lead = like & 0x100
                    b = bit(literal, base + 0x100 + lead + m)
                    m = m << 1 | b
                    if (lead >> 8) != b:
                        break
            while m < 0x100:                                    # (bit(), written out: most of the time goes here)
                p = literal[base + m]
                bound = (rng >> 11) * p
                if code < bound:
                    rng = bound
                    literal[base + m] = p + ((2048 - p) >> 5)
                    m <<= 1
                else:
                    rng -= bound
                    code -= bound
                    literal[base + m] = p - (p >> 5)
                    m = m << 1 | 1
                if rng < top:
                    rng <<= 8
                    code = code << 8 | src[pos]
                    pos += 1
            prev = m & 0xFF
            out.append(prev)
            state = 0 if state < 4 else state - 3 if state < 10 else state - 6
            continue
        if bit(is_rep, state):
            if not bit(is_g0, state):
                if not bit(is_long0, state * 16 + ps):
                    if r0 >= at:
                        raise Unreadable("the compressed block does not unpack")
                    prev = out[-r0 - 1]
                    out.append(prev)
                    state = 9 if state < 7 else 11
                    continue
            elif not bit(is_g1, state):
                r0, r1 = r1, r0
            elif not bit(is_g2, state):
                r0, r1, r2 = r2, r0, r1
            else:
                r0, r1, r2, r3 = r3, r0, r1, r2
            count = length(1, ps)
            state = 8 if state < 7 else 11
        else:
            r1, r2, r3 = r0, r1, r2
            count = length(0, ps)
            state = 7 if state < 7 else 10
            slot = tree(slots[min(count, 3)], 6)
            if slot < 4:
                r0 = slot
            else:
                bits = (slot >> 1) - 1
                r0 = (2 | slot & 1) << bits
                if slot < 14:
                    r0 += reverse(special, r0 - slot, bits)
                else:
                    v = 0
                    for _ in range(bits - 4):
                        rng >>= 1
                        v <<= 1
                        if code >= rng:
                            code -= rng
                            v |= 1
                        if rng < top:
                            rng <<= 8
                            code = code << 8 | src[pos]
                            pos += 1
                    r0 += (v << 4) + reverse(align, 0, 4)
                    if r0 == 0xFFFFFFFF:                        # its own end
                        break
        count += 2
        if r0 >= at:
            raise Unreadable("the compressed block does not unpack")
        off = r0 + 1
        out += out[at - off:at - off + count] if off >= count else (out[at - off:] * (count // off + 1))[:count]
        prev = out[-1]
    return out[:size]


def _lzmat(src: bytes, size: int) -> bytearray:
    """LZMAT: a byte of flags (from the top: 0 a literal, 1 a match) for eight items, read by half bytes."""
    n = len(src)
    s = src + bytes(8)
    out = bytearray(s[:1])
    i, half = 1, 0

    def word(at: int) -> int:                                   # what is at ``at``, or half a byte later
        return struct.unpack_from("<I", s, at)[0] >> (4 * half)
    while i < n - half:
        flags = word(i) & 0xFF
        i += 1
        for _ in range(8):
            if i >= n - half:
                break
            if not flags & 0x80:
                out.append(word(i) & 0xFF)
                i += 1
            else:
                v = word(i) & 0xFFFFF
                i += 1
                if len(out) < 0x881:
                    extra, off = (1, (v >> 1 & 0x7FF) + 0x81) if v & 1 else (0, (v >> 1 & 0x7F) + 1)
                else:
                    k, v = v & 3, v >> 2
                    extra, off = ((0, (v & 0x3F) + 1), (1, (v & 0x3FF) + 0x41), (2, (v & 0x3FFF) + 0x441), (3, (v & 0x3FFFF) + 0x4441))[k]
                i += extra >> 1                                 # in half bytes
                if extra & 1:
                    i += half
                    half ^= 1
                v = word(i) & 0xFFF
                i += half
                half ^= 1
                if v & 15 != 15:
                    length = (v & 15) + 3
                elif v != 0xFFF:
                    i += 1
                    length = (v >> 4) + 0x12
                else:
                    length = (word(i + 1) & 0xFFFF) + 0x111
                    i += 3
                    if length == 0x10110:                       # not a match: a run of data as it is
                        if half:
                            hi = (s[i - 4] & 0xFC) << 5
                            i, half = i + 1, 0
                        else:
                            hi = (struct.unpack_from("<H", s, i - 5)[0] & 0xFC0) << 1
                        count = 4 * (2 * ((flags & 0x7F) + hi) + 8)
                        out += s[i:i + count]
                        i += count
                        if len(out) > size:
                            raise Unreadable("the compressed block is larger than its place")
                        break
                at = len(out) - off
                if at < 0:
                    raise Unreadable("the compressed block does not unpack")
                if off >= length:
                    out += out[at:at + length]
                else:
                    out += (out[at:] * (length // off + 1))[:length]
                if len(out) > size:
                    raise Unreadable("the compressed block is larger than its place")
            flags = flags << 1 & 0xFF
    return out


def _relative(o: bytearray, end: int) -> None:
    """Targets of call / jmp, from an address to a distance again."""
    for i in _targets(o, end):
        v = struct.unpack_from("<i", o, i)[0]
        if 0 <= v < end:
            struct.pack_into("<i", o, i, v - i)
        elif v < 0 <= v + i:
            struct.pack_into("<i", o, i, v + end)


def _targets(o: bytearray, end: int) -> Any:
    at = 0
    while at < end:
        a, b = o.find(0xE8, at, end), o.find(0xE9, at, end)
        at = min(x for x in (a, b, end) if x >= 0)
        if at >= end or at + 5 > len(o):
            return
        yield at + 1
        at += 5


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    at = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    start = _START.match(_entry(pe, 80)) if pe.OPTIONAL_HEADER.Magic == 0x10B else None
    if not start:
        raise Unreadable("not the loader of MPRESS for 32-bit programs")
    m = _image(blob, pe)

    def value(rva: int, fmt: str = "<I") -> int:
        if not 0 <= rva <= len(m) - 4:
            raise Unreadable("a pointer outside the program")
        return struct.unpack_from(fmt, m, rva)[0]
    data = at + 6 + struct.unpack("<I", start[1])[0]
    src = (data + value(data)) & 0xFFFFFFFF
    size, packed = value(src, "<H") << 12, value(src + 2)
    if not (0x1000 < size <= min(len(m) - src, MAX_IMAGE) and 16 < packed <= size):
        raise Unreadable("the size of the compressed block is not usable")
    block = bytes(m[src + 6:src + 6 + packed])
    if start[2]:
        method = "LZMA"
        pb, lp, lc = block[0] >> 4, block[0] & 15, block[1]
        if lc + lp > 4:
            out = _lzma1(block[2:], size, lc, lp, pb)
        else:
            try:
                dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                    {"id": lzma.FILTER_LZMA1, "pb": pb, "lp": lp, "lc": lc, "dict_size": max(size, 4096)}])
                out = bytearray(dec.decompress(block[2:], size))
            except (lzma.LZMAError, ValueError) as exc:
                raise Unreadable(f"the compressed block does not unpack: {exc}") from exc
    else:
        method, out = "LZMAT", _lzmat(block, size)
    if len(out) < size // 2:
        raise Unreadable("the compressed block is cut short")
    out += bytes(size - len(out))
    _relative(out, size - 0x1000)
    m[src:src + size] = out

    # the second loader: the first one ends with a jump to the instruction before its data, and that one jumps there
    second = (data + value(data - 4)) & 0xFFFFFFFF
    code = bytes(m[second:second + 0x200])
    lst, jump = _LIST.search(code), _JUMP.search(code)
    if value(data - 5) & 0xFF != 0xE9 or not lst or not jump:
        raise Unreadable("the loader inside is not the known one")
    entry = (second + jump.end() + struct.unpack("<i", jump[1])[0]) & 0xFFFFFFFF
    if not src <= entry < src + size:
        raise Unreadable("the original entry point is not in what was unpacked")

    # the list of imports: distance to the slots (from the end of the last ones), name of the DLL and its functions, a
    # name or, after a byte up to 20h, an ordinal; 0 ends a DLL and FFFFFFFF the list
    ref = second + lst.start() + 5 + struct.unpack("<I", lst[1])[0]
    p = (ref + value(ref)) & 0xFFFFFFFF
    slot, first, total = p, p, 0

    def text(at: int) -> tuple[bytes, int]:
        end = m.find(b"\0", at, at + 1024)
        t = bytes(m[at:end]) if end > at else b""
        if not t or not all(0x20 < c < 0x7F for c in t):
            raise Unreadable("a name of the import list is not text")
        return t, end + 1
    dlls: list[tuple[int, bytes, list[bytes | int]]] = []
    while (step := value(p)) != 0xFFFFFFFF:
        slot = (slot + step) & 0xFFFFFFFF
        dll, p = text(p + 4)
        fns: list[bytes | int] = []
        while mark := value(p) & 0xFF:
            if mark <= 0x20:
                fns.append(value(p + 1) & 0xFFFF)
                p += 3
            else:
                name, p = text(p)
                fns.append(name)
            total += 1
            if total > MAX_IMPORTS:
                raise Unreadable("the import list has no end")
        p += 1
        if slot + 4 * len(fns) + 4 > len(m):
            raise Unreadable("a pointer outside the program")
        dlls.append((slot, dll, fns))
        slot += 4 * len(fns)
        if len(dlls) > 2048:
            raise Unreadable("the import list has no end")
    m[first:p + 4] = bytes(p + 4 - first)                      # (its list and loader are not the program's)
    m[second:second + jump.end()] = bytes(jump.end())
    return {"data": _rebuild(pe, m, entry, dlls), "entry": entry, "size": size, "version": method,
            "imports": [{"dll": d.decode(), "name": f"ordinal {f}" if isinstance(f, int) else f.decode()} for _, d, fs in dlls for f in fs]}
