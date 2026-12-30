"""32-bit programs packed with Eronana Packer (an open-source packer), unpacked by reading: nothing is run or emulated.

Its loader is compiled C with its data at the start of its section: the sections of the program one after another, packed with LZ77
(a 16-bit value for each byte or distance, and the lengths apart) and one canonical Huffman code for all. The import table is the
program's, as it was.
"""

from __future__ import annotations

import re
import struct
from typing import Any

from .aspack import own_imports
from .fsg import MAX_IMAGE, Unreadable, _entry, _image, _rebuild

__all__ = ["Unreadable", "detect", "unpack"]

# pushal · push its data · call the loader · mov [ebp-4], eax · popal · jmp [ebp-4]
_START = re.compile(rb"\x60\x68(....)\xe8\x17\xfc\xff\xff\x89\x45\xfc\x61\xff\x65\xfc", re.S)
_FAST = 12                                                     # bits looked up at once


def detect(pe: Any | None) -> str:
    """The evidence that this is Eronana Packer, or nothing."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return ""
    return "the loader of Eronana Packer at the entry point" if _START.match(_entry(pe, 0x20)) else ""


class _Bits:
    """The symbols of a canonical Huffman code, given as (bits, how many symbols) with the shortest first."""

    def __init__(self, data: bytes, symbols: tuple[int, ...], lengths: list[tuple[int, int]]) -> None:
        self.data, self.at = data, 0
        self.codes: dict[tuple[int, int], int] = {}
        self.fast: list[tuple[int, int] | None] = [None] * (1 << _FAST)
        code = before = n = 0
        for bits, count in lengths:
            if not before < bits <= 48 and not (bits == 0 and count == 0):
                raise Unreadable("the Huffman code is not a real one")
            code <<= bits - before
            before = bits
            for _ in range(count):
                if n >= len(symbols) or code >> bits:
                    raise Unreadable("the Huffman code is not a real one")
                self.codes[bits, code] = symbols[n]
                if bits <= _FAST:
                    first = code << (_FAST - bits)
                    self.fast[first:first + (1 << (_FAST - bits))] = [(symbols[n], bits)] * (1 << (_FAST - bits))
                code, n = code + 1, n + 1
        self.longest = before

    def read(self, count: int) -> list[int]:
        out: list[int] = []
        data, at, fast, end = self.data, self.at, self.fast, 8 * len(self.data)
        for _ in range(count):
            window = int.from_bytes(data[at >> 3:(at >> 3) + 3].ljust(3, b"\0"), "big") >> (24 - _FAST - (at & 7)) & ((1 << _FAST) - 1)
            if hit := fast[window]:
                out.append(hit[0])
                at += hit[1]
            else:
                wide = int.from_bytes(data[at >> 3:(at >> 3) + 8].ljust(8, b"\0"), "big") & ((1 << (64 - (at & 7))) - 1)
                for bits in range(_FAST + 1, self.longest + 1):
                    symbol = self.codes.get((bits, wide >> (64 - (at & 7) - bits)))
                    if symbol is not None:
                        out.append(symbol)
                        at += bits
                        break
                else:
                    raise Unreadable("the packed data have a code that is not in the list")
            if at > end:
                raise Unreadable("the packed data are cut short")
        self.at = at
        return out


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """{data, entry, size, version, imports [{dll, name}]}, as parsers/fsg.py."""
    start = _START.match(_entry(pe, 0x20)) if detect(pe) else None
    if not start:
        raise Unreadable("not the loader of Eronana Packer")
    base = pe.OPTIONAL_HEADER.ImageBase
    m = _image(blob, pe)
    p = struct.unpack("<I", start[1])[0] - base
    if not 0x1000 <= p < pe.OPTIONAL_HEADER.AddressOfEntryPoint or p + 0x2C > len(m):
        raise Unreadable("the data of the loader are not where they should be")
    own, entry, count, table, _nodes, size = struct.unpack_from("<6I", m, p)
    if own != base or not 0 < count <= 96 or not 0 < size <= MAX_IMAGE or not 0x1000 <= entry < p:
        raise Unreadable("the data of the loader are not the known ones")
    at = p + 0x2C + 8 * count
    if at + 12 > len(m):
        raise Unreadable("the data of the loader are cut short")
    sections = [struct.unpack_from("<2I", m, p + 0x2C + 8 * i) for i in range(count)]
    n_symbols, n_lengths, values, copies = struct.unpack_from("<HHII", m, at)
    bits_at = at + 12 + 2 * n_symbols + 4 * n_lengths
    if bits_at > len(m) or not 0 < values <= size or copies > values:
        raise Unreadable("the data of the loader are not the known ones")
    symbols = struct.unpack_from(f"<{n_symbols}H", m, at + 12)
    lengths = [struct.unpack_from("<2H", m, at + 12 + 2 * n_symbols + 4 * i) for i in range(n_lengths)]
    code = _Bits(bytes(m[bits_at:]), symbols, lengths)
    stream, sizes = code.read(values), iter(code.read(copies))
    out = bytearray()
    for v in stream:
        if v < 0x100:
            out.append(v)
            continue
        back, n = v - 0x100, (next(sizes, 0) & 0xFF) + 3
        if not 0 < back <= len(out) or len(out) + n > size:
            raise Unreadable("the packed data copy from before their start or do not fit")
        if back >= n:
            out += out[-back:len(out) - back + n]
        else:
            out += (out[-back:] * (n // back + 1))[:n]
    if len(out) != size:
        raise Unreadable("the packed data are not of the size they say")
    done = 0
    for place, length in sections:
        if not 0x1000 <= place <= p or length > p - place or done + length > size:
            raise Unreadable("a section is outside the program")
        m[place:place + length] = out[done:done + length]
        done += length
    imports, length = own_imports(m, table)
    m[p:] = bytes(len(m) - p)
    return {"data": _rebuild(pe, m, entry, [], (table, length)), "entry": entry, "size": size, "version": "", "imports": imports}
