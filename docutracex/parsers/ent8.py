"""Programs protected with ent8 (github.com/x86byte/ent8), opened without running or emulating anything.

ent8 keeps the program inside itself: the code section encrypted, the functions it rewrote in a section of their own
(packed on x64, each one encrypted by itself on x86), the strings encrypted one by one and the sensitive imports
replaced with harmless names. Its loader puts everything back at start-up with constants that are written in the file
and keys it derives from the file. Here the same is done by reading: the constants are taken from the loader's
instructions and the keys are worked out from values that are known beforehand (where the code section is, how long it
is, that an import slot is inside the import table…). A key is only believed when everything it opens makes sense, so a
wrong one gives nothing instead of noise.

What stays closed: the functions that ent8 turned into bytecode of its own virtual machine. The program that comes out
is for reading (strings, imports, code); it does not run.

Everything here is written from the format, not taken from ent8 (which is AGPL).
"""

from __future__ import annotations

import re
import struct
from collections import Counter
from functools import lru_cache
from pathlib import Path
from typing import Any

M = 0xFFFFFFFF
MAX_FILE = 128 * 1024 * 1024
MAX_CODE = 128 * 1024 * 1024          # unpacked code
MAX_ENTRIES = 65536                   # of any of its tables
MAX_STRING = 1 << 20
MARK = b"ent8 removed by DocuTraceX (to be read, not run)"
_I = rb"(.{4})"


class Unreadable(ValueError):
    """The file is not laid out as expected: nothing is recovered from it."""


def _rol(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & M


def _ror(x: int, r: int) -> int:
    return ((x >> r) | (x << (32 - r))) & M


def _u(b: bytes) -> int:
    return int.from_bytes(b, "little")


def _odd_inverse(v: int) -> int:
    if not v & 1:
        raise Unreadable("an even multiplier")
    return pow(v, -1, 1 << 32)


class _Image:
    """The file (ent8 writes it as it is in memory: offsets and addresses are the same) and what is needed from it."""

    def __init__(self, blob: bytes, pe: Any) -> None:
        if len(blob) > MAX_FILE:
            raise Unreadable("the file is too large")
        secs = list(pe.sections)
        if len(secs) < 5 or any(s.PointerToRawData != s.VirtualAddress for s in secs if s.SizeOfRawData):
            raise Unreadable("the file is not laid out as in memory")
        self.d = bytearray(blob)
        self.pe, self.secs = pe, secs
        self.keys, self.loader, self.code = secs[-3:]
        self.x64 = pe.OPTIONAL_HEADER.Magic == 0x20B
        self.word = 8 if self.x64 else 4
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.text = next((s for s in secs[:-3] if s.Characteristics & 0x20000000), None)
        if self.text is None:
            raise Unreadable("no code section")
        lv = self.loader.VirtualAddress
        self.ld = bytes(self.d[lv:lv + self.loader.SizeOfRawData])
        self.iat = self._dir(12)
        self.data_end = self.keys.VirtualAddress          # the program's own sections end where ent8's begin

    def _dir(self, i: int) -> tuple[int, int]:
        t = self.pe.OPTIONAL_HEADER.DATA_DIRECTORY
        return (t[i].VirtualAddress, t[i].VirtualAddress + t[i].Size) if len(t) > i else (0, 0)

    def words(self, rva: int, n: int) -> tuple[int, ...]:
        if rva < 0 or rva + 4 * n > len(self.d):
            raise Unreadable("a table outside the file")
        return struct.unpack_from(f"<{n}I", self.d, rva)

    def own(self, rva: int, size: int) -> bool:
        """Inside one of the program's own sections, away from the headers."""
        return any(s.VirtualAddress <= rva and rva + size <= s.VirtualAddress + s.SizeOfRawData for s in self.secs[:-3])


# ------------------------------------------------------------------ x64: the record of the packer and its streams

def _keystream(seed: int, mul: int, add: int, rot: int, n: int) -> tuple[bytes, int]:
    """``n`` bytes, four at a time (one step of the generator each), and the state it ends in."""
    out, s, back = [], seed, 32 - rot
    for _ in range((n + 3) // 4):
        s = s * mul + add & M
        s = (s << rot | s >> back) & M
        out.append(s)
    return struct.pack(f"<{len(out)}I", *out)[:n], s


def _xor(a: bytes | bytearray, b: bytes) -> bytes:
    return (int.from_bytes(a, "little") ^ int.from_bytes(b, "little")).to_bytes(len(a), "little") if a else b""


def _generators(s0: int, s1: int, s2: int, work: list[int]) -> Any:
    """(mul, add, rot) of every generator that goes s0 → s1 → s2 with ent8's fixed bits. ``work``: how many may still
    be tried in the whole file (few in a real one; a file made on purpose could ask for billions)."""
    d = (s1 - s0) & M
    if not d:
        return
    k = (d & -d).bit_length() - 1
    if k > 20:
        return
    mod = 1 << (32 - k)
    inv = pow(d >> k, -1, mod)
    for rot in range(1, 32):
        r1 = _ror(s1, rot)
        e = (_ror(s2, rot) - r1) & M
        if e & ((1 << k) - 1):
            continue
        m0 = (e >> k) * inv % mod
        work[0] -= 1 << k
        if work[0] < 0:
            raise Unreadable("the packer's record was not found")
        for j in range(1 << k):
            mul = m0 + j * mod
            if mul & 0x01000001 == 0x01000001 and (add := (r1 - s0 * mul) & M) & 1:
                yield mul, add, rot


def _pack_record(im: _Image) -> tuple[int, tuple[int, int, int], int, list[int]]:
    """The packer's record, hidden inside the loader: 32 words XORed with a generator whose numbers are nowhere in clear.
    Three words in a row are known (address, length and size in memory of the code section; all zero if it was left as it
    was): they give the generator, and the packed section's length, eight words before, says whether it is the one.
    → (offset, generator, seed, words)."""
    def page(v: int) -> int:
        return (v + 4095) & ~4095
    t = im.text
    sure = (t.VirtualAddress, t.SizeOfRawData, page(max(t.Misc_VirtualSize, t.SizeOfRawData)))
    raw = im.code.SizeOfRawData
    offsets = list(range(0, len(im.ld) - 128, 4096))
    offsets += [o for o in range(0, min(len(im.ld), 1 << 20) - 128, 16) if o % 4096]
    work = [1 << 22]
    for o in offsets:
        w = struct.unpack_from("<32I", im.ld, o)
        for known in (sure, (0, 0, 0)):
            s = [w[10 + i] ^ known[i] for i in range(3)]
            for mul, add, rot in _generators(*s, work):
                inv = pow(mul, -1, 1 << 32)
                st = [0] * 32
                st[10] = s[0]
                for i in range(9, -1, -1):
                    st[i] = (_ror(st[i + 1], rot) - add) * inv & M
                if w[2] ^ st[2] != raw:
                    continue
                for i in range(11, 32):
                    st[i] = _rol(st[i - 1] * mul + add & M, rot)
                rec = [w[i] ^ (0 if i == 9 else st[i]) for i in range(32)]
                if rec[4] <= 1 and 0 < rec[1] <= raw and rec[1] <= rec[0] + 16 + rec[0] // 200 and rec[0] <= MAX_CODE and rec[17] <= 480:
                    return o, (mul, add, rot), (_ror(st[0], rot) - add) * inv & M, rec
    raise Unreadable("the packer's record was not found")


def lz4_block(b: bytes, size: int) -> bytes:
    """An LZ4 block that must give exactly ``size`` bytes."""
    o, i, n = bytearray(), 0, len(b)
    try:
        while i < n:
            t = b[i]
            i += 1
            lit = t >> 4
            if lit == 15:
                while True:
                    c = b[i]
                    i += 1
                    lit += c
                    if c != 255:
                        break
            if i + lit > n or len(o) + lit > size:
                raise Unreadable("LZ4: a literal past the end")
            o += b[i:i + lit]
            i += lit
            if i >= n:
                break
            back = b[i] | b[i + 1] << 8
            i += 2
            ln = t & 15
            if ln == 15:
                while True:
                    c = b[i]
                    i += 1
                    ln += c
                    if c != 255:
                        break
            ln += 4
            if not 0 < back <= len(o) or len(o) + ln > size:
                raise Unreadable("LZ4: a copy from outside")
            at = len(o) - back
            if back >= ln:
                o += o[at:at + ln]
            else:
                o += (bytes(o[at:]) * (ln // back + 1))[:ln]
    except IndexError:
        raise Unreadable("LZ4: cut short") from None
    if len(o) != size:
        raise Unreadable("LZ4: another length")
    return bytes(o)


def _open_x64(im: _Image) -> None:
    """Code section, its packed companion and the encrypted spans of .rdata, all in ``im.d``."""
    at, gen, seed, rec = _pack_record(im)
    d, code = im.d, im.code.VirtualAddress
    size, blob_len, _, vsize, mode, pack_salt = rec[:6]
    text, tlen, _, text_salt = rec[10:14]
    tm, ta, tr = rec[14:17]
    blob = bytes(d[code:code + blob_len])

    def packed(key: int) -> bytes:
        x = _xor(blob, _keystream(key ^ pack_salt, *rec[6:9], blob_len)[0])
        if mode == 1:
            return lz4_block(x, size)
        if blob_len != size:
            raise Unreadable("another length")
        return x
    if not tlen or tlen % 4 or text + tlen > len(d) or not 0 < tr < 32:
        raise Unreadable("the code section is not encrypted: there is nothing known to work the key out from")
    # the last word of a code section is the linker's padding, so the state of the stream there is known; walked back
    # to its beginning it is the key
    last, inv, key, plain = _u(d[text + tlen - 4:text + tlen]), _odd_inverse(tm), None, b""
    for pad in (0, 0xCCCCCCCC, 0x90909090):
        s, back = last ^ pad, 32 - tr
        for _ in range(tlen // 4):
            s = ((s >> tr | s << back) - ta) * inv & M
        try:
            plain, key = packed(s ^ text_salt), s ^ text_salt
            break
        except Unreadable:
            continue
    if key is None:
        raise Unreadable("the key does not come out of the end of the code section")
    d[text:text + tlen] = _xor(d[text:text + tlen], _keystream(key ^ text_salt, tm, ta, tr, tlen)[0])
    spans = im.words(im.loader.VirtualAddress + at + 256, 2 * rec[17])
    spans = struct.unpack(f"<{len(spans)}I", _xor(struct.pack(f"<{len(spans)}I", *spans), _keystream(seed ^ 0x5A3D1C9B, *gen, 4 * len(spans))[0]))
    s = key ^ rec[18]
    for rva, n in zip(spans[::2], spans[1::2], strict=True):
        if not im.own(rva, n):
            raise Unreadable("an encrypted span outside the program")
        ks, s = _keystream(s, *rec[19:22], n)
        d[rva:rva + n] = _xor(d[rva:rva + n], ks)
    d[code:] = plain.ljust(min(max(vsize, size), size + 0x10000), b"\0")


# --------------------------------------------------------------------------------- strings: five ciphers, one each

def _find(rx: bytes, b: bytes) -> list[int] | None:
    m = re.search(rx, b, re.S)
    return [_u(g) for g in m.groups() if g is not None] if m else None


# (a multiplier under 128 has a shorter instruction, 6B with one byte; a rotation of 1 too, D1 without it)
_CIPHERS = {
    True: ((("m0", "rot", "mul"), rb"\x41\x69\xc0" + _I + rb"\x01\xd8\x44\x31\xc8\xc1\xc0(.)\x69\xc0" + _I),
           (("m1", "m2", "m3"), rb"\x41\x69\xc0" + _I + rb"\x31\xd8\x41\x69\xc8" + _I + rb"\x44\x01\xc9\x41\xbc" + _I),
           (("m4", "m5", "inv"), rb"\x41\x69\xc0" + _I + rb"\x01\xd8\x89\xc1\xc1\xe9\x10\x31\xc1\x41\x69\xc0" + _I
            + rb"\x44\x31\xc8.{10,16}?(?:\x69\xc0" + _I + rb"|\x6b\xc0(.))"),
           (("m6",), rb"\x44\x01\xc0\x05" + _I + rb"\xc1\xc0\x07"),
           (("f0", "f1"), rb"\x41\x89\xdc\x41\x81\xf4" + _I + rb"\x45\x89\xcd\x41\x81\xc5" + _I),
           (("m7",), rb"\x44\x89\xf8\xc1\xc0\x07\x69\xc0" + _I + rb"\x44\x01\xf8")),
    False: ((("m0", "rot", "mul"), rb"\x69\xc3" + _I + rb"\x03\x44\x24\x04\x33\x44\x24\x08\xc1\xc0(.)\x69\xc0" + _I),
            (("m1", "m2", "m3"), rb"\x69\xc3" + _I + rb"\x33\x44\x24\x04\x69\xcb" + _I + rb"\x03\x4c\x24\x08\x53\x57\xbd" + _I),
            (("m4", "m5", "inv"), rb"\x69\xc3" + _I + rb"\x03\x44\x24\x04\x89\xc1\xc1\xe9\x10\x31\xc1\x69\xc3" + _I
             + rb"\x33\x44\x24\x08.{10,16}?(?:\x69\xc0" + _I + rb"|\x6b\xc0(.))"),
            (("m6",), rb"\x89\xe8\x01\xd8\x05" + _I + rb"\xc1\xc0\x07"),
            (("f0", "f1"), rb"\x81\xf5" + _I + rb"\x8b\x74\x24\x08\x81\xc6" + _I),
            (("m7",), rb"\x89\xe8\xc1\xc0\x07\x69\xc0" + _I + rb"\x01\xe8")),
}


def _ciphers(b: bytes, x64: bool) -> dict[str, int] | None:
    """The constants of the five ciphers, from the instructions of the routine that undoes them."""
    out: dict[str, int] = {}
    for names, rx in _CIPHERS[x64]:
        got = _find(rx, b)
        if got is None:
            return None
        out.update(zip(names, got, strict=True))
    return out if 0 < out["rot"] < 32 else None


def decrypt_string(c: dict[str, int], src: bytes, mode: int, k0: int, k1: int) -> bytes:
    o = bytearray()
    if mode == 0:                                         # a hash of the position
        for j, x in enumerate(src):
            s = _rol((k0 + j * c["m0"] & M) ^ k1, c["rot"]) * c["mul"] & M
            s ^= s >> 16
            o.append(x ^ (s ^ s >> 8) & 255)
    elif mode == 1:                                       # three rounds of XTEA over the position
        for j, x in enumerate(src):
            a, b, t = k0 ^ (j * c["m1"] & M), k1 + j * c["m2"] & M, c["m3"]
            for _ in range(3):
                a = a + (((b << 4 & M ^ b >> 5) + b & M) ^ (t + k0 & M)) & M
                t = t + c["m3"] & M
                b = b + (((a << 4 & M ^ a >> 5) + a & M) ^ (t + k1 & M)) & M
            o.append(x ^ (a ^ b ^ a >> 16) & 255)
    elif mode == 2:                                       # affine: multiply, add, XOR
        for j, x in enumerate(src):
            a, b = k0 + j * c["m4"] & M, k1 ^ (j * c["m5"] & M)
            o.append((x * c["inv"] - (a ^ a >> 16) & 255) ^ (b ^ b >> 13) & 255)
    elif mode == 3:                                       # fed with what it has read
        s = k0 ^ _rol(k1, 13)
        for j, x in enumerate(src):
            m = _rol(s + c["m6"] + j & M, 7) * c["m2"] & M
            o.append((x ^ s >> 8 & 255) - (m ^ m >> 16) & 255)
            s = _rol(s ^ x, 5) + k1 & M
    else:                                                 # four Feistel rounds, also fed
        a, b = k0 ^ c["f0"], k1 + c["f1"] & M
        for j, x in enumerate(src):
            p, q = a + j * c["m0"] & M, b ^ (j * c["m1"] & M)
            for _ in range(4):
                p, q = q, p ^ (_rol(q, 7) * c["m7"] + q & M)
            o.append((x * c["inv"] & 255) ^ (p ^ p >> 16 ^ q >> 8) & 255)
            a = _rol(a, 9) + x & M
            b = _ror(b, 7) ^ (a * c["m4"] & M)
    return bytes(o)


def _is_string(im: _Image, rva: int, lm: int, k0: int, k1: int) -> bool:
    n = lm & 0xFFFFFF
    return lm >> 24 < 5 and 0 < n <= MAX_STRING and k0 & 0x01010101 == 0x01010101 and k1 & 0x02040811 == 0x02040811 and im.own(rva, n)


def _put_strings(im: _Image, c: dict[str, int], entries: list[tuple[int, ...]], done: dict[int, bytes]) -> None:
    for rva, lm, k0, k1 in entries:
        n = lm & 0xFFFFFF
        if rva in done or not _is_string(im, rva, lm, k0, k1):
            continue
        im.d[rva:rva + n] = done[rva] = decrypt_string(c, bytes(im.d[rva:rva + n]), lm >> 24, k0, k1)


# ------------------------------------------------------------------------------------- the tables of the loader

class _Table:
    """A table of strings (4 words each) or hidden imports (2 words) with the mask of each row: h(key, number of row)."""

    def __init__(self, rva: int, count: int, width: int, mode: int, nums: list[int], unmul: int = 1) -> None:
        self.rva, self.count, self.width, self.mode, self.n, self.unmul = rva, count, width, mode, nums, unmul

    def mask(self, i: int, key: int) -> int:
        n = self.n
        if self.mode == 0:
            return _rol(key ^ (i * n[0] & M), n[1]) * n[2] & M
        if self.mode == 1:
            h = key + i * n[0] & M
            h = (h ^ h >> 16) * n[1] & M
            h = (h ^ h >> 13) * n[2] & M
            return h ^ h >> 16
        if self.mode == 2:
            h = (_ror((key ^ (i * n[0] & M)) + n[1] & M, 11) ^ n[2]) * n[3] & M
            return h ^ h >> 15
        return key ^ (i * n[0] & M)                       # x86

    def key(self, mask0: int) -> int:
        """The key whose first row has this mask."""
        n, h = self.n, mask0
        if self.mode == 0:
            return _ror(h * _odd_inverse(n[2]) & M, n[1])
        if self.mode == 1:
            h = (h ^ h >> 16) * _odd_inverse(n[2]) & M
            h = (h ^ h >> 13 ^ h >> 26) * _odd_inverse(n[1]) & M
            return h ^ h >> 16
        if self.mode == 2:
            h = (h ^ h >> 15 ^ h >> 30) * _odd_inverse(n[3]) & M
            return _rol(h ^ n[2], 11) - n[1] & M
        return h

    def rows(self, im: _Image) -> list[tuple[int, ...]]:
        w = im.words(self.rva, self.count * self.width)
        if self.unmul != 1:
            w = tuple(x * self.unmul & M for x in w)
        return [w[i:i + self.width] for i in range(0, len(w), self.width)]

    def keys(self, im: _Image, rows: list[tuple[int, ...]]) -> list[int]:
        """Every key that makes sense of all the rows. The first one gives the candidates: a hidden import is a slot of
        the import table; a string is some length long and is encrypted with the first cipher."""
        lo, hi = im.iat
        if self.width == 2:
            first = (rows[0][0] ^ s for s in range(lo, hi, im.word))
        else:
            first = (rows[0][1] ^ n for n in range(1, 1 << 16))

        def fits(i: int, m: int) -> bool:
            r = rows[i]
            if self.width == 2:
                return lo <= r[0] ^ m < hi and not (r[0] ^ m ^ lo) % im.word
            return (r[1] ^ m) >> 24 == i % 5 and _is_string(im, *(x ^ m for x in r))
        return [k for k in {self.key(m) for m in first} if all(fits(i, self.mask(i, k)) for i in range(len(rows)))]

    def open(self, rows: list[tuple[int, ...]], key: int) -> list[tuple[int, ...]]:
        return [tuple(x ^ m for x in r) for i, r in enumerate(rows) for m in (self.mask(i, key),)]


def _count(b: bytes, rx: bytes) -> int:
    m = re.search(rx, b, re.S)
    n = next((_u(g) for g in m.groups() if g is not None), 0) if m else 0
    return n if 0 < n <= MAX_ENTRIES else 0


def _tables_x64(b: bytes) -> list[_Table]:
    out = []
    shapes = ((0, _I + rb"\x31\xe8\xc1\xc0(.)\x69\xc0" + _I),
              (1, _I + rb"\x01\xe8\x89\xc1\xc1\xe9\x10\x31\xc8\x69\xc0" + _I + rb"\x89\xc1\xc1\xe9\x0d\x31\xc8\x69\xc0" + _I),
              (2, _I + rb"\x31\xe8\x05" + _I + rb"\xc1\xc8\x0b\x35" + _I + rb"\x69\xc0" + _I))
    for width, start, step in ((2, rb"\x31\xdb\x69\xc3", rb"\x48\x83\xc6\x08\xff\xc3(?:\x83\xfb(.)|\x81\xfb(.{4}))"),
                               (4, rb"\x45\x31\xd2\x41\x69\xc2", rb"\x48\x83\xc6\x10\x41\xff\xc2\x41(?:\x83\xfa(.)|\x81\xfa(.{4}))")):
        for mode, rx in shapes:
            m = re.search(rb"\x49\x8d\xb3" + _I + start + rx, b, re.S)
            if not m:
                continue
            rva, *nums = (_u(g) for g in m.groups())
            rest = b[m.end():m.end() + 4096]
            un = _find(rb"\x8b\x3e\x69\xff" + _I, rest[:64]) if mode == 2 else [1]
            n = _count(rest, step)
            if n and un and (mode or 0 < nums[1] < 32):
                out.append(_Table(rva, n, width, mode, nums, un[0]))
    return out


# --------------------------------------------------------------------------------------------- hidden imports

@lru_cache(maxsize=1)
def _names() -> tuple[bytes, ...]:
    return tuple((Path(__file__).with_name("winapi_names.txt")).read_bytes().split())


def _import_names(im: _Image, hashes: set[int]) -> dict[int, str]:
    """The loader finds each hidden function by a hash of its name (XOR, multiply, rotate per letter) with its own
    three numbers. The multiplier and the rotation are used all over the loader; the start value is one of the constants
    it loads, the one with which the hashes turn out to be names of Windows functions."""
    b = im.ld
    pairs = Counter((_u(m[1]), m[2][0] if m[2] else 1)
                    for m in re.finditer(rb"\x69[\xc0-\xff]" + _I + rb"[\x40-\x4f]?(?:\xc1[\xc0-\xc7](.)|\xd1[\xc0-\xc7])", b, re.S))
    starts = dict.fromkeys(_u(m[1]) for m in re.finditer(rb"(?=[\xb8-\xbf]" + _I + rb")", b, re.S))
    for m in re.finditer(rb"[\xb8-\xbf]" + _I + rb"[\x40-\x4f]?(?:\x35|\x81[\xf0-\xf7])" + _I, b, re.S):
        starts[_u(m[1]) ^ _u(m[2])] = None                # written in two halves
    common = (b"GetProcAddress", b"GetModuleHandleW", b"GetCurrentProcess", b"GetCurrentThreadId", b"CloseHandle", b"WriteFile",
              b"IsDebuggerPresent", b"UnhandledExceptionFilter", b"GetSystemTimeAsFileTime", b"VirtualProtect", b"LoadLibraryA",
              b"CreateFileW", b"ExitProcess", b"Sleep", b"CreateProcessW", b"VirtualAlloc")

    def h(name: bytes, s: int, mul: int, rot: int) -> int:
        for ch in name:
            s = (s ^ ch) * mul & M
            s = (s << rot | s >> 32 - rot) & M
        return s
    best: dict[int, str] = {}
    for (mul, rot), _n in pairs.most_common(3):
        if not 0 < rot < 32:
            continue
        for s in list(starts)[:20000]:
            if any(h(n, s, mul, rot) in hashes for n in common):
                got: dict[int, str] = {}
                for n in _names():
                    if (v := h(n, s, mul, rot)) in hashes:
                        got.setdefault(v, n.decode())
                if len(got) > len(best):
                    best = got
        if len(best) * 2 > len(hashes):
            break
    # by chance one of 65,000 start values hits a name in a table of 256 hashes: two hits are asked for, unless there is only one
    return best if len(best) >= min(2, len(hashes)) else {}


def _put_imports(im: _Image, slots: dict[int, str]) -> list[dict[str, str]]:
    """The real names back in the import table, over the harmless ones ent8 left. They are written at the end of the last
    section, with room for any length."""
    d, w, out, extra = im.d, im.word, [], bytearray()
    at, end = im._dir(1)
    room = len(d)
    while at and at + 20 <= min(end or at + 20 * 4096, room):
        oft, _t, _f, name, ft = struct.unpack_from("<5I", d, at)
        at += 20
        if not (name or ft):
            break
        if not 0 < name < room:
            continue
        dll = bytes(d[name:name + 64]).split(b"\0")[0].decode("latin-1")
        for i in range(8192):
            th = (oft or ft) + i * w
            if th + w > room or ft + (i + 1) * w > room or not _u(d[th:th + w]):
                break
            if (fn := slots.get(ft + i * w)) is None:
                continue
            row = (room + len(extra)).to_bytes(w, "little")
            extra += b"\0\0" + fn.encode() + b"\0" + b"\0" * (len(fn) + 1 & 1)
            d[th:th + w] = d[ft + i * w:ft + (i + 1) * w] = row
            out.append({"dll": dll, "name": fn})
    d += extra
    return out


# ----------------------------------------------------------------------------------- tables of functions (jumps)

_JUMP_TAIL = (rb"\x89\xc1\xc1\xe9\x10\x31\xc8\x69\xc0" + _I + rb"\xc1\xc0(.)\x89\xc1\xc1\xe9\x0d\x31\xc8\x69\xc0" + _I + rb"\x33\x06")


def _jumps(im: _Image, rva: int, n: int, key: int, nums: list[int]) -> list[int]:
    """Where each rewritten function went ([] when the key does not fit)."""
    mul, add, m1, rot, m2 = nums
    if not 0 < rot < 32:
        return []
    w, step, out = im.words(rva, n * im.word // 4), im.word // 4, []
    lo, hi = im.loader.VirtualAddress, len(im.d)
    for i in range(n):
        h = (key ^ (i * mul & M)) + add & M
        h = _rol((h ^ h >> 16) * m1 & M, rot)
        h = (h ^ h >> 13) * m2 & M ^ w[i * step]
        if not lo <= h < hi:
            return []
        out.append(h)
    return out


def _put_jumps(im: _Image, rva: int, dsts: list[int]) -> None:
    for i, x in enumerate(dsts):
        im.d[rva + i * im.word:rva + (i + 1) * im.word] = (im.base + x).to_bytes(im.word, "little")


# ------------------------------------------------------------------------------------------------- the two versions

def _lazy_x64(im: _Image, c: dict[str, int], code: bytes, done: dict[int, bytes]) -> None:
    """Strings that are only opened when used: a record of 6 words each, masked with its own address."""
    got = _find(rb"\x44\x89\xf8\x44\x29\xd8\x69\xc0" + _I + rb"\x35" + _I, code)
    if not got:
        return
    mul, key = got
    kv, n = im.keys.VirtualAddress, im.keys.SizeOfRawData
    w = im.words(kv, n // 4)
    rows = []
    for i in range(144, len(w) - 5):                      # (after the header and its tables)
        if w[i + 5] or w[i + 4] >= n:
            continue
        m = (kv + 4 * i) * mul & M ^ key
        if _is_string(im, *(r := tuple(x ^ m for x in w[i:i + 4]))):
            rows.append(r)
    _put_strings(im, c, rows, done)


def _x64(im: _Image) -> dict[str, Any]:
    _open_x64(im)
    head = bytes(im.d[im.code.VirtualAddress:im.code.VirtualAddress + 0x4000])
    cipher = _ciphers(head, True) or _ciphers(im.ld, True)
    done: dict[int, bytes] = {}
    if cipher:
        _lazy_x64(im, cipher, head, done)
    hidden: dict[int, int] = {}
    key, missing = None, 0
    for t in _tables_x64(im.ld):
        rows = t.rows(im)
        found = [key] if key is not None else t.keys(im, rows)
        if len(found) != 1:
            missing += t.count
            continue
        key = found[0]
        opened = t.open(rows, key)
        if t.width == 2:
            hidden = {a: b for a, b in opened}
        elif cipher:
            _put_strings(im, cipher, opened, done)
        else:
            missing += t.count
    moved: list[int] = []
    if key is not None and (tk := _find(rb"\xbd" + _I + rb"\x44\x31\xe5", im.ld)):
        m = re.search(rb"\x49\x8d\xb3" + _I + rb"\xbb" + _I + rb"\x44\x31\xe3\x45\x31\xd2\x41\x69\xc2" + _I + rb"\x31\xd8\x05" + _I + _JUMP_TAIL
                      + rb".{0,24}?\x41(?:\x83\xfa(.)|\x81\xfa(.{4}))", im.ld, re.S)
        if m:
            rva, obf, *nums = (_u(g) for g in m.groups()[:7])
            n = _u(m[8] or m[9])
            if 0 < n <= MAX_ENTRIES and (moved := _jumps(im, rva, n, obf ^ key ^ tk[0], nums)):
                _put_jumps(im, rva, moved)
    return {"strings": done, "hidden": hidden, "moved": len(moved), "missing": missing}


_SEED_X86 = rb"\x8b\x9d" + _I + rb"\x33\x9d" + _I + rb"\x81\xf3" + _I + rb"(?:\x33\x9d" + _I + rb")?"
_STEP_X86 = rb"\x69\xdb" + _I + rb"\x81\xc3" + _I + rb"\xc1\xc3\x07"


def _byte_stream(d: bytearray, at: int, n: int, s: int, mul: int, add: int) -> int:
    for i in range(at, at + n):
        s = s * mul + add & M
        s = (s << 7 | s >> 25) & M
        d[i] ^= s & 255
    return s


def _function(d: bytearray, at: int, n: int, key: int, c: list[int]) -> None:
    """One function of the x86 version: a Feistel network over the position, fed with itself."""
    s0k, add, mul, rmul = c
    s0, s1, off = key ^ s0k, _rol(key, 11) + add & M, 0
    ks = []
    while off < n:
        a, b = s0 + off * mul & M, s1 ^ (off * rmul & M)
        for _ in range(4):
            a, b = b, a ^ _rol(b * mul + add & M, 7) ^ b >> 3
        k = a ^ _rol(b, 13)
        ks.append(k)
        s0 = _rol(s0 + k & M, 5) ^ mul
        s1 = _ror(s1 ^ a, 9) + add & M
        off += 4
    d[at:at + n] = _xor(d[at:at + n], struct.pack(f"<{len(ks)}I", *ks)[:n])


def _x86(im: _Image) -> dict[str, Any]:
    d, b, lv = im.d, im.ld, im.loader.VirtualAddress
    # the hidden imports: with them comes the only number that is not in the file (the loader's virtual machine makes it)
    tables = []
    m = re.search(rb"\x69\xc3" + _I + rb"\x35" + _I + rb"(?:\x33\x85" + _I + rb")?\x8d\xb4\xdd" + _I, b, re.S)
    if m and (n := _count(b[m.end():m.end() + 256], rb"\x43(?:\x83\xfb(.)|\x81\xfb(.{4}))")):
        tables.append((_Table(_u(m[4]), n, 2, 3, [_u(m[1])]), _u(m[2]), bool(m[3])))
    m = re.search(rb"\x69\xc3" + _I + rb"\x35" + _I + rb"(?:\x33\x85" + _I + rb")?\x89\xde\xc1\xe6\x04\x01\xee\x81\xc6" + _I, b, re.S)
    if m and (n := _count(b[m.end():m.end() + 4096], rb"\x5b\x43(?:\x83\xfb(.)|\x81\xfb(.{4}))")):
        tables.append((_Table(_u(m[4]), n, 4, 3, [_u(m[1])]), _u(m[2]), bool(m[3])))
    jump = re.search(_SEED_X86 + rb"\x31\xff\x69\xc7" + _I + rb"\x31\xd8\x05" + _I + _JUMP_TAIL
                     + rb".{0,12}?\x47(?:\x83\xff(.)|\x81\xff(.{4}))", b, re.S)
    jrva = _find(rb"\x8d\xb5" + _I + rb"$", b[max(0, jump.start() - 6):jump.start()]) if jump else None
    if not jump or not jrva:
        raise Unreadable("the table of functions was not found in the loader")

    def seed(m: re.Match[bytes], rt: int) -> int:
        return im.words(_u(m[1]), 1)[0] ^ im.words(_u(m[2]), 1)[0] ^ _u(m[3]) ^ (rt if m[4] else 0)
    jn, jnums = _u(jump[10] or jump[11]), [_u(g) for g in jump.groups()[4:9]]
    if not 0 < jn <= MAX_ENTRIES:
        raise Unreadable("the table of functions has no size")
    tries = {0}
    for t, k1, masked in tables:
        if masked:
            tries = {k ^ k1 for k in t.keys(im, t.rows(im))}
            break
    # of the keys that make sense of the first table (it is short), the one that also makes sense of the functions
    good = [(rt, j) for rt in tries if (j := _jumps(im, jrva[0], jn, seed(jump, rt), jnums))]
    if len(good) != 1:
        raise Unreadable("the key does not come out of its tables")
    rt, moved = good[0]

    done: dict[int, bytes] = {}
    hidden: dict[int, int] = {}
    todo, total = [], 0
    for m in re.finditer(_SEED_X86 + rb"\x31\xd2" + _STEP_X86 + rb"\x30\x1c\x16\x42(?:\x83\xfa(.)|\x81\xfa(.{4}))", b, re.S):
        at = [_u(x) for x in re.findall(rb"\x8d\xb5" + _I, b[max(0, m.start() - 8):m.start()], re.S)]
        n = _u(m[7] or m[8])
        if at and 0 < n and at[-1] + n <= len(d):
            todo.append((at[-1], n, seed(m, rt), _u(m[5]), _u(m[6])))
            total += n
    if total > MAX_CODE:
        raise Unreadable("too much code")
    for at, n, s, mul, add in todo:                       # the loader's helpers, the code section, the rewritten functions
        _byte_stream(d, at, n, s, mul, add)
    m = re.search(_SEED_X86 + rb"\x8d\xbd" + _I + rb"\x55\xbd" + _I + rb".{0,40}?" + _STEP_X86, b, re.S)
    if m:
        s = seed(m, rt)
        w = im.words(_u(m[5]), 2 * min(_u(m[6]), MAX_ENTRIES))
        for rva, n in zip(w[::2], w[1::2], strict=True):
            if not im.own(rva, n):
                raise Unreadable("an encrypted span outside the program")
            s = _byte_stream(d, rva, n, s, _u(m[7]), _u(m[8]))
    helper = bytes(d[lv:lv + len(b)])
    cipher = _ciphers(helper, False)

    # each function on its own: a record of 7 words (where, how long, page, key, relocations)
    opened = 0
    m = re.search(rb"\x69\xc3" + _I + rb"\x31\xf8\x05" + _I + rb"\x89\xc1\xc1\xe9\x10\x31\xc8\x69\xc0" + _I + rb"\xc1\xc0\x07\x6b\xf3\x1c\x01\xee\x81\xc6"
                  + _I + rb"\x8b\x0e\x31\xc1\x89\x0c\x24\x05" + _I, helper, re.S)
    f = _find(rb"\x81\xf1" + _I + rb"\x89\x0c\x24\xc1\xc0\x0b\x05" + _I + rb".{0,48}?\x69\xc3" + _I + rb"\x03\x04\x24\x69\xd3" + _I, helper)
    if m and f:
        mul, add, m2, recs, step = (_u(g) for g in m.groups())
        cv, ce = im.code.VirtualAddress, im.code.VirtualAddress + im.code.SizeOfRawData
        for i, dst in enumerate(moved):
            t = re.match(rb"(?:\x6a(.)|\x68(.{4}))\xe9", helper[dst - lv:dst - lv + 6], re.S) if dst < lv + len(b) else None
            if not t:
                continue
            slot = _u(t[1] or t[2])
            if slot >= MAX_ENTRIES:
                continue
            h = (rt ^ (slot * mul & M)) + add & M
            h = _rol((h ^ h >> 16) * m2 & M, 7)
            r = [x ^ (h + j * step & M) for j, x in enumerate(im.words(recs + 28 * slot, 7))]
            if not (cv <= r[0] and 0 < r[1] and r[0] + r[1] <= ce and r[2] <= r[0] and total + r[1] <= MAX_CODE):
                continue
            _function(d, r[0], r[1], r[4], f)
            total += r[1]
            moved[i], opened = r[0], opened + 1
    _put_jumps(im, jrva[0], moved)

    # strings opened at the call (up to 64), then the ones opened at start-up
    m = re.search(rb"\x83\xf9(.)\x0f\x83.{4}\x69\xc1" + _I + rb"\x35" + _I + rb"(\x33\x45.)?.{0,8}?\x81\xc6" + _I, helper, re.S)
    missing = 0
    if m and m[1][0]:
        t = _Table(_u(m[5]), m[1][0], 4, 3, [_u(m[2])])
        if cipher:
            _put_strings(im, cipher, t.open(t.rows(im), _u(m[3]) ^ (rt if m[4] else 0)), done)
        else:
            missing += t.count
    for t, k1, masked in tables:
        rows = t.open(t.rows(im), k1 ^ (rt if masked else 0))
        if t.width == 2:
            hidden = {a: v for a, v in rows}
        elif cipher or (cipher := _ciphers(b, False)):
            _put_strings(im, cipher, rows, done)
        else:
            missing += t.count
    return {"strings": done, "hidden": hidden, "moved": len(moved), "opened": opened, "missing": missing}


# ------------------------------------------------------------------------------------------------ the new program

def _entry(im: _Image) -> int:
    """The start of an x64 program: the C runtime's first function (set the cookie, jump to the real start), when there
    is exactly one; 0 if not. ent8 jumps to it from its virtual machine, so its address is not written anywhere."""
    if not im.x64:
        return 0
    d, hits = bytes(im.d), []
    zones = [(im.text.VirtualAddress, im.text.VirtualAddress + im.text.SizeOfRawData), (im.code.VirtualAddress, len(d))]
    for lo, hi in zones:
        for m in re.finditer(rb"\x48\x83\xec\x28\xe8(.{4})\x48\x83\xc4\x28\xe9(.{4})", d[lo:hi], re.S):
            to = [lo + m.end(g) + struct.unpack("<i", m[g])[0] for g in (1, 2)]
            if all(any(a <= t < b for a, b in zones) for t in to):
                hits.append(lo + m.start())
    return hits[0] if len(hits) == 1 else 0


def _finish(im: _Image, entry: int, tail: bytes) -> bytes:
    """Headers for what the file is now: the last section with its new size and no trace that would name it ent8 again."""
    pe, d = im.pe, im.d
    d += bytes(-len(d) % 0x1000)
    nt = pe.DOS_HEADER.e_lfanew
    opt = nt + 24
    size = len(d) - im.code.VirtualAddress
    for i, s in enumerate(im.secs):
        at = s.get_file_offset()
        if re.fullmatch(rb"\.ent8\d{0,3}", s.Name.rstrip(b"\0")):
            new = {len(im.secs) - 3: b".keys", len(im.secs) - 2: b".loader", len(im.secs) - 1: b".code"}.get(i, b".00cfg")
            d[at:at + 8] = new.ljust(8, b"\0")
    at = im.code.get_file_offset()
    struct.pack_into("<I", d, at + 8, size)
    struct.pack_into("<I", d, at + 16, size)
    struct.pack_into("<I", d, opt + 56, im.code.VirtualAddress + size)      # SizeOfImage
    struct.pack_into("<I", d, opt + 64, 0)                                 # CheckSum
    if entry:
        struct.pack_into("<I", d, opt + 16, entry)
    dirs = opt + (112 if im.x64 else 96)
    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4:
        struct.pack_into("<II", d, dirs + 32, 0, 0)                        # the signature does not cover this
    if nt > 0x40:
        d[0x40:nt] = MARK[:nt - 0x40].ljust(nt - 0x40, b"\0")
    return bytes(d) + tail


def unpack(blob: bytes, pe: Any) -> dict[str, Any]:
    """The program with its code, strings and imports in clear: {data, bits, strings [(rva, bytes)], imports [{dll, name}],
    hidden, functions, entry, missing}. Raises :class:`Unreadable` when it cannot be opened (another version, a damaged
    file): nothing is given half done without saying so."""
    im = _Image(blob, pe)
    last = max(s.PointerToRawData + s.SizeOfRawData for s in im.secs)
    tail = blob[last:]
    sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4 else None
    if sec is not None and sec.VirtualAddress >= last and sec.Size:         # the Authenticode signature is not payload
        tail = blob[last:sec.VirtualAddress] + blob[sec.VirtualAddress + sec.Size:]
    im.d = im.d[:last]
    try:
        r = _x64(im) if im.x64 else _x86(im)
        names = _import_names(im, set(r["hidden"].values())) if r["hidden"] else {}
        imports = _put_imports(im, {slot: names.get(h) or f"ent8_unknown_{h:08x}" for slot, h in r["hidden"].items()})
        entry = _entry(im)
        data = _finish(im, entry, tail)
    except (struct.error, IndexError, OverflowError) as exc:
        raise Unreadable(f"damaged: {exc}") from exc
    return {"data": data, "bits": 64 if im.x64 else 32, "entry": entry, "hidden": len(r["hidden"]),
            "imports": [x for x in imports if not x["name"].startswith("ent8_unknown_")],
            "strings": sorted(r["strings"].items()), "functions": r["moved"], "missing": r["missing"]}
