"""Gets the servers out of a Formbook / XLoader (versions of 2024 on) with an emulated CPU.

A separate process (``python -I formbook_worker.py < job.json``), like ``worker.py``: Unicorn (GPL-2) is never imported by
DocuTraceX itself. There is no Windows here: a made-up process block, a made-up ntdll with one call that does something
(it hands over memory of the emulator), no files, no network. Anything else the program asks for stops it.

What it does, and why each step is needed:

1. The program is noise until its first instructions decrypt it: they are emulated up to the first thing they ask Windows.
2. Some ninety of its functions are encrypted one by one. Each has a small wrapper that calls the same function to
   decrypt it, with a number its caller passes: the wrappers are run **up to that call returning**, never the function.
3. A dozen of those lie inside regions with two more layers (an RC4 variant), whose keys are in functions already open.
4. The texts are built by small functions of their own, run one by one; the server and the 64 names of the list are
   base64 among them. Their keys are tried here, in Python, and only an answer that reads as a host name is taken.

Input JSON: {"data": base64, "seconds": total}. Output JSON: {"stage": how far it got, "server": text, "decoys": [text],
"functions": [opened, total]}.
"""

from __future__ import annotations

import base64
import collections
import json
import re
import struct
import sys
import time
from typing import Any

IMAGE, CODE, STACK, SCRATCH = 0x400000, 0x10000000, 0x1C0000, 0x50000
MAX_CODE = 0x200000
CALL_SECONDS = 5
NAMES = sorted(["LdrLoadDll", "NtAllocateVirtualMemory", "NtClose", "NtProtectVirtualMemory", "RtlAllocateHeap", "RtlFreeHeap",
                "ZwAllocateVirtualMemory"])
HOST = re.compile(rb"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,24}(?:/[\x21-\x7e]{0,24})?", re.I)
_B64 = re.compile(rb"[A-Za-z0-9+/]{8,120}={0,2}")
_IMM = re.compile(rb"\xc7\x45.|\xc7\x85....", re.S)                # mov dword ptr [ebp-…], number


def u32(b: bytes | bytearray, at: int = 0) -> int:
    return struct.unpack_from("<I", b, at)[0]


def p32(*v: int) -> bytes:
    return struct.pack(f"<{len(v)}I", *[x & 0xFFFFFFFF for x in v])


def cipher(data: bytes, key: bytes) -> bytes:
    """Formbook's RC4: with a pass of subtractions backwards and one forwards, before and after."""
    def layers(d: bytes | bytearray) -> bytes:
        d = bytearray(d)
        for i in range(len(d) - 2, -1, -1):
            d[i] = (d[i] - d[i + 1]) & 255
        for i in range(len(d) - 1):
            d[i] = (d[i] - d[i + 1]) & 255
        return bytes(d)
    box, j, out = list(range(256)), 0, bytearray()
    for i in range(256):
        j = (j + box[i] + key[i % len(key)]) & 255
        box[i], box[j] = box[j], box[i]
    i = j = 0
    for x in layers(data):
        i = (i + 1) & 255
        j = (j + box[i]) & 255
        box[i], box[j] = box[j], box[i]
        out.append(x ^ box[(box[i] + box[j]) & 255])
    return layers(out)


def masked(key: bytes, word: int = 0, byte: int = 0) -> bytes:
    return bytes(x ^ byte for x in b"".join(p32(w ^ word) for w in struct.unpack("<5I", key[:20])))


def _ntdll(base: int) -> bytes:
    """A DLL with the names above, each a function the emulator watches."""
    n, table = len(NAMES), 0x2028
    texts, where = b"ntdll.dll\0", []
    at = table + 10 * n
    for name in NAMES:
        where.append(at + len(texts))
        texts += name.encode() + b"\0"
    img = bytearray(0x3000)
    img[:2] = b"MZ"
    img[0x3C:0x40] = p32(0x80)
    img[0x80:0x98] = struct.pack("<IHHIIIHH", 0x4550, 0x14C, 0, 0, 0, 0, 0xE0, 0x2102)
    img[0x98:0x9A] = b"\x0b\x01"
    img[0xD0:0xD4] = p32(0x3000)
    img[0xF4:0x100] = p32(16, 0x2000, 0x800)
    img[0x2000:0x2028] = p32(0, 0, 0, at, 1, n, n, table, table + 4 * n, table + 8 * n)
    for i, w in enumerate(where):
        img[table + 4 * i:table + 4 * i + 4] = p32(0x1000 + 16 * i)
        img[table + 4 * (n + i):table + 4 * (n + i) + 4] = p32(w)
        img[table + 8 * n + 2 * i:table + 8 * n + 2 * i + 2] = struct.pack("<H", i)
    img[at:at + len(texts)] = texts
    return bytes(img)


def _process(mu: Any, x: Any, size: int) -> None:
    """The thread and process blocks a program finds its DLLs by."""
    teb, peb, ldr, dll = 0x7FFD8000, 0x7FFDA000, 0x20000, 0x77000000
    for at, length in ((0x7FFD0000, 0x10000), (0x7000, 0x1000), (ldr, 0x10000), (dll, 0x3000)):
        mu.mem_map(at, length)
    mu.mem_write(dll, _ntdll(dll))
    mu.mem_write(teb, p32(0xFFFFFFFF, 0x200000, 0x100000))
    mu.mem_write(teb + 0x18, p32(teb))
    mu.mem_write(teb + 0x30, p32(peb))
    mu.mem_write(peb + 8, p32(IMAGE, ldr))
    entries = [0x21000, 0x22000]
    for off in (0, 8, 16):
        ring = [ldr + 0xC + off] + [e + off for e in (entries if off < 16 else entries[1:] + entries[:1])]
        for i, at in enumerate(ring):
            mu.mem_write(at, p32(ring[(i + 1) % 3], ring[i - 1]))
    for e, (name, base, length) in zip(entries, (("a.exe", IMAGE, size), ("ntdll.dll", dll, 0x3000)), strict=True):
        path, short = ("C:\\Windows\\System32\\" + name).encode("utf-16-le"), name.encode("utf-16-le")
        mu.mem_write(e + 0x100, path + b"\0\0")
        mu.mem_write(e + 0x300, short + b"\0\0")
        mu.mem_write(e + 0x18, p32(base, base, length))
        mu.mem_write(e + 0x24, struct.pack("<HHIHHI", len(path), len(path) + 2, e + 0x100, len(short), len(short) + 2, e + 0x300))

    def segment(base: int) -> bytes:
        return struct.pack("<Q", 0xFFFF | (base & 0xFFFFFF) << 16 | 0x93 << 40 | 0xCF << 48 | (base >> 24) << 56)
    mu.mem_write(0x7000, bytes(8) + struct.pack("<Q", 0x00CF9B000000FFFF) + segment(0) + segment(teb))
    mu.reg_write(x.UC_X86_REG_GDTR, (0, 0x7000, 0x1F, 0))
    for r in (x.UC_X86_REG_SS, x.UC_X86_REG_DS, x.UC_X86_REG_ES):
        mu.reg_write(r, 0x10)
    mu.reg_write(x.UC_X86_REG_FS, 0x18)


def _cpu() -> tuple[Any, Any]:
    from unicorn import UC_ARCH_X86, UC_MODE_32, Uc
    from unicorn import x86_const as x
    mu = Uc(UC_ARCH_X86, UC_MODE_32)
    if hasattr(mu, "ctl_set_tcg_buffer_size"):
        mu.ctl_set_tcg_buffer_size(32 * 1024 * 1024)
    return mu, x


def unpacked(data: bytes, seconds: float) -> bytes | None:
    """The program as its first instructions leave it in memory."""
    from unicorn import UC_HOOK_CODE, UC_HOOK_INTR, UcError
    pe = u32(data, 0x3C)
    sec = pe + 24 + struct.unpack_from("<H", data, pe + 20)[0]
    vsize, va, rsize, raw = struct.unpack_from("<4I", data, sec + 8)
    size = (va + max(vsize, rsize) + 0xFFF) & ~0xFFF
    if size > MAX_CODE:
        return None
    image = bytearray(size)
    image[:min(0x400, va)] = data[:min(0x400, va)]
    image[va:va + rsize] = data[raw:raw + rsize].ljust(rsize, b"\0")
    mu, x = _cpu()
    mu.mem_map(IMAGE, size)
    mu.mem_write(IMAGE, bytes(image[:size]))
    mu.mem_map(0x100000, 0x100000)
    _process(mu, x, size)
    given: list[int] = []

    def asked(uc: Any, addr: int, _n: int, _user: Any) -> None:
        i = (addr - 0x77001000) // 16
        sp = uc.reg_read(x.UC_X86_REG_ESP)
        a = struct.unpack("<7I", uc.mem_read(sp, 28))
        if given or i >= len(NAMES) or "AllocateVirtual" not in NAMES[i]:
            uc.emu_stop()
            return
        length = (u32(uc.mem_read(a[4], 4)) + 0xFFF) & ~0xFFF
        if not 0x1000 <= length <= MAX_CODE:
            uc.emu_stop()
            return
        given.append(length)
        uc.mem_map(CODE, length)
        uc.mem_write(a[2], p32(CODE))
        uc.reg_write(x.UC_X86_REG_EAX, 0)
        uc.reg_write(x.UC_X86_REG_ESP, sp + 4 + 24)
        uc.reg_write(x.UC_X86_REG_EIP, a[0])
    mu.hook_add(UC_HOOK_CODE, asked, None, 0x77001000, 0x77001FFF)
    mu.hook_add(UC_HOOK_INTR, lambda uc, _n, _u: uc.emu_stop())
    mu.reg_write(x.UC_X86_REG_ESP, 0x1F0000)
    mu.mem_write(0x1F0000, p32(0, 0))
    try:
        mu.emu_start(IMAGE + u32(data, pe + 0x28), 0, timeout=int(seconds * 1_000_000))
    except UcError:
        pass                                                   # a call that is not there: it was done decrypting
    return bytes(mu.mem_read(CODE, given[0])) if given else None


class Program:
    def __init__(self, code: bytes, end: float) -> None:
        self.c = bytearray(code)
        self.end = end
        self.mu, self.x = _cpu()
        self.mu.mem_map(CODE, (len(code) + 0xFFF) & ~0xFFF)
        self.mu.mem_map(0x100000, 0x100000)
        self.mu.mem_map(SCRATCH, 0x40000)
        self.wrappers: dict[int, int] = {}                     # where one begins -> where it calls the decryptor
        self.left: dict[int, int] = {}
        self.tried: set[tuple[int, int, int]] = set()          # (what was open, wrapper, number)
        self.opened = 0
        self.own: bytes | None = None
        self.base: int | None = None
        self.shake = -1
        self.regions: set[int] = set()
        self._calls: tuple[int, dict[int, list[int]]] = (-1, {})

    # -- the CPU -------------------------------------------------------------------------------
    def late(self) -> bool:
        return time.monotonic() > self.end

    def run(self, at: int, until: int | None = None, args: tuple[int, ...] = ()) -> int | None:
        """A function of the program, to its end or to ``until``; its result, or None if it did not get there."""
        from unicorn import UcError
        mu, x = self.mu, self.x
        mu.mem_write(CODE, bytes(self.c))
        mu.mem_write(STACK - 0x4000, bytes(0x5000))
        mu.mem_write(STACK, p32(0, *args))
        mu.reg_write(x.UC_X86_REG_ESP, STACK)
        stop = 0 if until is None else CODE + until
        try:
            mu.emu_start(CODE + at, stop, timeout=CALL_SECONDS * 1_000_000)
        except UcError:
            return None
        return mu.reg_read(x.UC_X86_REG_EAX) if mu.reg_read(x.UC_X86_REG_EIP) == stop else None

    # -- the code --------------------------------------------------------------------------------
    def calls(self) -> dict[int, list[int]]:
        if self._calls[0] != self.opened:
            found: dict[int, list[int]] = collections.defaultdict(list)
            c = bytes(self.c)
            for m in re.finditer(rb"\xe8", c[:-5]):
                to = m.start() + 5 + struct.unpack_from("<i", c, m.start() + 1)[0]
                if 0 <= to < len(c):
                    found[to].append(m.start())
            self._calls = (self.opened, found)
        return self._calls[1]

    def begins(self, at: int) -> int:
        return bytes(self.c).rfind(b"\x55\x8b\xec", max(0, at - 0x1500), at)

    def find_wrappers(self) -> bool:
        """The function that decrypts the others has two arguments, hands them on with a zero, and dozens of callers."""
        shape = re.compile(rb"\x55\x8b\xec\x8b.\x0c\x8b.\x08\x6a\x00[\x50-\x57][\x50-\x57]\xe8", re.S)
        calls = self.calls()
        best = max((m.start() for m in shape.finditer(bytes(self.c))), key=lambda a: len(calls.get(a, ())), default=None)
        if best is None or len(calls.get(best, ())) < 30:
            return False
        for at in calls[best]:
            start = self.begins(at)
            if 0 <= start and at - start < 0x200:
                self.wrappers[start] = at
        self.left = dict(self.wrappers)
        return len(self.left) >= 30

    def open_functions(self, most: int) -> bool:
        """Run each wrapper up to its call to the decryptor, with the numbers found in the code that calls it (``most`` of
        them, the nearest first: a wrong one costs as much as a search through the whole program)."""
        some = False
        for start, at in list(self.left.items()):
            numbers: list[int] = []
            for q in self.calls().get(start, ()):
                z = bytes(self.c[max(0, q - 0xA00):q + 4])
                numbers += [u32(z, m.end()) for m in _IMM.finditer(z) if m.end() + 4 <= len(z)][::-1][:most]
            for number in dict.fromkeys(numbers):
                if self.late():
                    return some
                if (len(self.regions), start, number) in self.tried:
                    continue
                self.tried.add((len(self.regions), start, number))
                self.mu.mem_write(SCRATCH, p32(number) * 64)
                self.mu.mem_write(SCRATCH + 0x1000, bytes(0x5000))
                # the first argument is the program's own structure (empty here) or, in a few, already the number
                for first in (SCRATCH + 0x1000, SCRATCH):
                    if first == SCRATCH and not re.search(rb"\x6a\x00|\x33.", bytes(self.c[start:at]), re.S):
                        continue
                    if self.run(start, at + 5, (first, *(SCRATCH,) * 8)) == 1:
                        self.c = bytearray(self.mu.mem_read(CODE, len(self.c)))
                        del self.left[start]
                        self.opened += 1
                        some = True
                        break
                if start not in self.left:
                    break
        return some

    def builders(self) -> list[tuple[int, int, int, int]]:
        """``push key; call X; push N; push key; call Y``: a key made by X and shaken by Y; (where, X, Y, N)."""
        out = []
        for m in re.finditer(rb"[\x50-\x57](?:\x89.{2,5})?\xe8(....)(?:\x8d[\x80-\xbf]....)?(?:\x6a(.)|\x68(.)\x00\x00\x00)[\x50-\x57]\xe8(....)",
                             bytes(self.c), re.S):
            made = m.end(1) + struct.unpack("<i", m[1])[0]
            shaken = m.end() + struct.unpack("<i", m[4])[0]
            if 0 <= made < len(self.c) and 0 <= shaken < len(self.c) and self.c[made:made + 3] == b"\x55\x8b\xec" == self.c[shaken:shaken + 3]:
                out.append((m.start(), made, shaken, (m[2] or m[3])[0]))
        return out

    def key(self, made: int, shaken: int, number: int) -> bytes:
        self.mu.mem_write(SCRATCH, bytes(64))
        self.run(made, None, (SCRATCH,))
        self.run(shaken, None, (SCRATCH, number))
        return bytes(self.mu.mem_read(SCRATCH, 20))

    def open_regions(self) -> bool:
        """The stretches between two marks: under the program's own key, and then under one written in the code."""
        c = bytes(self.c)
        if self.own is None:
            made = self.builders()
            twice = re.finditer(rb"\x8d[\x80-\xbf](....)[\x50-\x57].{0,4}\xe8....\x8d[\x80-\xbf]\1(?:\x6a|\x68)", c, re.S)
            hit = next((b for m in twice for b in made if m.start() < b[0] < m.end()), None)
            if hit is None:
                return False
            self.shake = hit[2]
            self.own = self.key(*hit[1:])
        if self.base is None:                                   # every mark is this number, xor another
            seen = collections.Counter(m[1] for m in re.finditer(rb"(?:\x05|\x81[\xc0-\xc7])(....).{0,8}?[\x74\x0f]", c, re.S)
                                       if len(set(m[1])) == 4)
            top = seen.most_common(1)
            if not top or top[0][1] < 3:
                return False
            self.base = u32(top[0][0])
        by_function: dict[int, list[int]] = collections.defaultdict(list)
        for m in re.finditer(re.escape(p32(self.base)), c):
            by_function[self.begins(m.start())].append(m.end())
        marks: list[int] = []
        keys: list[bytes] = []
        for start, ends in by_function.items():
            own_marks = []
            for e in ends:
                m = re.search(rb"(?:\x35|\x81[\xf0-\xf7])(....)", c[e:e + 24], re.S)
                if m:
                    own_marks.append(self.base ^ u32(m[1]))
            z = c[max(start, 0):max(ends) + 0x700]
            keys += self.written_keys(z)
            keys += [p32(x) + bytes(16) for x in own_marks]
            marks += own_marks
        marks, keys = list(dict.fromkeys(marks)), list(dict.fromkeys(keys))
        some = False
        for a in marks:
            i = c.find(p32(a)) if a not in self.regions else -1
            if i < 4:
                continue
            for b in marks:
                j = c.find(p32(b), i + 4)
                if b == a or j < 0 or j - i > 0x3000 or a in self.regions:
                    continue
                half = cipher(c[i + 4:j], self.own)
                for k in keys:
                    if self.late():
                        return some
                    plain = cipher(half, k)
                    # what it should be: the start of a function, with the six nops that mark the next layer
                    if b"\x90" * 6 in plain[:40] and plain[:1] in b"\x81\x83\x51\x53\x56\x57":
                        self.c[i + 1:i + 4] = b"\x55\x8b\xec"
                        self.c[i + 4:j] = plain
                        self.c[j:j + 4] = b"\x90" * 4
                        self.regions.add(a)
                        self.opened += 1
                        some = True
                        break
        return some

    @staticmethod
    def written_keys(z: bytes) -> list[bytes]:
        """Five numbers in a row, and the one they are all xored with."""
        numbers = [(m.end(), u32(z, m.end())) for m in _IMM.finditer(z) if m.end() + 4 <= len(z)]
        words = list(dict.fromkeys(u32(m[1]) for m in re.finditer(rb"[\xb8-\xbf](....)\x31", z, re.S)))
        out = []
        for i in range(len(numbers) - 4):
            if numbers[i + 4][0] - numbers[i][0] < 60:
                out += [b"".join(p32(numbers[i + k][1] ^ w) for k in range(5)) for w in words]
        return out

    # -- the servers ---------------------------------------------------------------------------------
    def texts(self) -> tuple[list[bytes], list[bytes]]:
        """The base64 texts, each built by a function of its own: the list (many in a row) and the ones apart."""
        best: list[int] = []
        for where in self.calls().values():
            if len(where) >= 64:
                users = sorted({s for s in map(self.begins, where) if s >= 0 and b"\x8b\xe5\x5d\xc3" in self.c[s:s + 0xC0]})
                best = max(best, users, key=len)                 # (small functions: they end soon)
        got: list[bytes] = []
        for start in best:
            if self.late():
                break
            self.mu.mem_write(SCRATCH, bytes(0x400))
            self.run(start, None, (SCRATCH, SCRATCH + 0x1000, SCRATCH + 0x2000))
            text = bytes(self.mu.mem_read(SCRATCH, 0x200)).split(b"\0")[0]
            got.append(text if _B64.fullmatch(text) and len(text) % 4 == 0 else b"")
        runs: list[list[bytes]] = [[]]
        for i, t in enumerate(got):                              # one right after the other, in the code too
            if i and best[i] - best[i - 1] > 0x200 and runs[-1]:
                runs.append([])
            if t:
                runs[-1].append(t)
            elif runs[-1]:
                runs.append([])
        many = max(runs, key=len)
        return (many, [t for x in runs if x is not many for t in x]) if len(many) >= 16 else ([], [])

    def servers(self, many: list[bytes], apart: list[bytes]) -> tuple[str, list[str]]:
        c = bytes(self.c)
        made = {b[0]: self.key(*b[1:]) for b in self.builders() if b[2] == self.shake}
        keys = list(dict.fromkeys(made.values()))
        near = b"".join(c[max(0, at - 0x40):at + 0x180] for at in made)
        words = [0, *dict.fromkeys(u32(m[1]) for m in re.finditer(rb"[\xb8-\xbf](....)\x31", near, re.S))]
        bytes_ = [0, *dict.fromkeys(m[1][0] for m in re.finditer(rb"\x80[\x70-\x77]..(.)", near, re.S))]
        server = ""
        firsts = [masked(k, w, b) for k in keys for w in words for b in bytes_]
        for blob in sorted(map(base64.b64decode, apart), key=len, reverse=True):
            for first in firsts:
                if self.late():
                    return server, []
                half = cipher(blob, first)
                for k in keys:
                    plain = cipher(half, k)
                    if plain[:4].lower() == b"www." and HOST.fullmatch(plain.rstrip(b"\0")):
                        server = plain.rstrip(b"\0").decode("latin-1")
                        break
                if server:
                    break
            if server:
                break
        if not server:
            return "", []
        rest = [base64.b64decode(t) for t in many]
        # the list: under a key xored with the position, then under one of the function that chooses among them
        own = [k for m in made for k in self.five(c[max(self.begins(m), 0):m])]
        masks = list(dict.fromkeys(u32(m[1]) for m in re.finditer(rb"\xc7[\x80-\x87]....(....)", c, re.S) if len(set(m[1])) == 4))
        for k in keys:
            halves = [cipher(b, masked(k, 0, i)) for i, b in enumerate(rest[:3], 1)]
            for five in own:
                for w in masks:
                    if self.late():
                        return server, []
                    second = masked(five, w)
                    if HOST.fullmatch(cipher(halves[0], second)) and all(HOST.fullmatch(cipher(h, second)) for h in halves[1:]):
                        names = [cipher(cipher(b, masked(k, 0, i)), second) for i, b in enumerate(rest, 1)]
                        return server, [x.decode("latin-1") for x in names if HOST.fullmatch(x)]
        return server, []

    @staticmethod
    def five(z: bytes) -> list[bytes]:
        numbers = [(m.end(), u32(z, m.end())) for m in _IMM.finditer(z) if m.end() + 4 <= len(z)]
        return [p32(*[n for _, n in numbers[i:i + 5]]) for i in range(len(numbers) - 4) if numbers[i + 4][0] - numbers[i][0] < 60]


def solve(data: bytes, seconds: float) -> dict[str, Any]:
    end = time.monotonic() + seconds
    out: dict[str, Any] = {"stage": "nothing", "server": "", "decoys": [], "functions": [0, 0]}
    code = unpacked(data, min(20.0, seconds))
    if not code or code.count(b"\x55\x8b\xec") < 60:
        return out
    out["stage"] = "program"
    p = Program(code, end)
    if not p.find_wrappers():
        return out
    many: list[bytes] = []
    apart: list[bytes] = []
    most = 3
    while not p.late():
        some = p.open_functions(most)
        some = p.open_regions() or some
        out.update(stage="functions", functions=[len(p.wrappers) - len(p.left), len(p.wrappers)])
        if p.shake >= 0 and sum(b[2] == p.shake for b in p.builders()) >= 4:        # (the ones that make the servers' keys)
            if not many:
                many, apart = p.texts()
            if many:
                out["stage"] = "texts"
                server, decoys = p.servers(many, apart)
                if server:
                    out.update(stage="servers", server=server, decoys=decoys)
                if decoys:
                    break
        if not some and most == 40:
            break
        most = 3 if some else 40
    return out


def main() -> int:
    if sys.platform != "win32":                                # (on Windows, the container has its own limits)
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    job = json.loads(sys.stdin.read())
    try:
        got = solve(base64.b64decode(job["data"]), float(job["seconds"]))
    except Exception as exc:  # noqa: BLE001  (a build it does not understand: say so, never fail)
        got = {"stage": f"error ({type(exc).__name__}: {exc})"[:200], "server": "", "decoys": [], "functions": [0, 0]}
    sys.stdout.write(json.dumps(got))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
