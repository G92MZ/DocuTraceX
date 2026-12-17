"""Undo the call / jump mutation of code obfuscators that hide control flow behind ``ret``.

Perses (and obfuscators like it) rewrite every ``call f`` of a function they move as::

    sub rsp, 8 ; push r ; lea r, [return] ; mov [rsp+8], r ; pop r       <- push the return address
    sub rsp, 8 ; push r ; <constant arithmetic> ; xchg [rsp+8], r
    mov r, 0x6000… ; rol ; bswap ; mov r, gs:[r] ; mov r, [r+0x10]        <- TEB → PEB → ImageBase
    add [rsp+8], r ; pop r ; ret                                         <- "return" into f

an imported API the same way through its import-table slot, and every ``jmp`` as the second half alone
(or ``call $+5 ; add qword [rsp], imm ; ret``). Disassemblers and decompilers take each ``ret`` for the
end of the function: the program's own functions are never reached and every function stops at its
first call. Each such block is run here in an emulator (the program's image mapped, a fake TEB / PEB
whose image base is the real one) up to its ``ret``; what it would return into is the real target, and
the block is rewritten in a copy of the file as the plain ``call`` / ``call [slot]`` / ``jmp`` it
replaced. Addresses do not change: the copy is analysed in place of the original.
"""

from __future__ import annotations

import hashlib
import struct
import tempfile
from pathlib import Path
from typing import Any

from ..logging_config import get_logger

log = get_logger(__name__)

MAX_STUBS = 400_000          # stub starts tried per section
BACK = 400                   # longest stub (bytes)
STEPS = 120                  # instructions per block
MAX_FILE = 64 << 20          # larger files are analysed as they are
MAX_IMAGE = 256 << 20        # SizeOfImage mapped in the emulator (a forged header cannot ask for more)
TIME_S = 60.0                # whole pass; past it, the file is analysed as it is
_SENTINEL = 0x7FFE_0000_0000  # import-table slots hold this + their RVA while emulating

_SUB_RSP_8 = b"\x48\x83\xec\x08"
_SUB_RSP_16 = b"\x48\x83\xec\x10"          # an import call: both slots made at once
_CALL_NEXT = b"\xe8\x00\x00\x00\x00"


def _pe(data: bytes) -> dict[str, Any] | None:
    try:
        return _pe_hdr(data)
    except struct.error:
        return None                                       # truncated / forged header


def _pe_hdr(data: bytes) -> dict[str, Any] | None:
    if data[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, pe + 24)[0] != 0x20B:
        return None                                       # x64 only
    nsec = struct.unpack_from("<H", data, pe + 6)[0]
    opt = pe + 24
    base = struct.unpack_from("<Q", data, opt + 24)[0]
    size = struct.unpack_from("<I", data, opt + 56)[0]
    hdr = struct.unpack_from("<I", data, opt + 60)[0]
    ndir = struct.unpack_from("<I", data, opt + 108)[0]
    iat = struct.unpack_from("<II", data, opt + 112 + 12 * 8) if ndir > 12 else (0, 0)
    sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
    secs = []
    for i in range(nsec):
        o = sh + 40 * i
        vsize, va, rsize, raw = struct.unpack_from("<IIII", data, o + 8)
        chars = struct.unpack_from("<I", data, o + 36)[0]
        secs.append({"name": data[o:o + 8].rstrip(b"\0"), "va": va, "vsize": max(vsize, rsize), "raw": raw,
                     "rsize": rsize, "exec": bool(chars & 0x20000000), "vm": bool(chars & 0x08000000)})
    if not size or size > MAX_IMAGE or base & 0xFFFF or not 0x10000 <= base < 0x7FF0_0000_0000 - size:
        return None                                       # not an image the emulator should map
    return {"base": base, "size": size, "hdr": hdr, "iat": iat, "secs": secs}


def _image(data: bytes, info: dict[str, Any]) -> bytearray:
    img = bytearray((info["size"] + 0xFFF) & ~0xFFF)
    img[:min(info["hdr"], len(data))] = data[:info["hdr"]]
    for s in info["secs"]:
        chunk = data[s["raw"]:s["raw"] + min(s["rsize"], s["vsize"])]
        img[s["va"]:s["va"] + len(chunk)] = chunk[:max(0, len(img) - s["va"])]
    iat_rva, iat_size = info["iat"]
    for k in range(iat_rva, min(iat_rva + iat_size, len(img) - 8), 8):
        if struct.unpack_from("<Q", img, k)[0]:
            struct.pack_into("<Q", img, k, _SENTINEL + k)
    return img


class _Emu:
    def __init__(self, img: bytearray, base: int):
        import unicorn
        from unicorn import x86_const as X
        self.u, self.X = unicorn, X
        self.base = base
        self.mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
        self.mu.mem_map(base, len(img))
        self.mu.mem_write(base, bytes(img))
        self.stack = 0x7FF0_0000_0000
        self.mu.mem_map(self.stack - 0x10000, 0x20000)
        teb = 0x7FF1_0000_0000
        self.mu.mem_map(teb, 0x2000)
        self.mu.mem_write(teb + 0x60, struct.pack("<Q", teb + 0x1000))          # TEB.ProcessEnvironmentBlock
        self.mu.mem_write(teb + 0x1000 + 0x10, struct.pack("<Q", base))         # PEB.ImageBaseAddress
        self.mu.reg_write(X.UC_X86_REG_GS_BASE, teb)
        self.bad = False

        def write(_mu, _acc, addr, _size, _val, _ud):
            if not (self.stack - 0x10000 <= addr < self.stack + 0x10000):
                self.bad = True                           # a real store: not a call stub
                _mu.emu_stop()
        self.mu.hook_add(unicorn.UC_HOOK_MEM_WRITE, write)
        self.trail: list[tuple[int, int, int]] = []

        def code(_mu, addr, size, _ud):
            b = bytes(_mu.mem_read(addr, 2))
            first = b[1] if 0x40 <= b[0] <= 0x4F and size > 1 else b[0]      # past a REX prefix (40 e9 …)
            self.trail.append((addr, size, first))
            if first == 0xC3:
                _mu.emu_stop()                            # the ret: the state before it is the answer
        self.mu.hook_add(unicorn.UC_HOOK_CODE, code)

    def run(self, start: int) -> tuple[int, int, int, int] | None:
        """From ``start`` (a virtual address) to the first ``ret``, the code in one straight line except
        for a last ``jmp`` to a shared ``ret``: (rsp delta, [rsp], [rsp+8], end of the stub)."""
        X, mu = self.X, self.mu
        for r in (X.UC_X86_REG_RAX, X.UC_X86_REG_RBX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_RSI,
                  X.UC_X86_REG_RDI, X.UC_X86_REG_R8, X.UC_X86_REG_R9, X.UC_X86_REG_R10, X.UC_X86_REG_R11,
                  X.UC_X86_REG_R12, X.UC_X86_REG_R13, X.UC_X86_REG_R14, X.UC_X86_REG_R15, X.UC_X86_REG_RBP):
            mu.reg_write(r, 0)
        mu.reg_write(X.UC_X86_REG_RSP, self.stack)
        self.bad = False
        self.trail = []
        try:
            mu.emu_start(start, start + 0x10000, count=STEPS)
        except self.u.UcError:
            return None
        if self.bad or not self.trail or self.trail[-1][2] != 0xC3:
            return None
        at = start
        for k, (addr, size, first) in enumerate(self.trail[:-1]):
            if addr != at:
                return None                               # a branch inside: real code, not a stub
            at = addr + size
            if first in (0xE9, 0xEB) and k == len(self.trail) - 2:
                break                                     # the jump to a shared ret
        else:
            if self.trail[-1][0] != at:
                return None
            at += 1                                       # the stub's own ret
        sp = mu.reg_read(X.UC_X86_REG_RSP)
        top = struct.unpack("<QQ", bytes(mu.mem_read(sp, 16)))
        return self.stack - sp, top[0], top[1], at


def patches(data: bytes) -> list[tuple[int, bytes, str]]:
    """(file offset, new bytes, kind) for every call / jump stub found; kind is call / import / jmp."""
    info = _pe(data)
    if not info:
        return []
    base = info["base"]
    secs = info["secs"]
    own = next((s for s in secs if s["exec"]), None)
    moved = [s for s in secs if s["exec"] and s is not own and not s["vm"] and s["name"] != b".rtcod"]
    if not moved:
        return []                                         # the obfuscators that do this add a section

    def in_exec(rva: int) -> bool:
        return any(s["exec"] and s["va"] <= rva < s["va"] + s["vsize"] for s in secs)
    try:
        emu = _Emu(_image(data, info), base)
    except Exception as exc:  # noqa: BLE001 - no unicorn / a broken image: nothing to undo
        log.debug("demutate: emulator unavailable: %s", exc)
        return []
    import time
    stop = time.monotonic() + TIME_S
    out: list[tuple[int, bytes, str]] = []
    for s in [own] + moved:
        raw = data[s["raw"]:s["raw"] + s["rsize"]]
        # where a stub starts: sub rsp, 8 / 16 (calls, imports, jumps) or call $+5 (jumps)
        starts = sorted({k for pat in (_SUB_RSP_8, _SUB_RSP_16, _CALL_NEXT) for k in _all(raw, pat)})
        done = -1
        for st in starts[:MAX_STUBS]:
            if st < done:
                continue                                  # inside a stub already rewritten
            if time.monotonic() > stop:
                log.info("demutate: time limit reached, analysing the file as it is")
                return []
            va = base + s["va"] + st
            res = emu.run(va)
            if not res:
                continue
            delta, tgt, ret, end = res
            if end - va > BACK:
                continue
            if delta == 16 and ret == end:
                kind = "call"                             # the return address it pushed is right after it
            elif delta == 8 and not (s is own and ret == end):
                kind = "jmp"
            else:
                continue
            if tgt >= _SENTINEL and kind == "call":
                code = b"\xff\x15" + struct.pack("<i", base + tgt - _SENTINEL - end)
                kind = "import"
            elif kind == "call" and base <= tgt < base + info["size"] and in_exec(tgt - base):
                code = b"\xe8" + struct.pack("<i", tgt - end)
            elif base <= tgt < base + info["size"] and in_exec(tgt - base):
                if end - va >= 5:                        # a jump: first, the rest never runs
                    out.append((s["raw"] + st, b"\xe9" + struct.pack("<i", tgt - (va + 5)) + b"\xcc" * (end - va - 5),
                                kind))
                    done = st + end - va
                continue
            else:
                continue
            length = end - va
            if length < len(code):
                continue
            # a call last, so its return address is still the byte after the stub
            out.append((s["raw"] + st, b"\x90" * (length - len(code)) + code, kind))
            done = st + length
    return out


def _all(buf: bytes, pat: bytes) -> list[int]:
    out, i = [], buf.find(pat)
    while i >= 0:
        out.append(i)
        i = buf.find(pat, i + 1)
    return out


_CACHE: dict[str, tuple[Path | None, dict[str, int]]] = {}
_DIR: tempfile.TemporaryDirectory | None = None


def patched(path: Path) -> tuple[Path | None, dict[str, int]]:
    """A copy of ``path`` with its call / jump stubs rewritten, and how many of each; (None, {}) when the
    file has none. Cached for the process (the same file is analysed, then decompiled on demand)."""
    global _DIR
    if Path(path).stat().st_size > MAX_FILE:
        return None, {}
    data = Path(path).read_bytes()
    key = hashlib.sha256(data).hexdigest()
    if key in _CACHE and (_CACHE[key][0] is None or _CACHE[key][0].is_file()):
        return _CACHE[key]
    ps = patches(data)
    counts: dict[str, int] = {}
    for _o, _b, k in ps:
        counts[k] = counts.get(k, 0) + 1
    if sum(counts.values()) < 3:                          # a ret that happens to fit: not an obfuscator
        _CACHE[key] = (None, {})
        return _CACHE[key]
    buf = bytearray(data)
    for o, b, _k in ps:
        buf[o:o + len(b)] = b
    if _DIR is None:
        _DIR = tempfile.TemporaryDirectory(prefix="dtx-demut-")
    out = Path(_DIR.name) / f"{key[:16]}{Path(path).suffix or '.exe'}"
    out.write_bytes(bytes(buf))
    _CACHE[key] = (out, counts)
    return _CACHE[key]
