"""Compiler-level code obfuscation seen in an x64 PE's own code, without disassembling it.

Obfuscators that rewrite the code itself (OLLVM, xVMP, binprotect and their kin) add no section and leave no
name: the program has the layout of a normal build. What they leave is the shape of the code, function by
function (the function bounds come from the exception directory, .pdata):

* control-flow flattening — a dispatcher that compares a state variable against many random 32-bit
  constants (``cmp reg, imm32``): a dozen or more in one function, where compiled code has two or three;
* opaque predicates / bogus control flow — ``x * (x + 1) & 1`` style tests, many ``and reg, 1`` in one function;
* a binary rewritten after linking — the code section's raw size is not a multiple of the file alignment, which
  no linker writes (binprotect rewrites the whole program that way);
* an embedded bytecode interpreter — one function that dispatches through register jumps (``jmp reg``) and
  tests opcode bits (``and reg, 1``): the virtual machine a code virtualiser (xVMP) builds into the program.

The bytes are matched as instruction encodings, not disassembled: a count can include a few false matches
inside other instructions, so every threshold is far above what clean compiler output reaches. Calibrated on a
corpus of clean and protected builds (OLLVM, xVMP, binprotect, VMProtect, CodeVirtualizer, Alcatraz, Perses,
es3n1n/obfuscator): no clean build and no other protector reaches them.
"""

from __future__ import annotations

import re
import struct
from typing import Any

MAX_CODE = 16 << 20            # bytes of code looked at
MAX_FUNCS = 50000
MAX_ENTRIES = 2000             # function addresses reported per technique
FLAT_CMP = 12                  # random cmp imm32 in one function: flattening dispatcher …
FLAT_PER_KB = 10               # … packed tight (a big switch of compiled code spreads them out: 3–6 per KB)
OPAQUE_AND1 = 10               # and reg, 1 in one function, next to a dispatcher
VM_AND1, VM_JMPREG, VM_SIZE = 8, 3, 8192    # interpreter: opcode-bit tests, register jumps, its own size

# cmp r32/r64, imm32 (81 /7) and cmp eax, imm32 (3D)
_CMP = re.compile(rb"(?:[\x40-\x4f]?\x81[\xf8-\xff]|\x3d)(.{4})", re.S)
# and r32/r64, 1 (83 /4 ib) and and al, 1 (24 01)
_AND1 = re.compile(rb"(?:[\x40-\x4f]?\x83[\xe0-\xe7]\x01|\x24\x01)")
# the same test written as test r8, 1 (F6 /0 ib) / test al, 1 (A8 01), as clang often emits it
_BIT1 = re.compile(rb"(?:[\x40-\x4f]?\x83[\xe0-\xe7]\x01|\x24\x01|[\x40-\x4f]?\xf6[\xc0-\xc7]\x01|\xa8\x01)")
# jmp r64 (FF /4 with mod=11)
_JMPREG = re.compile(rb"[\x40-\x4f]?\xff[\xe0-\xe7]")


def _random32(b: bytes) -> int | None:
    v = int.from_bytes(b, "little")
    if v < 0x10000 or v > 0xFFFF0000:
        return None
    return v if len({(v >> (4 * i)) & 0xF for i in range(8)}) >= 5 else None


def _functions(data: bytes) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int, int, bool]]]:
    """(.pdata function ranges as (file offset start, end, RVA), sections) of a PE32+; ([], []) when none."""
    try:
        if data[:2] != b"MZ":
            return [], []
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, pe + 24)[0] != 0x20B:
            return [], []
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt = pe + 24
        exc_rva, exc_size = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
        sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
        secs = []
        for i in range(nsec):
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, sh + 40 * i + 8)
            chars = struct.unpack_from("<I", data, sh + 40 * i + 36)[0]
            secs.append((va, max(vsize, rsize), raw, rsize, bool(chars & 0x20000000)))

        def off(rva: int) -> int | None:
            for va, size, raw, rsize, _x in secs:
                if va <= rva < va + size and rva - va < rsize:
                    return raw + rva - va
            return None
        o = off(exc_rva) if exc_rva and exc_size else None
        if o is None:
            return [], secs
        code = next((s for s in secs if s[4]), None)          # the program's own code: the first code section
        out = []
        for i in range(min(exc_size // 12, MAX_FUNCS)):
            b, e, _u = struct.unpack_from("<III", data, o + 12 * i)
            if code and code[0] <= b < e <= code[0] + code[1]:
                fo = off(b)
                if fo is not None:
                    out.append((fo, fo + (e - b), b))
        return out, secs
    except (struct.error, IndexError):
        return [], []


def _unaligned_code(data: bytes) -> bool:
    """A code section whose raw size is not a multiple of FileAlignment: no linker writes that."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt = pe + 24
        fa = struct.unpack_from("<I", data, opt + 36)[0]
        sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
        if not fa or fa & (fa - 1):
            return False
        for i in range(nsec):
            rsize = struct.unpack_from("<I", data, sh + 40 * i + 16)[0]
            chars = struct.unpack_from("<I", data, sh + 40 * i + 36)[0]
            if chars & 0x20000000 and rsize and rsize % fa:
                return True
        return False
    except (struct.error, IndexError):
        return False


def scan(data: bytes) -> dict[str, Any]:
    """{techniques: [{id, label, functions, detail}], functions}: what the program's own code shows."""
    funcs, _secs = _functions(data)
    stats = {"flat": 0, "opaque": 0, "vm": 0}
    where: dict[str, list[int]] = {"flat": [], "opaque": [], "vm": []}      # RVAs of the functions counted
    peak = {"flat": 0, "opaque": 0, "vm": 0}
    seen = 0
    for start, end, rva in funcs:
        if seen > MAX_CODE:
            break
        body = data[start:end]
        seen += len(body)
        if len(body) < 64:
            continue
        cmps = sum(1 for m in _CMP.finditer(body) if _random32(m.group(1)) is not None)
        and1 = len(_AND1.findall(body))
        flat = cmps >= FLAT_CMP and cmps * 1024 >= FLAT_PER_KB * len(body)
        if flat:
            stats["flat"] += 1
            where["flat"].append(rva)
            peak["flat"] = max(peak["flat"], cmps)
            bits = len(_BIT1.findall(body))
            if bits >= OPAQUE_AND1:
                stats["opaque"] += 1
                where["opaque"].append(rva)
                peak["opaque"] = max(peak["opaque"], bits)
        elif len(body) >= VM_SIZE and and1 >= VM_AND1 and len(_JMPREG.findall(body)) >= VM_JMPREG:
            stats["vm"] += 1
            where["vm"].append(rva)
    tech = []
    if stats["flat"]:
        tech.append({"id": "flattening", "label": "control-flow flattening", "functions": stats["flat"], "entries": where["flat"][:MAX_ENTRIES],
                     "detail": f"{stats['flat']} function(s) dispatch on a state variable compared with many random "
                               f"32-bit constants (up to {peak['flat']} in one), as OLLVM's -fla and its kin do"})
    if stats["opaque"]:
        tech.append({"id": "opaque_predicates", "label": "opaque predicates (bogus control flow)",
                     "functions": stats["opaque"], "entries": where["opaque"][:MAX_ENTRIES],
                     "detail": f"{stats['opaque']} flattened function(s) full of always-true / always-false tests "
                               f"(up to {peak['opaque']} 'x & 1' parity tests), as OLLVM's -bcf does"})
    if stats["vm"]:
        tech.append({"id": "interpreter", "label": "embedded bytecode interpreter (code virtualised into the program)",
                     "functions": stats["vm"], "entries": where["vm"][:MAX_ENTRIES],
                     "detail": f"{stats['vm']} function(s) are each a bytecode interpreter (register-jump dispatch, "
                               "opcode-bit tests) — functions virtualised into the program, as xVMP does: what they "
                               "do is seen in Dynamic"})
    if _unaligned_code(data):
        tech.append({"id": "rewritten", "label": "binary rewritten after linking", "functions": 0,
                     "detail": "the code section's raw size is not a multiple of the file alignment, which no linker "
                               "writes: a tool rewrote the program (as binprotect does, with opaque predicates, "
                               "mixed boolean-arithmetic and flattening)"})
    return {"techniques": tech, "functions": len(funcs)}
