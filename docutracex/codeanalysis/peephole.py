"""Fold the instruction-level tricks of code obfuscators back into the instruction they replaced.

Alcatraz (and obfuscators like it) mutate each instruction of the code they move into a section of their
own, keeping the flags with ``pushf`` / ``popf`` around the extra arithmetic:

- ``lea r, [rip + X]`` → ``lea r, [rip + X + K] ; pushf ; sub r, K ; popf``: the address of a string or a
  global no longer points at it, so neither a disassembler nor a decompiler links the code to its data;
- ``mov r32, imm`` → ``mov r32, A ; pushf ; not r ; add r, B ; xor r, C ; rol r, D ; popf …``: the
  constant is computed at run time;
- ``call [rip + slot]`` → ``jmp $-1`` then the call's bytes, overlapping (``eb ff 15 …``): disassemblers
  that decode straight through see garbage instead of the import call.

Each shape is matched byte for byte (fixed encodings, same register throughout) and folded: the ``lea``
gets its real displacement, the ``mov`` its final value, the ``jmp $-1`` becomes a ``nop``; the bytes
left over become ``nop`` so nothing moves. Pure byte arithmetic — nothing is run.
"""

from __future__ import annotations

import struct

_PUSHF = (b"\x66\x9c", b"\x9c")
_POPF = (b"\x66\x9d", b"\x9d")
M32 = 0xFFFFFFFF


def _flags(buf: bytes, at: int, pats: tuple[bytes, ...]) -> int:
    """Length of the pushf / popf at ``at`` (0 when there is none)."""
    for p in pats:
        if buf.startswith(p, at):
            return len(p)
    return 0


def _rex_reg(buf: bytes, at: int) -> tuple[int, int]:
    """(REX.B bit, length of a 41 prefix) for the 32-bit register forms."""
    return (8, 1) if buf[at] == 0x41 else (0, 0)


def _lea(buf: bytes, i: int) -> tuple[int, bytes] | None:
    """lea r64, [rip + X] ; pushf ; sub|add r64, imm32 ; popf → lea r64, [rip + X ∓ imm]."""
    rex, op, modrm = buf[i], buf[i + 1], buf[i + 2]
    if rex not in (0x48, 0x4C) or op != 0x8D or modrm & 0xC7 != 0x05:
        return None
    reg = ((rex & 4) << 1) | ((modrm >> 3) & 7)
    disp = struct.unpack_from("<i", buf, i + 3)[0]
    j = i + 7
    f = _flags(buf, j, _PUSHF)
    if not f:
        return None
    j += f
    r2 = buf[j] if j < len(buf) else 0
    if r2 not in (0x48, 0x49):
        return None
    base = (r2 & 1) << 3
    if buf[j + 1] == 0x81 and buf[j + 2] & 0xF8 in (0xE8, 0xC0) and base | (buf[j + 2] & 7) == reg:
        k = struct.unpack_from("<i", buf, j + 3)[0]
        sign = -1 if buf[j + 2] & 0xF8 == 0xE8 else 1
        j += 7
    elif reg == 0 and r2 == 0x48 and buf[j + 1] in (0x2D, 0x05):
        k = struct.unpack_from("<i", buf, j + 2)[0]
        sign = -1 if buf[j + 1] == 0x2D else 1
        j += 6
    else:
        return None
    g = _flags(buf, j, _POPF)
    if not g:
        return None
    j += g
    new = disp + sign * k
    if not -(1 << 31) <= new < (1 << 31):
        return None
    return j - i, bytes(buf[i:i + 3]) + struct.pack("<i", new) + b"\x90" * (j - i - 7)


def _op32(buf: bytes, j: int, reg: int, v: int) -> tuple[int, int] | None:
    """One 32-bit not / neg / add / sub / xor / rol / ror on ``reg``: (bytes, new value)."""
    hi, pre = _rex_reg(buf, j)
    j2 = j + pre
    if j2 + 1 >= len(buf):
        return None
    op, m = buf[j2], buf[j2 + 1]
    if (hi | (m & 7)) == reg and pre == (1 if reg >= 8 else 0):
        if op == 0xF7 and m & 0xF8 == 0xD0:
            return pre + 2, ~v & M32
        if op == 0xF7 and m & 0xF8 == 0xD8:
            return pre + 2, -v & M32
        if op == 0x81 and m & 0xF8 in (0xC0, 0xE8, 0xF0):
            imm = struct.unpack_from("<I", buf, j2 + 2)[0]
            res = {0xC0: v + imm, 0xE8: v - imm, 0xF0: v ^ imm}[m & 0xF8]
            return pre + 6, res & M32
        if op == 0xC1 and m & 0xF8 in (0xC0, 0xC8):
            n = buf[j2 + 2] & 31
            if m & 0xF8 == 0xC0:
                res = ((v << n) | (v >> (32 - n))) & M32 if n else v
            else:
                res = ((v >> n) | (v << (32 - n))) & M32 if n else v
            return pre + 3, res
    if reg == 0 and pre == 0 and op in (0x05, 0x2D, 0x35):
        imm = struct.unpack_from("<I", buf, j2 + 1)[0]
        return 5, {0x05: v + imm, 0x2D: v - imm, 0x35: v ^ imm}[op] & M32
    return None


def _mov(buf: bytes, i: int) -> tuple[int, bytes] | None:
    """mov r32, imm ; (pushf ; arithmetic on r ; popf)+ → mov r32, value."""
    hi, pre = _rex_reg(buf, i)
    op = buf[i + pre]
    if not 0xB8 <= op <= 0xBF:
        return None
    reg = hi | (op - 0xB8)
    v = struct.unpack_from("<I", buf, i + pre + 1)[0]
    j = end = i + pre + 5
    folded = 0
    while j < len(buf) - 8:
        f = _flags(buf, j, _PUSHF)
        if not f:
            break
        k = j + f
        ops, w = 0, v
        while True:
            r = _op32(buf, k, reg, w)
            if not r:
                break
            k += r[0]
            w = r[1]
            ops += 1
        g = _flags(buf, k, _POPF)
        if not ops or not g:
            break                                         # not a whole block: its value is not taken
        v = w
        j = end = k + g
        folded += ops
    if not folded:
        return None
    return end - i, bytes(buf[i:i + pre + 1]) + struct.pack("<I", v) + b"\x90" * (end - i - pre - 5)


def patches(raw: bytes, file_offset: int, rva: int = 0, iat: tuple[int, int] = (0, 0)) -> list[tuple[int, bytes, str]]:
    """(file offset, new bytes, kind) for the folded shapes in one section's raw bytes (at ``rva``); kind
    is lea / constant / overlap. An overlap is only taken when the hidden call reads an import-table slot
    (``iat``: RVA, size), so two bytes that merely look like one inside an immediate are left alone."""
    out: list[tuple[int, bytes, str]] = []
    i, n = 0, len(raw) - 16
    while i < n:
        b = raw[i]
        if b in (0x48, 0x4C) and raw[i + 1] == 0x8D:
            r = _lea(raw, i)
            if r:
                out.append((file_offset + i, r[1], "lea"))
                i += r[0]
                continue
        if 0xB8 <= b <= 0xBF or (b == 0x41 and 0xB8 <= raw[i + 1] <= 0xBF):
            r = _mov(raw, i)
            if r:
                out.append((file_offset + i, r[1], "constant"))
                i += r[0]
                continue
        if (b == 0xEB and raw[i + 1] == 0xFF and raw[i + 2] in (0x15, 0x25) and iat[1]
                and iat[0] <= rva + i + 7 + struct.unpack_from("<i", raw, i + 3)[0] < iat[0] + iat[1]):
            out.append((file_offset + i, b"\x90", "overlap"))         # jmp $-1 into call / jmp [rip+slot]
            i += 1
            continue
        i += 1
    return out
