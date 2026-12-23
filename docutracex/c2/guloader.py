"""GuLoader (CloudEyE): the shellcode its installer leaves in a data file, and the strings that shellcode builds.

Three layers, read from the bytes:

1. The body of the shellcode is XORed with one dword. Its commonest byte is zero, so the commonest byte of each of the four
   columns is the key.
2. Each string is written dword by dword — ``mov [edx], imm`` and then ``xor`` / ``add`` / ``sub`` / ``rol`` / ``not`` … on it
   with more constants, among jumps and instructions that do nothing. The constants are folded; the code is only disassembled.
3. The strings are under a key of some fifty bytes that is in the body. The names of the libraries every build loads
   (``wininet.dll``…) give its first bytes, and those say where it is.

The address it downloads from has its first letters changed (``Kosts…`` for ``https://``); the fifth one tells which of the
two it is. What it downloads is encrypted with another key it builds in the same way, given here too."""

from __future__ import annotations

import re
import struct
from typing import Any

MIN_SIZE = 16 * 1024
MAX_SIZE = 4 * 1024 * 1024
_WINDOW = 16 * 1024
_STORE = re.compile(rb"\xc7[\x00-\x03\x06\x07]")                 # mov dword [reg], imm32
_NAMES = tuple(t.encode("utf-16-le") for t in ("wininet.dll", "KERNELBASE.DLL", "kernelbase.dll", "mshtml.dll", "advapi32", "psapi.dll",
                                               "shell32", "Msi.dll", "\\System32\\", "windir=", "user32"))
_MASK = 0xFFFFFFFF


def body_key(data: bytes) -> bytes:
    """The dword the body is XORed with, or b"" when the data does not look like code under one."""
    import numpy as np
    seen: dict[bytes, int] = {}
    for at in range(0, len(data) - _WINDOW + 1, _WINDOW):
        t = np.frombuffer(data[at:at + _WINDOW], dtype=np.uint8).reshape(-1, 4)
        columns = [np.bincount(t[:, i], minlength=256) for i in range(4)]
        if all(0.035 < c.max() / len(t) < 0.3 for c in columns):
            k = bytes(int(c.argmax()) for c in columns)
            seen[k] = seen.get(k, 0) + 1
    if not seen:
        return b""
    key = max(seen, key=lambda k: seen[k])
    return key if seen[key] >= max(2, len(data) // _WINDOW // 4) else b""


def _rol(v: int, n: int) -> int:
    n &= 31
    return ((v << n) | (v >> (32 - n))) & _MASK if n else v


def _dword(md: Any, x: bytes, at: int) -> tuple[int, bool, int]:
    """(value, does another one follow, where) of the dword built from ``mov [reg], imm`` at ``at``."""
    from capstone import x86
    value: int | None = None
    reg, moved = 0, 0
    for _ in range(120):
        ins = next(md.disasm(x[at:at + 16], at), None)
        if ins is None:
            break
        ops, m = ins.operands, ins.mnemonic
        k = ops[1].imm & _MASK if len(ops) > 1 and ops[1].type == x86.X86_OP_IMM else None
        plain = ops and ops[0].type == x86.X86_OP_MEM and ops[0].size == 4 and not ops[0].mem.disp and not ops[0].mem.index
        if m == "mov" and plain and k is not None and (value is None or ops[0].mem.base == reg):
            if value is not None:
                return value, moved == 4, at
            value, reg = k, ops[0].mem.base
        elif plain and ops[0].mem.base == reg and value is not None and m not in ("cmp", "test", "push"):
            if k is None and m not in ("not", "neg", "inc", "dec"):
                break
            value = {"xor": lambda v: v ^ k, "add": lambda v: v + k, "sub": lambda v: v - k, "rol": lambda v: _rol(v, k),
                     "ror": lambda v: _rol(v, -k), "not": lambda v: ~v, "neg": lambda v: -v, "inc": lambda v: v + 1,
                     "dec": lambda v: v - 1}.get(m, lambda v: v)(value) & _MASK          # noqa: B023
        elif ops and ops[0].type == x86.X86_OP_REG and ops[0].reg == reg:
            if m in ("add", "sub") and k is not None:
                moved = (moved + (k if m == "add" else -k)) & _MASK
            elif m in ("inc", "dec"):
                moved = (moved + (1 if m == "inc" else -1)) & _MASK
            elif not (m in ("cmp", "test", "push") or m in ("mov", "xchg", "lea") and len(set(ins.op_str.strip("]").split(", "))) == 1
                      or m == "lea" and ops[1].mem.base == reg and not ops[1].mem.disp and not ops[1].mem.index):
                break
        elif m == "jmp" and ops[0].type == x86.X86_OP_IMM and at < ops[0].imm < min(len(x), at + 0x1000):
            at = ops[0].imm                                          # over some garbage
            continue
        elif m in ("jmp", "ret", "call", "int3", "leave", "pop"):
            break
        at += ins.size
    return value or 0, False, at


def built(x: bytes) -> list[bytes]:
    """The data the code writes dword by dword, one block per string: ``[size][bytes]``."""
    try:
        import capstone
    except ImportError:
        return []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    done: set[int] = set()
    out = []
    for m in _STORE.finditer(x):
        at = m.start()
        if at in done:
            continue
        block = b""
        while True:
            done.add(at)
            value, more, at = _dword(md, x, at)
            block += struct.pack("<I", value)
            if not more or at in done or len(block) > 0x4000:
                break
        for i in range(0, min(len(block) - 4, 16), 4):                # another store can come right before
            n = struct.unpack_from("<I", block, i)[0]
            if 4 < n <= len(block) - i - 4 < n + 4:
                out.append(block[i + 4:i + 4 + n])
                break
    return out


def _string_key(x: bytes, blocks: list[bytes]) -> bytes:
    """The key of the strings: found by the first bytes that a known name gives; its length, by what then reads as text."""
    for b in blocks:
        for name in _NAMES:
            if len(b) not in (len(name), len(name) + 2) or len(b) < 12:
                continue
            at = x.find(bytes(p ^ q for p, q in zip(b[:12], name[:12], strict=True)))
            if at < 0:
                continue
            longest = [c for c in sorted(blocks, key=len, reverse=True) if 40 < len(c) < 400]
            sizes = [n for n in range(16, 256) if len(x) >= at + n]
            score = {n: sum(bool(_text(c, x[at:at + n])) for c in longest) for n in sizes}
            best = max(score.values(), default=0)
            return x[at:at + next((n for n in sizes if score[n] == best and best), 64)]
    return b""


def _text(b: bytes, key: bytes) -> str:
    raw = bytes(c ^ key[i % len(key)] for i, c in enumerate(b))
    for enc in ("utf-16-le", "ascii"):
        try:
            s = raw.decode(enc).rstrip("\0")
        except UnicodeDecodeError:
            continue
        if s and all(" " <= c <= "~" for c in s):
            return s
    return ""


def address(s: str) -> str:
    """The address behind the changed first letters, or ""."""
    m = re.match(r"^[A-Za-z]{4}(?:s[A-Za-z]{3}|(?!s)[A-Za-z]{3})((?:[\w\-]+\.)+[\w\-]+(?::\d+)?/\S+)$", s)
    return ("https://" if s[4] == "s" else "http://") + m[1] if m else s if re.match(r"^https?://[\w.\-]+/", s) else ""


def guloader(data: bytes) -> dict[str, Any] | None:
    if not MIN_SIZE <= len(data) <= MAX_SIZE or data[:2] in (b"MZ", b"PK"):
        return None
    key = body_key(data)
    if not key:
        return None
    from ..resolve.padkey import xor
    body = xor(data, key)
    if len(_STORE.findall(body)) < 100:
        return None
    blocks = built(body)
    names = _string_key(body, blocks)
    if not names:
        return None
    strings = [t for t in (_text(b, names) for b in blocks) if t]
    if len(strings) < 6:
        return None
    urls = list(dict.fromkeys(u for u in map(address, strings) if u))
    agent = next((s for s in strings if s.startswith("Mozilla/")), "")
    unlock = next((b for b in sorted(blocks, key=len, reverse=True) if len(b) >= 400), b"")
    return {"family": "GuLoader", "kind": "loader" if urls else "indicators", "confidence": "high",
            "method": "XOR of the body with a dword, constants folded, strings under a key of the body",
            "summary": {**({"C2": urls} if urls else {}), **({"User agent": agent} if agent else {}),
                        **({"Key of what it downloads": f"{len(unlock)} bytes (XOR)"} if unlock else {}),
                        "Key of the body": key.hex(), "Strings": strings[:60]},
            "c2": list(dict.fromkeys(re.sub(r"^https?://|[:/].*$", "", u) for u in urls)),
            "fields": {**{f"url {i}": u for i, u in enumerate(urls, 1)}, "user_agent": agent, "payload_key": unlock.hex(),
                       "strings": strings[:200]}}
