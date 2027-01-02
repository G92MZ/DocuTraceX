"""Which function of a Go program uses each text: from the bytes of its code, without a disassembler, in x86, x64, ARM and ARM64.

A Go text is a pointer and a length. The code has the pointer (in the instruction, or beside the code in ARM) and the length as a number a
few bytes away; a variable of the package has both in the data, and the code has the address of the variable, or of a list of them. Only the functions written
by the author are read: the library of Go and the public packages have hundreds of addresses of their own."""

from __future__ import annotations

import re
import struct
from typing import Any

from . import binfmt

MAX_CODE = 24 * 1024 * 1024           # of the author's own functions
MAX_FUNCTIONS = 40_000
MAX_LEN = 400
MAX_LIST = 200
_SHOWN = re.compile(rb"[\x20-\x7e]+")
_PUBLIC = re.compile(r"^(?:vendor/|[a-z0-9-]+(?:\.[a-z0-9-]+)+/)")          # github.com/…, golang.org/…, vendor/…


def own(fn: dict[str, Any], module: str = "") -> bool:
    """Written by the author: ``main``, the packages of its module, or (Garble) the ones whose name says nothing."""
    n = fn["name"]
    if not fn.get("user", True) or n.startswith(("type:", "type..", "go:", "go.", "_cgo", "x_cgo", "_")):
        return False
    return bool(module) and n.startswith(module.rstrip("/") + "/") or not _PUBLIC.match(n)


def module_of(ident: dict[str, Any]) -> str:
    """The path that the packages of the program start with."""
    bi = ident.get("buildinfo") or {}
    return (bi.get("main") or {}).get("path") or bi.get("path") or ""


def _pointers(code: bytes, va: int, machine: str) -> list[tuple[int, int]]:
    """(position in the code, address) of everything in it that can be an address."""
    import numpy as np
    n = len(code)
    if machine in ("x86", "x64"):
        if n < 8:
            return []
        raw = np.frombuffer(code, dtype=np.uint8).astype(np.int64)
        words = raw[:-3] | raw[1:-2] << 8 | raw[2:-1] << 16 | raw[3:] << 24
        if machine == "x86":
            return list(enumerate(words.tolist()))
        words = np.where(words >= 1 << 31, words - (1 << 32), words)
        # lea/mov reg, [rip+n]: REX.W, 8D or 8B, and a ModRM that says "from here"
        at = np.flatnonzero((raw[:-6] & 0xF8 == 0x48) & np.isin(raw[1:-5], (0x8D, 0x8B)) & (raw[2:-4] & 0xC7 == 5)) + 3
        return [(i, va + i + 4 + int(words[i])) for i in at.tolist() if i < len(words)]
    words = np.frombuffer(code[:n & ~3], dtype="<u4").tolist()
    if machine == "arm":
        return [(4 * i, w) for i, w in enumerate(words)]                    # the addresses are kept beside the code
    out = []
    page: dict[int, int] = {}
    for i, w in enumerate(words):                                           # ADRP x, page … ADD / LDR x, [x, #n]
        if w & 0x9F000000 == 0x90000000:
            imm = (w >> 5 & 0x7FFFF) << 2 | w >> 29 & 3
            imm -= (imm >> 20 & 1) << 21
            page[w & 31] = ((va + 4 * i) & ~0xFFF) + (imm << 12)
        elif w & 0xFFC00000 == 0x91000000 and (w >> 5 & 31) in page:
            out.append((4 * i, page[w >> 5 & 31] + (w >> 10 & 0xFFF)))
        elif w & 0xFFC00000 == 0xF9400000 and (w >> 5 & 31) in page:
            out.append((4 * i, page[w >> 5 & 31] + (w >> 10 & 0xFFF) * 8))
    return out


def _lengths(code: bytes, at: int, machine: str) -> list[int]:
    """The small numbers that the instructions around a pointer have, the closest first."""
    out: list[int] = []
    if machine in ("x86", "x64"):
        for d in (*range(4, 28), *range(-4, -20, -1)):
            if 0 <= at + d <= len(code) - 4:
                v = struct.unpack_from("<I", code, at + d)[0]
                if 3 < v <= MAX_LEN:
                    out.append(v)
    else:
        for d in (*range(4, 24, 4), *range(-4, -20, -4)):
            if 0 <= at + d <= len(code) - 4:
                w = struct.unpack_from("<I", code, at + d)[0]
                v = w >> 5 & 0xFFFF if w & 0xFFE00000 in (0xD2800000, 0x52800000) else (w >> 10 & 0xFFF if w & 0xFFC003E0 in (0xB20003E0, 0x320003E0) else 0)
                if 3 < v <= MAX_LEN:
                    out.append(v)
    return list(dict.fromkeys(out))


def _calls(code: bytes, va: int, machine: str) -> set[int]:
    import numpy as np
    if machine in ("x86", "x64"):
        if len(code) < 5:
            return set()
        raw = np.frombuffer(code, dtype=np.uint8).astype(np.int64)
        at = np.flatnonzero(raw[:-4] == 0xE8)
        rel = raw[at + 1] | raw[at + 2] << 8 | raw[at + 3] << 16 | raw[at + 4] << 24
        rel = np.where(rel >= 1 << 31, rel - (1 << 32), rel)
        return set((va + at + 5 + rel).tolist())
    words = np.frombuffer(code[:len(code) & ~3], dtype="<u4").astype(np.int64)
    bits, mask, op, ahead = (24, 0x0F000000, 0x0B000000, 8) if machine == "arm" else (26, 0xFC000000, 0x94000000, 0)
    at = np.flatnonzero(words & mask == op)
    rel = words[at] & (1 << bits) - 1
    rel = np.where(rel >= 1 << bits - 1, rel - (1 << bits), rel)
    return set((va + at * 4 + ahead + rel * 4).tolist())


def texts(data: bytes, functions: list[dict[str, Any]], wanted: re.Pattern[str], module: str = "", only: re.Pattern[str] | None = None,
          shortest: bool = False) -> list[dict[str, Any]]:
    """[{text, function, address, calls}] of the texts that match ``wanted`` whole, in the author's functions. ``calls``: what the function calls
    directly, by name; ``module``: the path of the program's module; ``only``: just these functions;
    ``shortest``: of the numbers near a pointer, the least that gives a match, and whole lists
    (for words looked for inside a text; what is beside a variable may be of another function)."""
    binf = binfmt.parse(data)
    machine = {"386": "x86", "amd64": "x64", "arm": "arm", "arm64": "arm64"}.get(binf.arch, "")
    if not machine or binf.big_endian:
        return []
    ps = 8 if machine in ("x64", "arm64") else 4
    fmt = "<QQ" if ps == 8 else "<II"
    names = {f["start"]: f["name"] for f in functions}
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    left = MAX_CODE

    def read(va: int, n: int) -> str:
        off = binf.va_to_off(va)
        if off is None or n <= 0 or off + n > len(data):
            return ""
        raw = data[off:off + n]
        return raw.decode("ascii") if _SHOWN.fullmatch(raw) else ""
    low = min((s.va for s in binf.sections if s.va), default=0)
    top = max((s.va + s.size for s in binf.sections), default=0)
    for f in [f for f in functions if own(f, module) and (only is None or only.search(f["name"]))][:MAX_FUNCTIONS]:
        size = f["end"] - f["start"]
        off = binf.va_to_off(f["start"])
        if off is None or not 0 < size <= 1 << 20 or left < size:
            continue
        left -= size
        code = data[off:off + size]
        found: list[tuple[int, str]] = []
        for at, va in _pointers(code, f["start"], machine):
            if not low <= va < top:
                continue
            head = binf.va_to_off(va)
            if head is None:
                continue
            for n in sorted(_lengths(code, at, machine)) if shortest else _lengths(code, at, machine):
                s = read(va, n)
                if s and wanted.fullmatch(s):
                    found.append((f["start"] + at, s))
                    break
            else:
                for k in range(0 if va % ps else MAX_LIST if shortest else 1):      # a variable, or a list of them: a pointer and a length each
                    if head + 2 * ps * (k + 1) > len(data):
                        break
                    ptr, n = struct.unpack_from(fmt, data, head + 2 * ps * k)
                    if not (0 < n <= MAX_LEN and low <= ptr < top):
                        break
                    s = read(ptr, n) if n > 3 else ""
                    if s and wanted.fullmatch(s):
                        found.append((f["start"] + at, s))
        if not found:
            continue
        called = sorted({names[t] for t in _calls(code, f["start"], machine) if t in names})
        for at, s in found:
            if (f["name"], s) not in seen and len(out) < 2000:
                seen.add((f["name"], s))
                out.append({"text": s, "function": f["name"], "address": at, "calls": called})
    return out
