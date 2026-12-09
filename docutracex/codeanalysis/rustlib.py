"""Rust: the standard library and the crates apart from the author's code, in stripped binaries.

A release Rust binary without symbols is thousands of ``fcn.*`` functions, most of
them the standard library (std / core / alloc and what std vendors: gimli, addr2line,
miniz_oxide…) and the crates the author pulled in. They are told apart by what rustc
leaves in every function that can panic: a ``core::panic::Location`` — pointer to the
source path, its length, line and column — whose path says whose code it is:

* ``/rustc/<commit>/library/{std,core,alloc,…}/…`` or ``/rust/deps/<crate>-<ver>/…`` →
  the standard library;
* ``…/.cargo/registry/src/<index>/<crate>-<ver>/…`` or ``…/.cargo/git/checkouts/<repo>-<hash>/…``
  → that crate;
* any other ``….rs`` (``src/main.rs``, ``C:\\Users\\dev\\agent\\src\\net.rs``) → the author.

A function with no path of its own takes the origin of its callers when they all agree
on a library (std helpers called only from std). The author's functions — and those
nothing says anything about — stay "user" code: ranked, decompiled, shown first; the
library ones are labelled and left out of the automatic decompilation.
"""

from __future__ import annotations

import re
import struct
from typing import Any

_STD = re.compile(r"(?:^|[\\/])rustc[\\/](?:[0-9a-f]{40}|\d+\.\d+\.\d+)[\\/]library[\\/]([A-Za-z_]+)[\\/]"
                  r"|^[\\/]rust[\\/]deps[\\/]([A-Za-z0-9_\-]+?)-\d+\.\d+\.\d+[\\/]"
                  r"|(?:^|[\\/])\.rustup[\\/]toolchains[\\/][^\\/]+[\\/]lib[\\/]rustlib[\\/]src[\\/]rust[\\/]library[\\/]"
                  r"([A-Za-z_]+)[\\/]")
_CRATE = re.compile(r"[\\/]\.cargo[\\/]registry[\\/]src[\\/][^\\/]+[\\/]([A-Za-z0-9_\-]+?)-\d+\.\d+\.\d+[^\\/]*[\\/]"
                    r"|[\\/]\.cargo[\\/]git[\\/]checkouts[\\/]([A-Za-z0-9_\-]+)-[0-9a-f]{6,16}[\\/]")
MARKERS = (b"/rustc/", b"\\rustc\\", b".cargo/registry", b".cargo\\registry", b"/rust/deps/")


def is_rust(data: bytes) -> bool:
    return any(m in data for m in MARKERS)


def origin(path: str) -> str | None:
    """'std' / 'crate:<name>' / 'author' for a source path, None when it is not one."""
    if not path.endswith(".rs"):
        return None
    if _STD.search(path):
        return "std"
    m = _CRATE.search(path)
    if m:
        return "crate:" + (m.group(1) or m.group(2))
    return "author"


def _elf_relative(data: bytes) -> dict[int, int]:
    """ELF64 x86-64 / AArch64 ``R_*_RELATIVE`` relocations: {address: value}. In a PIE binary the pointer inside a
    ``Location`` is 0 in the file and filled in by the loader from these."""
    out: dict[int, int] = {}
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return out
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)
    machine, = struct.unpack_from("<H", data, 0x12)
    relative = {62: 8, 183: 1027}.get(machine)
    if not relative or not shoff or shentsize < 64:
        return out
    for i in range(min(shnum, 512)):
        base = shoff + i * shentsize
        if base + 64 > len(data):
            break
        sh_type, = struct.unpack_from("<I", data, base + 4)
        off, size, entsize = struct.unpack_from("<QQ", data, base + 24) + struct.unpack_from("<Q", data, base + 56)
        if sh_type != 4 or entsize != 24:                    # SHT_RELA
            continue
        for k in range(off, min(off + size, len(data)) - 23, 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", data, k)
            if r_info & 0xFFFFFFFF == relative:
                out[r_off] = r_add
            if len(out) > 2_000_000:
                return out
    return out


_RELOCS: dict[int, dict[int, int]] = {}


def location_path(reader: Any, va: int) -> str | None:
    """The source path of a ``core::panic::Location`` (64-bit: ptr, len, line, col) at ``va``."""
    raw = reader.at(va, 24)
    if len(raw) < 24:
        return None
    ptr, n = struct.unpack_from("<QQ", raw)
    if ptr == 0 and hasattr(reader, "data"):              # PIE: the loader fills the pointer in
        key = id(reader.data)
        if key not in _RELOCS:
            _RELOCS.clear()
            _RELOCS[key] = _elf_relative(reader.data)
        ptr = _RELOCS[key].get(va, 0)
    if not 4 <= n <= 512:
        return None
    s = reader.at(ptr, n)
    if len(s) != n or not s.endswith(b".rs"):
        return None
    try:
        return s.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _paths(f: dict[str, Any], reader: Any) -> list[str]:
    out = []
    for va, _n in f.get("data_refs") or []:
        p = location_path(reader, va) if isinstance(va, int) else None
        if p:
            out.append(p)
    out += [s["value"] for s in f.get("strings") or [] if str(s.get("value", "")).endswith(".rs")]
    return out


def classify(functions: dict[int, dict[str, Any]], reader: Any) -> dict[str, Any]:
    """Label every function with ``origin`` (author / std / crate:<name> / unknown) and clear ``user``
    on the library ones. Returns the counts."""
    for f in functions.values():
        origins = {o for o in (origin(p) for p in _paths(f, reader)) if o}
        if "author" in origins:
            f["origin"] = "author"
        elif origins:
            crates = sorted(o for o in origins if o.startswith("crate:"))
            # a crate's function also panics through std's inlined helpers: its own crate path wins
            f["origin"] = crates[0] if crates else "std"
        else:
            f["origin"] = ""
    # a function nothing says anything about, called only from one library, belongs to it
    for _ in range(6):
        changed = False
        for f in functions.values():
            if f["origin"]:
                continue
            callers = [functions[c]["origin"] for c in f.get("callers") or [] if c in functions]
            libs = {o for o in callers if o and o != "author"}
            if callers and len(libs) == 1 and all(o in libs for o in callers):
                f["origin"] = next(iter(libs))
                changed = True
        if not changed:
            break
    counts: dict[str, int] = {}
    for f in functions.values():
        o = f["origin"] or "unknown"
        f["origin"] = o
        if o == "std" or o.startswith("crate:"):
            f["user"] = False
        counts[o] = counts.get(o, 0) + 1
    crates = sorted((k[6:] for k in counts if k.startswith("crate:")), key=lambda k: -counts["crate:" + k])
    return {"author": counts.get("author", 0), "std": counts.get("std", 0), "unknown": counts.get("unknown", 0),
            "crates": {c: counts["crate:" + c] for c in crates[:40]}}
