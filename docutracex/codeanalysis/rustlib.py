"""Rust: the standard library and the crates apart from the author's code, in stripped binaries.

A release Rust binary without symbols is thousands of ``fcn.*`` functions, most of
them the standard library (std / core / alloc and what std vendors: gimli, addr2line,
miniz_oxide…) and the crates the author pulled in. They are told apart by what rustc
leaves in every function that can panic: a ``core::panic::Location`` — pointer to the
source path, its length, line and column — whose path says whose code it is:

* ``/rustc/<commit>/library/{std,core,alloc,…}/…``, ``/rust/deps/<crate>-<ver>/…`` or
  ``/cargo/registry/<hash>/<crate>-<ver>/…`` → the standard library;
* ``…/.cargo/registry/src/<index>/<crate>-<ver>/…`` or ``…/.cargo/git/checkouts/<repo>-<hash>/…``
  → that crate;
* any other ``….rs`` (``src/main.rs``, ``C:\\Users\\dev\\agent\\src\\net.rs``) → the author.

A function with no path of its own takes the origin of its callers when they all agree
on a library (std helpers called only from std). The author's functions — and those
nothing says anything about — stay "user" code: ranked, decompiled, shown first; the
library ones are labelled and left out of the automatic decompilation.
"""

from __future__ import annotations

import bisect
import re
import struct
from typing import Any

_STD = re.compile(r"(?:^|[\\/])rustc[\\/](?:[0-9a-f]{40}|\d+\.\d+\.\d+)[\\/]library[\\/]([A-Za-z_]+)[\\/]"
                  r"|^[\\/]rust[\\/]deps[\\/]([A-Za-z0-9_\-]+?)-\d+\.\d+\.\d+[\\/]"
                  r"|^[\\/]cargo[\\/]registry[\\/][0-9a-f]{16}[\\/]([A-Za-z0-9_\-]+?)-\d+\.\d+\.\d+[^\\/]*[\\/]"
                  r"|(?:^|[\\/])\.rustup[\\/]toolchains[\\/][^\\/]+[\\/]lib[\\/]rustlib[\\/]src[\\/]rust[\\/]library[\\/]"
                  r"([A-Za-z_]+)[\\/]")
_CRATE = re.compile(r"[\\/]registry[\\/]src[\\/][^\\/]+[\\/]([A-Za-z0-9_\-]+?)-\d+\.\d+\.\d+[^\\/]*[\\/]"
                    r"|[\\/]git[\\/]checkouts[\\/]([A-Za-z0-9_\-]+)-[0-9a-f]{6,16}[\\/]"
                    r"|(?:^|[\\/])vendor[\\/]([A-Za-z0-9_\-]+?)(?:-\d+\.\d+\.\d+[^\\/]*)?[\\/]")
MARKERS = (b"/rustc/", b"\\rustc\\", b"cargo/registry", b"cargo\\registry", b"/rust/deps/")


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
        return "crate:" + (m.group(1) or m.group(2) or m.group(3))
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


def _loaded(reader: Any, va: int) -> int:
    """What the loader writes at ``va`` in a PIE program, where the file holds a zero."""
    if not hasattr(reader, "data"):
        return 0
    relocs = getattr(reader, "rust_relocs", None)
    if relocs is None:
        relocs = reader.rust_relocs = _elf_relative(reader.data)
    return relocs.get(va, 0)


def location_path(reader: Any, va: int) -> str | None:
    """The source path of a ``core::panic::Location`` (ptr, len, line, col) at ``va``."""
    raw = reader.at(va, 24)
    if getattr(getattr(reader, "bin", None), "bits", 64) == 32:
        raw = b"".join(raw[i:i + 4] + bytes(4) for i in (0, 4)) + raw[8:16]
    if len(raw) < 24:
        return None
    ptr, n = struct.unpack_from("<QQ", raw)
    ptr = ptr or _loaded(reader, va)
    if not 4 <= n <= 512:
        return None
    s = reader.at(ptr, n)
    if len(s) != n or not s.endswith(b".rs"):
        return None
    try:
        return s.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _paths(f: dict[str, Any], reader: Any) -> list[tuple[Any, str]]:
    """The source paths a function points at, each with what tells one ``Location`` from another."""
    out: list[tuple[Any, str]] = []
    for va, _n in f.get("data_refs") or []:
        p = location_path(reader, va) if isinstance(va, int) else None
        if p:
            out.append((va, p))
    out += [(s["value"], s["value"]) for s in f.get("strings") or [] if str(s.get("value", "")).endswith(".rs")]
    return out


def elf_function_starts(data: bytes) -> list[int]:
    """Where the functions of an ELF start, from the sorted table of its unwind information (``.eh_frame_hdr``, which
    stripping keeps): rustc writes an entry for every function. Virtual addresses, in order."""
    if data[:4] != b"\x7fELF" or len(data) < 64 or data[5] != 1:
        return []
    try:
        wide = data[4] == 2
        phoff = struct.unpack_from("<Q", data, 0x20)[0] if wide else struct.unpack_from("<I", data, 0x1C)[0]
        size, count = struct.unpack_from("<HH", data, 0x36 if wide else 0x2A)
        for i in range(min(count, 64)):
            at = phoff + i * size
            if struct.unpack_from("<I", data, at)[0] != 0x6474E550:       # PT_GNU_EH_FRAME
                continue
            off, va = struct.unpack_from("<QQ", data, at + 8) if wide else struct.unpack_from("<II", data, at + 4)
            # version 1, the count as 4 bytes, the table as pairs of 4-byte offsets from the header's address
            if data[off:off + 4] not in (b"\x01\x1b\x03\x3b",):
                return []
            n = min(struct.unpack_from("<I", data, off + 8)[0], (len(data) - off - 12) // 8, 1 << 20)
            table = struct.unpack_from(f"<{2 * n}i", data, off + 12)
            return sorted({va + v for v in table[::2]})
    except struct.error:
        pass
    return []


_PAD = re.compile(rb"(?s)(?:\xcc|\x90|\x66*\x2e?\x0f\x1f(?:\x00|\x40.|\x44..|\x80.{4}|\x84.{5})|\x66+\x90)+")
# what takes an address relative to the instruction: call, jmp, lea
_REL32 = re.compile(rb"(?s)(?:\xe8|\xe9|[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])(?=(....))")


def pe_leaf_starts(data: bytes, reader: Any) -> list[int]:
    """The functions of an x64 PE that its exception directory leaves out: the ones that touch no stack (a hash, a
    decoding loop, a getter). They sit in the holes of the table: where one begins, or at an address in it that the
    code calls or takes, or that a table of pointers (a trait's methods) holds."""
    try:
        opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
        if data[:2] != b"MZ" or struct.unpack_from("<H", data, opt)[0] != 0x20B:
            return []
        base = struct.unpack_from("<Q", data, opt + 24)[0]
        rva, size = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
    except struct.error:
        return []
    table = reader.at(base + rva, size) if size else b""
    ranges = sorted(struct.unpack_from("<II", table, i) for i in range(0, len(table) - 11, 12))
    holes: list[tuple[int, int]] = []
    out: set[int] = set()
    last = 0
    for begin, end in ranges:
        if last and 1 < begin - last <= 0x10000:
            hole = reader.at(base + last, begin - last)
            m = _PAD.match(hole)
            at = m.end() if m else 0
            if at + 1 < len(hole) and hole[at]:
                holes.append((base + last + at, base + begin))
                out.add(base + last + at)
        last = max(last, end)
    if not holes:
        return []
    lows = [a for a, _ in holes]

    def seen(va: int) -> None:
        k = bisect.bisect_right(lows, va) - 1
        if k >= 0 and va < holes[k][1]:
            out.add(va)
    for sec in reader.bin.sections:
        raw = data[sec.offset:sec.offset + sec.size]
        if reader.is_code(sec.va):
            for m in _REL32.finditer(raw):
                seen(sec.va + m.end() + 4 + struct.unpack("<i", m.group(1))[0])
        elif sec.name in (".rdata", ".data"):
            for (va,) in struct.iter_unpack("<Q", raw[:len(raw) // 8 * 8]):
                if lows[0] <= va < holes[-1][1]:
                    seen(va)
    return sorted(out)


# lea r64, [rip + disp32]: how x86-64 code takes the address of a Location (and of a function)
_LEA = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](?s:(....))")


def survey(reader: Any, starts: list[int]) -> dict[int, list[tuple[Any, str]]]:
    """What :func:`_paths` gives, for every function of an x86-64 program, read from its bytes in a moment: Rizin
    takes minutes for thousands of functions, so what to give it is decided here."""
    out: dict[int, list[tuple[Any, str]]] = {}
    known: dict[int, str | None] = {}
    for a, end in zip(starts, [*starts[1:], (starts[-1] if starts else 0) + 4096]):
        found = {}
        for m in _LEA.finditer(reader.at(a, min(end - a, 1 << 20))):
            va = a + m.end() + struct.unpack("<i", m.group(1))[0]
            if va not in known:
                known[va] = location_path(reader, va)
            if known[va]:
                found[va] = known[va]
        if found:
            out[a] = list(found.items())
    return out


def trait_methods(reader: Any, starts: list[int]) -> dict[int, set[int]]:
    """The methods in the trait tables (drop, size, alignment, methods) that each function of an x86-64 program points
    at. Nothing calls them by address, and a short one says nothing of whose it is."""
    known = set(starts)
    tables: dict[int, set[int]] = {}
    out: dict[int, set[int]] = {}

    def pointer(va: int) -> int:
        raw = reader.at(va, 8)
        return (struct.unpack("<Q", raw)[0] or _loaded(reader, va)) if len(raw) == 8 else 0

    for a, end in zip(starts, [*starts[1:], (starts[-1] if starts else 0) + 4096]):
        for m in _LEA.finditer(reader.at(a, min(end - a, 1 << 20))):
            va = a + m.end() + struct.unpack("<i", m.group(1))[0]
            if va & 7 or va in known:
                continue
            if va not in tables:
                tables[va] = set()
                head = reader.at(va + 8, 16)
                size, align = struct.unpack("<QQ", head) if len(head) == 16 else (0, 0)
                if align in (1, 2, 4, 8, 16, 32, 64) and size < 1 << 20 and pointer(va) in known | {0}:
                    for k in range(3, 40):
                        if (p := pointer(va + 8 * k)) not in known:
                            break
                        tables[va].add(p)
            if tables[va]:
                out.setdefault(a, set()).update(tables[va])
    return out


MIN_EVIDENCE = 40       # different Locations: with fewer, the order of the functions says nothing
RUN = 10                # this many from one library in a row, none of another: that library's own code…
NEAR = 100              # what is this many functions away from the author's stretch can be part of it
RUN_FUNCTIONS = 5       # …in this many functions (one of the author's can hold thirty of a library it uses)


def _evidence(paths: dict[int, list[tuple[Any, str]]]) -> dict[int, tuple[str, frozenset[Any]]]:
    out = {}
    for a, ps in paths.items():
        by: dict[str, int] = {}
        for _, p in ps:
            if o := origin(p):
                by[o] = by.get(o, 0) + 1
        if by:
            crates = sorted((o for o in by if o.startswith("crate:")), key=lambda o: (-by[o], o))
            # a crate's function also panics through std's inlined helpers: its own crate path wins
            out[a] = ("author" if "author" in by else crates[0] if crates else "std", frozenset(k for k, _ in ps))
    return out


def program_part(order: list[int], ev: dict[int, tuple[str, frozenset[Any]]], entry: set[int]) -> set[int] | None:
    """The stretch of the program that comes from the author's own objects, or None when it cannot be told.

    The linker lays the objects in the order it gets them, the author's first or in one piece, each library after
    another. So from each function known to be the author's (a path of his sources, or Rust's ``main``) the stretch
    goes on, both ways, until a library's own code begins: many different Locations of that one library in a row.
    It holds the author's functions, those that point at no path included, and the library templates compiled for
    them (a ``Vec`` of his types), which cannot be told from his code by their place."""
    marks = [(i, "author" if a in entry else ev[a][0], ev[a][1] if a in ev else frozenset())
             for i, a in enumerate(order) if a in ev or a in entry]
    if not any(o == "author" for _, o, _ in marks) or len({k for _, _, ks in marks for k in ks}) < MIN_EVIDENCE:
        return None

    def library(k: int, step: int) -> bool:
        seen: set[Any] = set()
        name, functions = None, 0
        while 0 <= k < len(marks):
            _, o, keys = marks[k]
            if o == "author" or (o != "std" and name not in (None, o)):
                return False
            name = o if o != "std" else name
            seen |= keys
            functions += 1
            # (the standard library's templates are everywhere: only a longer run is the library itself)
            if min(len(seen) / RUN, functions / RUN_FUNCTIONS) >= (1 if name else 3):
                return True
            k += step
        return True

    spans: list[tuple[int, int]] = []
    done = -1
    for k, (_, o, _) in enumerate(marks):
        if o != "author" or k <= done:
            continue
        lo, hi = k - 1, k + 1
        while lo >= 0 and not library(lo, -1):
            lo -= 1
        while hi < len(marks) and not library(hi, 1):
            hi += 1
        done = hi - 1
        first, last = marks[lo][0] + 1 if lo >= 0 else 0, marks[hi][0] if hi < len(marks) else len(order)
        if spans and first - spans[-1][1] <= NEAR:           # a few templates of one library between two pieces
            first = spans.pop()[0]
        spans.append((first, last))
    return {a for first, last in spans for a in order[first:last]}


def split(reader: Any, starts: list[int], entry: set[int]) -> dict[str, Any]:
    """Every function of an x86-64 program told apart, before any of them is analysed: what each points at
    (``evidence``) and the author's stretch (``part``, or None)."""
    ev = _evidence(survey(reader, starts))
    part = program_part(starts, ev, entry)
    if part:
        at = {a: i for i, a in enumerate(starts)}
        low, high = min(at[a] for a in part), max(at[a] for a in part)
        methods = trait_methods(reader, starts)
        part |= {m for a in list(part) for m in methods.get(a, ()) if low - NEAR <= at[m] <= high + NEAR}
    return {"evidence": ev, "part": part}


def classify(functions: dict[int, dict[str, Any]], reader: Any, *, starts: list[int] | None = None,
             known: dict[str, Any] | None = None, entry: set[int] | None = None) -> dict[str, Any]:
    """Label every function with ``origin`` (author / std / crate:<name> / library / unknown) and clear ``user``
    on the library ones. Returns the counts. ``starts`` and ``known``: every function of the program and what
    :func:`split` told of them, when it could; ``entry``: Rust's main."""
    order = starts if starts and known else sorted(functions)
    if known is not None:
        ev, part = known["evidence"], known["part"]
    else:
        ev = _evidence({a: ps for a, f in functions.items() if (ps := _paths(f, reader))})
        part = program_part(order, ev, entry or set())
    labels = {a: ev[a][0] if a in ev else "" for a in {*order, *functions}}
    if part is not None:
        # outside the author's stretch everything is a library's, named by its paths or by what is around it
        before = after = ""
        prev, following = {}, {}
        for a in order:
            before = labels[a] if labels[a] and labels[a] != "author" else before
            prev[a] = before
        for a in reversed(order):
            after = labels[a] if labels[a] and labels[a] != "author" else after
            following[a] = after
        for a in labels:
            if a in part:
                # a path of a library alone does not say it is the library's: the author's code that uses it has it too
                labels[a] = "author" if labels[a] == "author" or a in (entry or ()) else "unknown"
            elif not labels[a] and a in prev:
                labels[a] = prev[a] if prev[a] == following[a] else "library"
    else:
        # a function nothing says anything about, called only from one library, belongs to it
        for _ in range(6):
            changed = False
            for a, f in functions.items():
                if labels[a]:
                    continue
                callers = [labels[c] for c in f.get("callers") or [] if c in functions]
                libs = {o for o in callers if o and o != "author"}
                if callers and len(libs) == 1 and all(o in libs for o in callers):
                    labels[a] = next(iter(libs))
                    changed = True
            if not changed:
                break
    counts: dict[str, int] = {}
    for a in order:
        o = labels[a] or "unknown"
        counts[o] = counts.get(o, 0) + 1
    for a, f in functions.items():
        f["origin"] = labels[a] or "unknown"
        if f["origin"] in ("std", "library") or f["origin"].startswith("crate:"):
            f["user"] = False
    crates = sorted((k[6:] for k in counts if k.startswith("crate:")), key=lambda k: -counts["crate:" + k])
    return {"author": counts.get("author", 0), "std": counts.get("std", 0), "unknown": counts.get("unknown", 0),
            "library": counts.get("library", 0), "crates": {c: counts["crate:" + c] for c in crates[:40]}}


LIBRARY_MAX = 1500      # library functions that go to Rizin when the author's stretch is known (the called ones first)


def order_for_analysis(reader: Any, starts: list[int], known: dict[str, Any], entry: set[int], limit: int) -> list[int]:
    """The functions to analyse, by how much they matter: the author's, the rest of his stretch, the library ones
    they call, others."""
    ev, part = known["evidence"], known["part"]
    mine = {a for a in starts if a in entry or a in ev and ev[a][0] == "author"}
    if part is None:
        return sorted(starts, key=lambda a: (a not in mine, a in ev, a))[:limit]
    all_of_them, called = set(starts), set()
    for a, end in zip(starts, [*starts[1:], starts[-1] + 4096]):
        if a in part:
            for m in _REL32.finditer(reader.at(a, min(end - a, 1 << 20))):
                va = a + m.end() + 4 + struct.unpack("<i", m.group(1))[0]
                if va in all_of_them:
                    called.add(va)
    out = sorted(starts, key=lambda a: (a not in mine, a not in part, a not in called, a))
    return out[:min(limit, len(part) + LIBRARY_MAX)]
