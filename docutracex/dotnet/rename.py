"""Readable names for an obfuscated .NET assembly, in place (own code; de4dot step 1).

Obfuscators (ConfuserEx, .NET Reactor, Dotfuscator, SmartAssembly…) rename
types, methods, fields and parameters to invisible or unreadable strings —
zero-width and control characters, look-alike Unicode, C# keywords, names a
decompiler cannot print. de4dot's ``-p un`` renames them; it only runs on
Windows / Mono. This module does the renaming part anywhere, without running
or rewriting the program:

* every name the assembly *defines* (TypeDef name / namespace, MethodDef,
  Field, Param, Property, Event, GenericParam) is checked;
* an obfuscated one gets a readable name by kind (``Class3``, ``method_12``,
  ``field_4``, ``arg_1``, ``prop_0``…), written **over the old bytes of the
  #Strings heap** (null-padded), so no offset, size, token or RVA changes and
  the copy stays a valid assembly ILSpy reads;
* a name whose bytes another index points into (heap suffix sharing), or with
  no room for even a short name, is left as it is and counted as skipped.

Names the assembly *references* (TypeRef / MemberRef: framework APIs) are never
touched. ``rename(src, dst)`` writes the copy and returns the map.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

MAX_MAP = 2000
_READABLE = re.compile(r"[A-Za-z_][A-Za-z0-9_`]*")
_NS = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*")
_SPECIAL = {".ctor", ".cctor", "<Module>", "value__"}
_KEYWORDS = {
    "abstract", "as", "base", "bool", "break", "byte", "case", "catch", "char", "checked", "class", "const",
    "continue", "decimal", "default", "delegate", "do", "double", "else", "enum", "event", "explicit", "extern",
    "false", "finally", "fixed", "float", "for", "foreach", "goto", "if", "implicit", "in", "int", "interface",
    "internal", "is", "lock", "long", "namespace", "new", "null", "object", "operator", "out", "override",
    "params", "private", "protected", "public", "readonly", "ref", "return", "sbyte", "sealed", "short",
    "sizeof", "stackalloc", "static", "string", "struct", "switch", "this", "throw", "true", "try", "typeof",
    "uint", "ulong", "unchecked", "unsafe", "ushort", "using", "virtual", "void", "volatile", "while"}
# (table, column) → kind of name; long and short prefixes
_TARGETS = {
    ("TypeDef", "TypeName"): ("Class", "C"), ("TypeDef", "TypeNamespace"): ("ns", "n"),
    ("MethodDef", "Name"): ("method_", "m"), ("Field", "Name"): ("field_", "f"),
    ("Param", "Name"): ("arg_", "a"), ("Property", "Name"): ("prop_", "p"),
    ("Event", "Name"): ("event_", "e"), ("GenericParam", "Name"): ("T", "T"),
}


def obfuscated(name: str, kind: str = "") -> bool:
    """True for names a reader cannot use: invisible / control / look-alike
    characters, not an identifier, a C# keyword, or absurdly long."""
    if not name or name in _SPECIAL:
        return False
    if name.startswith("<") and ">" in name:          # compiler-generated (<Main>d__0, <>c)
        return False
    if name.startswith("__StaticArrayInitTypeSize="):
        return False
    if any(unicodedata.category(c) in ("Cc", "Cf", "Co", "Cn", "Zs", "Zl", "Zp") for c in name):
        return True
    ok = _NS.fullmatch(name) if kind == "ns" else _READABLE.fullmatch(name)
    return not ok or name in _KEYWORDS or len(name) > 120


def _columns(row) -> dict[str, int]:
    """Raw heap indexes of a row: {column: index} for its *_StringIndex fields."""
    out = {}
    for keys in getattr(row.struct, "__keys__", []):
        for k in keys:
            if k.endswith("_StringIndex"):
                out[k[: -len("_StringIndex")]] = int(getattr(row.struct, k))
    return out


def _tables(md) -> list[tuple[str, Any]]:
    out = []
    for t in getattr(md, "tables_list", []) or []:
        out.append((getattr(t, "name", type(t).__name__), t))
    return out


def rename(src: Path, dst: Path) -> dict[str, Any]:
    """Write ``dst``: ``src`` with its obfuscated defined names made readable."""
    import dnfile

    data = bytearray(Path(src).read_bytes())
    pe = dnfile.dnPE(data=bytes(data))
    if not pe.net or not pe.net.metadata:
        raise ValueError("not a .NET assembly")
    heap = pe.net.metadata.streams.get(b"#Strings")
    if heap is None:
        raise ValueError("no #Strings heap")
    base, size = int(heap.file_offset), int(heap.sizeof())
    raw = bytes(data[base:base + size])

    def string_at(i: int) -> tuple[str, int]:
        end = raw.find(b"\0", i)
        end = size if end < 0 else end
        return raw[i:end].decode("utf-8", "replace"), end - i

    all_idx: set[int] = set()
    targets: dict[int, str] = {}
    for tname, table in _tables(pe.net.mdtables):
        for row in getattr(table, "rows", []) or []:
            for col, idx in _columns(row).items():
                if 0 < idx < size:
                    all_idx.add(idx)
                    kind = _TARGETS.get((tname, col))
                    if kind and idx not in targets:
                        targets[idx] = kind[0]
    starts = sorted(all_idx)
    counters: dict[str, int] = {}
    used = {string_at(i)[0] for i in starts}
    renamed, skipped = [], 0
    for idx, prefix in sorted(targets.items()):
        old, length = string_at(idx)
        if not obfuscated(old, "ns" if prefix == "ns" else ""):
            continue
        # another index inside these bytes (suffix sharing): rewriting would change that name too
        if any(idx < j < idx + length for j in starts[_bisect(starts, idx + 1):_bisect(starts, idx + length)]):
            skipped += 1
            continue
        short = next(v[1] for v in _TARGETS.values() if v[0] == prefix)
        new = None
        while True:
            n = counters.get(prefix, 0)
            counters[prefix] = n + 1
            for cand in (f"{prefix}{n}", f"{short}{n}"):
                if len(cand.encode()) <= length and cand not in used:
                    new = cand
                    break
            if new or len(f"{short}{n}") > length or n > 1_000_000:
                break
        if not new:
            skipped += 1
            continue
        used.add(new)
        enc = new.encode()
        data[base + idx:base + idx + length] = enc + b"\0" * (length - len(enc))
        if len(renamed) < MAX_MAP:
            renamed.append({"kind": prefix.rstrip("_"), "old": old.encode("unicode_escape").decode()[:120],
                            "new": new})
    Path(dst).write_bytes(bytes(data))
    left = count_obfuscated(dst)
    return {"renamed": len(renamed), "skipped": skipped, "left": left, "map": renamed}


def _bisect(a: list[int], x: int) -> int:
    lo, hi = 0, len(a)
    while lo < hi:
        mid = (lo + hi) // 2
        if a[mid] < x:
            lo = mid + 1
        else:
            hi = mid
    return lo


def count_obfuscated(path: Path) -> int:
    """Defined names still obfuscated in an assembly (de4dot's output or ours)."""
    import dnfile

    pe = dnfile.dnPE(str(path))
    heap = pe.net.metadata.streams.get(b"#Strings") if pe.net and pe.net.metadata else None
    if heap is None:
        return 0
    n = 0
    for tname, table in _tables(pe.net.mdtables):
        for row in getattr(table, "rows", []) or []:
            for col, idx in _columns(row).items():
                kind = _TARGETS.get((tname, col))
                if kind:
                    try:
                        name = heap.get(idx)
                    except Exception:  # noqa: BLE001, S112  (a broken index is not a name)
                        continue
                    name = name.value if hasattr(name, "value") else name
                    name = name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name)
                    n += obfuscated(name, "ns" if kind[0] == "ns" else "")
    return n
