"""Stripped Rust: the standard library and the crates apart from the author's code (codeanalysis/rustlib.py)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

from docutracex.codeanalysis import rustlib

STD = "/rustc/2d8144b7880597b6e6d3dfd63a9a9efae3f533d3/library/std/src/io/mod.rs"
CORE = "/rustc/2d8144b7880597b6e6d3dfd63a9a9efae3f533d3/library/core/src/num/wrapping.rs"
CRATE = "/home/dev/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/reqwest-0.12.9/src/async_impl/client.rs"


def _ms():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import make_samples
    return make_samples


def test_origin_of_paths() -> None:
    assert rustlib.origin(STD) == "std" and rustlib.origin(CORE) == "std"
    assert rustlib.origin("/rust/deps/gimli-0.32.3/src/read/abbrev.rs") == "std"
    assert rustlib.origin(CRATE) == "crate:reqwest"
    assert rustlib.origin("C:\\Users\\dev\\.cargo\\git\\checkouts\\obfstr-1a2b3c4d\\src\\lib.rs") == "crate:obfstr"
    assert rustlib.origin("src/main.rs") == "author" and rustlib.origin("C:\\Users\\dev\\agent\\src\\net.rs") == "author"
    assert rustlib.origin("not a path") is None
    # cargo's folder in the official container images; std's own crates on recent Windows builds; vendored crates
    assert rustlib.origin(CRATE.replace("/home/dev/.cargo", "/usr/local/cargo")) == "crate:reqwest"
    assert rustlib.origin("/cargo/registry/25cdd57fae9f0462\\gimli-0.34.0\\src\\read\\line.rs") == "std"
    assert rustlib.origin("vendor/obfstr/src/lib.rs") == rustlib.origin("/x/vendor/obfstr-0.4.4/src/lib.rs") == "crate:obfstr"


class _Reader:
    """A fake address space: Location structs (ptr, len, line, col) pointing at path strings."""

    def __init__(self, paths: dict[int, str]) -> None:
        self.mem: dict[int, bytes] = {}
        for i, (loc, p) in enumerate(paths.items()):
            sva = 0x900000 + i * 0x1000
            self.mem[sva] = p.encode()
            self.mem[loc] = struct.pack("<QQII", sva, len(p), 10, 5)

    def at(self, va: int, n: int) -> bytes:
        for base, b in self.mem.items():
            if base <= va < base + len(b):
                return b[va - base:va - base + n]
        return b""


def test_classify_with_locations_and_callers() -> None:
    r = _Reader({0x1000: "src/main.rs", 0x2000: STD, 0x3000: CRATE})
    fns = {
        1: {"data_refs": [[0x1000, None]], "callers": [], "user": True},          # author
        2: {"data_refs": [[0x2000, None]], "callers": [1], "user": True},         # std (its own path)
        3: {"data_refs": [], "callers": [2], "user": True},                       # only called from std → std
        4: {"data_refs": [[0x3000, None], [0x2000, None]], "callers": [1], "user": True},   # crate wins over std
        5: {"data_refs": [], "callers": [1, 2], "user": True},                    # author + std callers: unknown
    }
    c = rustlib.classify(fns, r)
    assert [fns[k]["origin"] for k in range(1, 6)] == ["author", "std", "std", "crate:reqwest", "unknown"]
    assert [fns[k]["user"] for k in range(1, 6)] == [True, False, False, False, True]
    assert c == {"author": 1, "std": 2, "unknown": 1, "library": 0, "crates": {"reqwest": 1}}


def _laid_out() -> tuple[list[int], dict]:
    """A program as the linker leaves it: a crate, the author's objects with templates among them, two crates, std."""
    ev, order = {}, []

    def add(origin: str, n: int, silent: int = 0, locations: int = 3) -> list[int]:
        first = len(order)
        for _ in range(n):
            order.append(len(order))
            if origin:
                ev[order[-1]] = (origin, frozenset((order[-1], k) for k in range(locations)))
            order.extend(range(len(order), len(order) + silent))
        return order[first:]
    add("crate:clap", 12, 1)
    mine = add("", 3) + add("author", 1) + add("", 4) + add("crate:aes", 1, locations=30) + add("", 5) + add("std", 4)
    mine += add("author", 1) + add("crate:regex", 3, 1) + add("", 6)
    add("crate:tokio", 20, 2)
    add("crate:serde_json", 20, 1)
    add("std", 40, 3)
    return order, {"evidence": ev, "part": rustlib.program_part(order, ev, set()), "mine": mine}


def test_the_authors_stretch_by_its_place() -> None:
    order, known = _laid_out()
    part = known["part"]
    # one function of the author's that holds thirty Locations of a crate, or a few templates, do not end it
    assert set(known["mine"]) <= part and len(part) < len(known["mine"]) + 5
    fns = {a: {"user": True} for a in order}
    c = rustlib.classify(fns, None, starts=order, known=known)
    assert c["author"] == 2 and all(fns[a]["user"] == (a in part) for a in order)
    # a silent function is of the library around it, or of some library when its neighbours differ
    assert c["crates"]["serde_json"] >= 38 and c["std"] >= 150 and sum(c[k] for k in ("author", "std", "unknown", "library")) \
        + sum(c["crates"].values()) == len(order)


def test_too_little_to_go_by_place() -> None:
    ev = {1: ("author", frozenset({1})), 9: ("std", frozenset({2, 3}))}
    assert rustlib.program_part(list(range(20)), ev, set()) is None
    assert rustlib.program_part(list(range(20)), {9: ("std", frozenset(range(60)))}, set()) is None      # no author


def test_windows_program_by_its_bytes() -> None:
    """The real Rust sample: every function of the author's is found (two touch no stack, two are only in a trait's
    table) and shown, and few others with them."""
    from docutracex.codeanalysis import _Reader, pe_function_starts
    data = _ms().rust_visor_pe()
    reader = _Reader(data)
    table, leaf = pe_function_starts(data, 1 << 20), rustlib.pe_leaf_starts(data, reader)
    starts = sorted({*table, *leaf})
    fns = {a: {"user": True} for a in starts}
    c = rustlib.classify(fns, reader, starts=starts, known=rustlib.split(reader, starts, set()))
    mine = {0x140002372, 0x140002b3f, 0x140003050, 0x140003075, 0x1400030ef, 0x140006008, 0x1400063d0, 0x140006e89}
    assert mine <= set(fns) and mine & (set(leaf) - set(table)) and all(fns[a]["user"] for a in mine)
    assert sum(f["user"] for f in fns.values()) <= 40 < 700 < len(fns)
    assert {"walkdir", "serde_json", "winapi-util"} <= set(c["crates"]) and c["std"] > 300


def test_function_table_of_an_elf() -> None:
    data = _ms().rust_stripped_agent_elf()
    starts = rustlib.elf_function_starts(data)
    assert len(starts) > 300 and starts == sorted(starts)
    assert rustlib.elf_function_starts(data[:70]) == rustlib.elf_function_starts(b"MZ" + bytes(100)) == []


def test_real_stripped_binary(tmp_path) -> None:
    from docutracex import codeanalysis as ca
    if not ca.available():
        pytest.skip("Rizin not provisioned")
    exe = tmp_path / "factura_agent"
    exe.write_bytes(_ms().rust_stripped_agent_elf())
    assert rustlib.is_rust(exe.read_bytes())
    old = ca.DECOMPILE_N
    ca.DECOMPILE_N = 0
    try:
        s = ca.analyze(exe, mode="native", names=None, out_file=tmp_path / "o.json", lock_path=tmp_path / "l")
    finally:
        ca.DECOMPILE_N = old
    rust = s["rust"]
    assert rust["std"] > 50 and rust["author"] >= 1 and rust["std"] > rust["author"]
