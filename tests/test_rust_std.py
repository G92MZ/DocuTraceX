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
    assert c == {"author": 1, "std": 2, "unknown": 1, "crates": {"reqwest": 1}}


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
