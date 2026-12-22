"""Writes inert Inno Setup installers (setup-0 and setup-1 behind a PE stub) for the samples and the tests.

Any version whose layout DocuTraceX knows (``inno_layout``), with real compression and hashes, so that an
independent reader (innoextract) can open them too. They carry text and ``MZ`` stubs only and never run: the
stub is not Inno Setup's loader.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import re
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from docutracex.parsers import inno_extract as ix  # noqa: E402
from docutracex.parsers import inno_read  # noqa: E402


def _crc(b: bytes) -> bytes:
    return struct.pack("<I", zlib.crc32(b) & 0xFFFFFFFF)


def _rec(name: str, row: dict[str, Any], ver: tuple[int, ...], unicode: bool) -> bytes:
    """One record as it is on disk; what ``row`` does not give is empty / zero / the first value."""
    out = b""
    fields = ix._fields(name, ver, unicode)
    assert fields is not None
    unknown = set(row) - {f[0] for f in fields}
    assert not unknown, (name, unknown)
    for n, kind, size, values in fields:
        v = row.get(n)
        if kind in "SA":
            raw = v if isinstance(v, bytes) else (v or "").encode(
                "utf-16-le" if kind == "S" and (unicode or n == "LanguageName") else "cp1252")
            out += struct.pack("<I", len(raw)) + raw
        elif kind == "x":
            out += (v or b"").ljust(size, b"\0")
        elif kind == "s":
            out += sum(1 << values.index(x) for x in v or ()).to_bytes(size, "little")
        elif kind == "e":
            out += bytes([values.index(v) if v else 0])
        else:
            out += int(v or 0).to_bytes(size, "little", signed=kind == "i")
    return out


def _block(plain: bytes, wide: bool) -> bytes:
    raw = bytes([93]) + struct.pack("<I", 1 << 16) + lzma.compress(plain, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16, "lc": 3, "lp": 0, "pb": 2}])
    stored = b"".join(_crc(raw[i:i + 4096]) + raw[i:i + 4096] for i in range(0, len(raw), 4096))
    head = struct.pack("<qB" if wide else "<IB", len(stored), 1)
    return _crc(head) + head + stored


def _transform(data: bytes) -> bytes:
    """The compiler's side of the CALL / JMP transform (relative → absolute), in 64 KiB pieces."""
    out = bytearray()
    for off in range(0, len(data), 65536):
        b = bytearray(data[off:off + 65536])
        i = 0
        while i < len(b) - 4:
            if b[i] in (0xE8, 0xE9):
                i += 1
                if b[i + 3] in (0, 0xFF):
                    rel = int.from_bytes(b[i:i + 3], "little")
                    if rel & 0x800000:
                        b[i + 3] ^= 0xFF
                    b[i:i + 3] = ((rel + off + i + 4) & 0xFFFFFF).to_bytes(3, "little")
                i += 4
            else:
                i += 1
        out += b
    return bytes(out)


def _compress(data: bytes, method: str) -> bytes:
    if method == "cmStored":
        return data
    if method == "cmZip":
        return zlib.compress(data, 9)
    if method == "cmBzip":
        return bz2.compress(data)
    if method == "cmLZMA":
        return bytes([93]) + struct.pack("<I", 1 << 20) + lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
            {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20, "lc": 3, "lp": 0, "pb": 2}])
    return bytes([16]) + lzma.compress(data, format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA2, "dict_size": 1 << 20}])


def setup(setup_id: str, *, header: dict[str, Any] | None = None, files: list[tuple[str, bytes]] = (),
          entries: dict[str, list[dict[str, Any]]] | None = None, method: str = "cmLZMA2", solid: bool = True,
          calls: bool = True, encrypted: bool = False, stub: Any = None, extra: bytes = b"") -> bytes:
    """A setup EXE. ``files``: (destination, data); ``entries``: the other sections, by their name in
    ``inno_extract.ORDER``; ``stub(table) -> bytes``: the PE that carries the loader table."""
    ver = tuple(int(x) for x in re.search(r"\((\d+)\.(\d+)\.(\d+)", setup_id).groups())
    unicode = "(u)" in setup_id or ver >= (6, 3, 0)
    new = {f[0] for f in ix._fields("FileLocationEntry", ver, unicode)}
    pre = "flo" if ver >= (6, 4, 3) else "fo"
    rows = {k: list(v) for k, v in (entries or {}).items()}
    # setup-1: every file in one chunk (solid), or one chunk each
    setup1, locs, group, sub = b"", [], b"", 0
    for i, (dest, data) in enumerate(files):
        pe = calls and data[:2] == b"MZ"
        group += _transform(data) if pe else data
        flags = [pre + "ChunkCompressed"] if method != "cmStored" else []
        flags += [pre + "CallInstructionOptimized"] if pe else []
        flags += [pre + "ChunkEncrypted"] if encrypted else []
        digest = {"SHA256Sum": hashlib.sha256(data).digest()} if "SHA256Sum" in new else {
            "SHA1Sum": hashlib.sha1(data).digest()}  # noqa: S324
        locs.append({"StartOffset": len(setup1), "ChunkSuboffset": sub, "OriginalSize": len(data), "Flags": flags, **digest})
        sub += len(data)
        if not solid or i == len(files) - 1:
            packed = _compress(group, method)
            for loc in locs:
                loc.setdefault("ChunkCompressedSize", len(packed))
            setup1 += ix.CHUNK_ID + packed
            group, sub = b"", 0
    have = {e.get("LocationEntry") for e in rows.get("File", [])}
    rows["File"] = [{"DestName": d, "LocationEntry": i, "Options": ["foIgnoreVersion"]}
                    for i, (d, _b) in enumerate(files) if i not in have] + rows.get("File", [])
    head = dict(header or {})
    head["CompressMethod"] = method
    head["NumFileLocationEntries"] = len(locs)
    body = b""
    for name, rec in ix.ORDER:
        for row in rows.get(name, []):
            body += _rec(rec, row, ver, unicode)
        if rows.get(name):
            head[f"Num{name}Entries"] = len(rows[name])
    wide = ver >= (6, 7, 0)
    setup0 = setup_id.encode().ljust(64, b"\0")
    if ver >= (6, 5, 0):
        enc = bytes([1 if encrypted else 0]) + b"\0" * 48
        setup0 += _crc(enc) + enc
    # after the entries: the wizard images (none: two empty ones / lists; more of them since 6.6) and, for zlib and
    # bzip2, the decompressor library (empty)
    tail = b"\0" * (24 if ver >= (6, 7, 0) else 16 if ver >= (6, 6, 0) else 8)
    tail += b"\0" * 4 if method in ("cmZip", "cmBzip") else b""
    setup0 += _block(_rec("Header", head, ver, unicode) + body + tail + extra, wide)
    setup0 += _block(b"".join(_rec("FileLocationEntry", x, ver, unicode) for x in locs), wide)

    def table(off0: int, off1: int, total: int) -> bytes:
        body = inno_read.LOADER_ID + (struct.pack("<IqqIiqqI", 2, total, 0, 0, 0, off0, off1, 0) if ver >= (6, 5, 0)
                                      else struct.pack("<IIIIiII", 1, total, 0, 0, 0, off0, off1))
        return body + _crc(body)
    make = stub or (lambda t: b"MZ" + b"\0" * 510 + t)
    size = len(make(table(0, 0, 0)))
    return make(table(size, size + len(setup0), size + len(setup0) + len(setup1))) + setup0 + setup1
