"""Own reader for Enigma Virtual Box packages (the files an EVB-packed EXE carries).

DocuTraceX's replacement for evbunpack. Enigma Virtual Box appends a virtual
file system to the executable (in its ``.enigma1`` section, or in an external
package): ``EVB\\0`` and a 64-byte pack header, a main node, then one node per
folder / file in pre-order — each a 16-byte header (size, 8 bytes, number of
children), the UTF-16LE name up to a 00 00, a type byte (2 = file, 3 = folder)
and, for a file, its sizes and times. The file data follows the table, in the
same order. A file whose stored size differs from its size is compressed: a
chunk table (stored size of each chunk) and the chunks, each one aPLib.

The aPLib decompressor here is written from the format (tag bits, gamma-coded
lengths, the last-offset rule); a small compressor is included for the samples
and the tests. Paths are made safe; sizes and counts are bounded; a damaged
table gives what could be read, never an exception. Nothing is executed.
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path, PurePosixPath
from typing import Any

MAGIC = b"EVB\x00"
NODE_FILE, NODE_FOLDER = 2, 3
FOLDER_ALIASES = {"%DEFAULT FOLDER%": ""}
MAX_NODES = 20000
MAX_TOTAL = 512 * 1024 * 1024
MAX_FILE = 256 * 1024 * 1024
_HDR = 64                      # "EVB\0" + 60 bytes
_FILE_EXTRA = 53               # what follows the type byte of a file node
_FOLDER_EXTRA = 25             # ... and of a folder node


class APLibError(ValueError):
    pass


# --- aPLib -------------------------------------------------------------------------------

def aplib_depack(src: bytes, max_size: int = MAX_FILE) -> bytes:
    """Raw aPLib stream → data. The first byte is a literal; then tag bits (MSB first,
    refilled one byte at a time) choose: 0 literal · 10 match with a gamma-coded offset
    high part (2 = reuse the last offset) · 110 short match (7-bit offset, length 2-3;
    offset 0 ends the stream) · 111 one byte 1-15 back (0 writes a zero)."""
    if not src:
        return b""
    out = bytearray(src[:1])
    pos = 1
    tag = bits = 0
    last_offset = 0
    after_match = False

    def bit() -> int:
        nonlocal tag, bits, pos
        if bits == 0:
            if pos >= len(src):
                raise APLibError("truncated stream")
            tag, bits = src[pos], 8
            pos += 1
        bits -= 1
        return (tag >> bits) & 1

    def gamma() -> int:
        v = 1
        while True:
            v = (v << 1) | bit()
            if not bit():
                return v
            if v > 0xFFFFFFF:
                raise APLibError("gamma value too large")

    def byte() -> int:
        nonlocal pos
        if pos >= len(src):
            raise APLibError("truncated stream")
        pos += 1
        return src[pos - 1]

    def copy(offset: int, length: int) -> None:
        if offset <= 0 or offset > len(out):
            raise APLibError("match before the start")
        if len(out) + length > max_size:
            raise APLibError("output larger than the limit")
        start = len(out) - offset
        for k in range(length):
            out.append(out[start + k])

    while True:
        if not bit():
            out.append(byte())
            after_match = False
        elif not bit():
            hi = gamma()
            if not after_match and hi == 2:
                offset = last_offset
                length = gamma()
            else:
                hi -= 2 if after_match else 3
                offset = (hi << 8) | byte()
                length = gamma()
                if offset >= 32000:
                    length += 1
                if offset >= 1280:
                    length += 1
                if offset < 128:
                    length += 2
            copy(offset, length)
            last_offset = offset
            after_match = True
        elif not bit():
            b = byte()
            offset, length = b >> 1, 2 + (b & 1)
            if offset == 0:
                break
            copy(offset, length)
            last_offset = offset
            after_match = True
        else:
            offset = (bit() << 3) | (bit() << 2) | (bit() << 1) | bit()
            out.append(out[-offset] if offset else 0)
            after_match = False
        if len(out) > max_size:
            raise APLibError("output larger than the limit")
    return bytes(out)


class _BitWriter:
    def __init__(self) -> None:
        self.out = bytearray()
        self.tag_pos = -1
        self.nbits = 0

    def bit(self, b: int) -> None:
        if self.nbits == 0:
            self.tag_pos = len(self.out)
            self.out.append(0)
            self.nbits = 8
        self.nbits -= 1
        if b:
            self.out[self.tag_pos] |= 1 << self.nbits

    def gamma(self, v: int) -> None:
        assert v >= 2
        top = v.bit_length() - 1
        for i in range(top - 1, -1, -1):
            self.bit((v >> i) & 1)
            self.bit(1 if i else 0)

    def byte(self, b: int) -> None:
        self.out.append(b)


def aplib_pack(data: bytes) -> bytes:
    """A valid aPLib stream (greedy: literals, short and long matches). For samples/tests."""
    if not data:
        return b""
    w = _BitWriter()
    w.byte(data[0])
    after_match = False
    i = 1
    index: dict[bytes, list[int]] = {}

    def remember(k: int) -> None:
        if k + 3 <= len(data):
            index.setdefault(data[k:k + 3], []).append(k)

    remember(0)
    while i < len(data):
        best_len = best_off = 0
        for j in reversed(index.get(data[i:i + 3], [])[-64:]):
            off = i - j
            if off > 0x7FFF:
                break
            n = 0
            while i + n < len(data) and data[j + n] == data[i + n] and n < 255:
                n += 1
            if n > best_len:
                best_len, best_off = n, off
        if best_len >= 2 and best_off < 128 and best_len <= 3:
            w.bit(1), w.bit(1), w.bit(0)
            w.byte((best_off << 1) | (best_len - 2))
            after_match = True
        elif best_len >= 4 or (best_len >= 3 and best_off >= 128):
            length = best_len - (best_off >= 32000) - (best_off >= 1280) - (2 if best_off < 128 else 0)
            if length < 2:
                best_len = 0
            else:
                w.bit(1), w.bit(0)
                w.gamma((best_off >> 8) + (2 if after_match else 3))
                w.byte(best_off & 0xFF)
                w.gamma(length)
                after_match = True
        else:
            best_len = 0
        if best_len == 0:
            w.bit(0)
            w.byte(data[i])
            after_match = False
            remember(i)
            i += 1
        else:
            for k in range(i, i + best_len):
                remember(k)
            i += best_len
    w.bit(1), w.bit(1), w.bit(0)
    w.byte(0)
    return bytes(w.out)


# --- the virtual file system ----------------------------------------------------------------

def find(blob: bytes) -> int:
    """Offset of the package (``EVB\\0`` followed by a plausible main node), or -1."""
    i = blob.find(MAGIC)
    while i >= 0:
        if i + _HDR + 16 <= len(blob):
            size, count = struct.unpack_from("<I8xI", blob, i + _HDR)
            if 12 <= size < len(blob) and 0 < count < MAX_NODES:
                return i
        i = blob.find(MAGIC, i + 1)
    return -1


def _safe(parts: list[str]) -> str:
    clean = []
    for p in parts:
        p = p.replace("\\", "_").replace("/", "_").replace(":", "_").replace("\x00", "")
        if p in ("", ".", ".."):
            continue
        clean.append(p[:200])
    return str(PurePosixPath(*clean)) if clean else ""


def parse(blob: bytes, with_data: bool = True) -> dict[str, Any]:
    """The package's tree: ``{"offset", "files": [{"path", "size", "stored", "compressed",
    "data"?, "sha256"?, "error"?}], "folders", "errors"}``."""
    res: dict[str, Any] = {"offset": -1, "files": [], "folders": [], "errors": []}
    base = find(blob)
    if base < 0:
        res["errors"].append("no Enigma Virtual Box package (EVB\\0) found")
        return res
    res["offset"] = base
    main_size, top = struct.unpack_from("<I8xI", blob, base + _HDR)
    pos = base + _HDR + 16
    data_at = pos + main_size - 12
    pos -= 1                                       # the first node overlaps the main node's last byte
    nodes: list[dict[str, Any]] = []
    try:
        expected = top
        seen = 0
        while seen < expected and len(nodes) < MAX_NODES:
            _size, children = struct.unpack_from("<I8xI", blob, pos)
            pos += 16
            end = pos
            while blob[end:end + 2] != b"\x00\x00":
                end += 2
                if end - pos > 2048 or end >= len(blob):
                    raise ValueError("unterminated node name")
            name = blob[pos:end].decode("utf-16-le", "replace")
            kind = blob[end + 2]
            pos = end + 3
            if kind == NODE_FILE:
                size, stored = struct.unpack_from("<2xI", blob, pos)[0], struct.unpack_from("<I", blob, pos + 49)[0]
                pos += _FILE_EXTRA
                nodes.append({"type": "file", "name": name, "size": size, "stored": stored, "at": data_at})
                data_at += stored
            elif kind == NODE_FOLDER:
                pos += _FOLDER_EXTRA
                nodes.append({"type": "folder", "name": name, "children": children})
                expected += children
            else:
                raise ValueError(f"unknown node type {kind} for {name!r}")
            seen += 1
    except (struct.error, IndexError, ValueError) as exc:
        res["errors"].append(f"file table cut short: {exc}"[:200])
    # pre-order → paths
    stack: list[list[Any]] = []                    # [folder name, children left]
    total = 0
    for n in nodes:
        while stack and stack[-1][1] == 0:
            stack.pop()
        path_parts = [s[0] for s in stack]
        if stack:
            stack[-1][1] -= 1
        name = FOLDER_ALIASES.get(n["name"], n["name"]) if n["type"] == "folder" else n["name"]
        if n["type"] == "folder":
            res["folders"].append(_safe([*path_parts, name]))
            stack.append([name, n["children"]])
            continue
        rec: dict[str, Any] = {"path": _safe([*path_parts, name]) or "unnamed", "size": n["size"],
                               "stored": n["stored"], "compressed": n["size"] != n["stored"]}
        if with_data:
            try:
                if total + n["size"] > MAX_TOTAL or n["size"] > MAX_FILE:
                    raise ValueError("larger than the extraction limit")
                data = _file_data(blob, n)
                total += len(data)
                rec["data"] = data
                rec["sha256"] = hashlib.sha256(data).hexdigest()
            except (APLibError, ValueError, struct.error, IndexError) as exc:
                rec["error"] = str(exc)[:200]
        res["files"].append(rec)
    return res


def _file_data(blob: bytes, n: dict[str, Any]) -> bytes:
    at, size, stored = n["at"], n["size"], n["stored"]
    if at + stored > len(blob):
        raise ValueError("data past the end of the file")
    if size == stored:
        return blob[at:at + stored]
    table_size = struct.unpack_from("<I", blob, at)[0]
    if not 8 <= table_size <= stored:
        raise ValueError("bad chunk table")
    words = struct.unpack_from(f"<{(table_size - 8) // 4}I", blob, at + 8)
    chunks = list(words[0::3])                  # (stored size, total, padding) per chunk; the last is short
    pos, end = at + table_size, at + stored
    out = bytearray()
    for c in chunks:
        if pos >= end:
            break
        piece = blob[pos:min(pos + c, end)]
        pos += len(piece)
        out += aplib_depack(piece, max_size=size - len(out) + 1)
    if len(out) != size:
        raise ValueError(f"decompressed {len(out)} byte(s), the table says {size}")
    return bytes(out)


def extract(blob: bytes, out: Path) -> dict[str, Any]:
    """Write every file of the package under ``out``; the listing (without the data) is returned."""
    res = parse(blob)
    written = []
    for f in res["files"]:
        data = f.pop("data", None)
        if data is None:
            continue
        dest = out / f["path"]
        if out.resolve() not in dest.resolve().parents:
            f["error"] = "unsafe path"
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        written.append(f["path"])
    res["written"] = written
    return res


def build(files: dict[str, bytes], compress: set[str] | None = None, chunk: int = 0x4000) -> bytes:
    """A package (``EVB\\0`` …) holding ``files`` (``"folder/name"`` paths, one level of
    folders), the ones in ``compress`` aPLib-compressed in chunks. For samples and tests."""
    compress = compress or set()
    tree: dict[str, list[str]] = {}
    for p in files:
        folder = p.rpartition("/")[0]
        tree.setdefault(folder, []).append(p)

    def ft() -> bytes:
        return struct.pack("<Q", 0x01DD6A2B3C4D5E60)      # a fixed FILETIME (2026)

    table = bytearray()
    data = bytearray()

    def node(name: str, kind: int, children: int = 0) -> bytes:
        return struct.pack("<I8xI", 0x100, children) + name.encode("utf-16-le") + b"\x00\x00" + bytes([kind])

    def file_node(p: str) -> None:
        nonlocal table, data
        raw = files[p]
        if p in compress:
            pieces = [aplib_pack(raw[k:k + chunk]) for k in range(0, len(raw), chunk)] or [aplib_pack(b"")]
            words = []
            for k, pc in enumerate(pieces):
                words += [len(pc)] if k == len(pieces) - 1 else [len(pc), len(raw), 0]
            tbl = struct.pack(f"<II{len(words)}I", 8 + 4 * len(words), 0, *words)
            stored = tbl + b"".join(pieces)
        else:
            stored = raw
        extra = (b"\x00\x00" + struct.pack("<I", len(raw)) + b"\x00" * 4 + ft() * 3 + b"\x00" * 15
                 + struct.pack("<I", len(stored)))
        table += node(p.rpartition("/")[2], NODE_FILE) + extra
        data += stored

    # one root (%DEFAULT FOLDER%, the application's folder) holding the loose files and the sub-folders
    subs = [f for f in tree if f]
    table += node("%DEFAULT FOLDER%", NODE_FOLDER, len(tree.get("", [])) + len(subs)) + b"\x00" * _FOLDER_EXTRA
    for p in tree.get("", []):
        file_node(p)
    for folder in subs:
        table += node(folder, NODE_FOLDER, len(tree[folder])) + b"\x00" * _FOLDER_EXTRA
        for p in tree[folder]:
            file_node(p)
    main_count = 1
    # the first node starts on the main node's last byte (the high byte of its count: 0), and
    # the data begins main_size - 12 bytes after the 16-byte main node
    main_size = 15 + len(table) - 16 + 12
    head = MAGIC + b"\x00" * 60
    body = struct.pack("<I8xI", main_size, main_count)[:-1] + table
    return head + body + bytes(data)


def summary(res: dict[str, Any]) -> dict[str, Any]:
    return {"offset": res.get("offset"), "files": [{k: v for k, v in f.items() if k != "data"}
                                                   for f in res.get("files") or []][:500],
            "folders": (res.get("folders") or [])[:200], "errors": res.get("errors") or []}


def compare(own: dict[str, Any], tool_out: Path) -> dict[str, Any]:
    """The own reader's files against what evbunpack wrote in ``tool_out`` (path + SHA-256)."""
    theirs = set()
    if tool_out.is_dir():
        for p in tool_out.rglob("*"):
            if p.is_file():
                try:
                    theirs.add(f"{p.relative_to(tool_out).as_posix()} {hashlib.sha256(p.read_bytes()).hexdigest()[:16]}")
                except OSError:
                    continue
    mine = {f"{f['path']} {f['sha256'][:16]}" for f in own.get("files") or [] if f.get("sha256")}
    return {"both": sorted(mine & theirs)[:500], "only_evbunpack": sorted(theirs - mine)[:500],
            "only_docutracex": sorted(mine - theirs)[:500]}
