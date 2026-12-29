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

def aplib_depack(src: bytes, max_size: int = MAX_FILE, used: list[int] | None = None, *, nspack: bool = False) -> bytes:
    """Raw aPLib stream → data. The first byte is a literal; then tag bits (MSB first,
    refilled one byte at a time) choose: 0 literal · 10 match with a gamma-coded offset
    high part (2 = reuse the last offset) · 110 short match (7-bit offset, length 2-3;
    offset 0 ends the stream) · 111 one byte 1-15 back (0 writes a zero). ``used`` gets the number of bytes read.
    ``nspack``: the variant of NSPack, where a match may reuse the last offset also right after another match."""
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
            if hi == 2 and (nspack or not after_match):
                offset = last_offset
                length = gamma()
            else:
                hi -= 2 if after_match and not nspack else 3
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
    if used is not None:
        used.append(pos)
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
        legacy = _legacy_nodes(blob, base)
        if legacy and len(legacy) >= len(nodes):
            nodes = legacy
            res["layout"] = "legacy (each file's data right after its node)"
        else:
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


def _legacy_nodes(blob: bytes, base: int) -> list[dict[str, Any]]:
    """The older layout (EVB 7.x): no table up front; every node is ``size`` + 4 bytes long (a
    file node ends with its sizes) and a file's data follows its node. The first node is
    the main node (type 0), whose count gives the top level."""
    pos, nodes, expected, seen = base + _HDR, [], 0, 0
    try:
        while len(nodes) < MAX_NODES:
            origin = pos
            size, children = struct.unpack_from("<I8xI", blob, pos)
            end = pos + 16
            while blob[end:end + 2] != b"\x00\x00":
                end += 2
                if end - pos > 2048 or end >= len(blob):
                    raise ValueError("unterminated node name")
            name = blob[pos + 16:end].decode("utf-16-le", "replace")
            kind = blob[end + 2]
            node_end = origin + size + 4
            if node_end > len(blob) or size < 12:
                raise ValueError("node past the end")
            if kind == 0:                                 # main node
                expected = children
                pos = node_end
                continue
            if kind == NODE_FILE:
                opt = node_end - 49                       # 2, original size, 4, 3 FILETIMEs, 7, stored size, 4
                fsize = struct.unpack_from("<I", blob, opt + 2)[0]
                stored = struct.unpack_from("<I", blob, opt + 2 + 4 + 4 + 24 + 7)[0]
                nodes.append({"type": "file", "name": name, "size": fsize, "stored": stored, "at": node_end})
                pos = node_end + stored
            elif kind == NODE_FOLDER:
                nodes.append({"type": "folder", "name": name, "children": children})
                expected += children
                pos = node_end
            else:
                break
            seen += 1
            if expected and seen >= expected:
                break
    except (struct.error, IndexError, ValueError):
        pass
    return nodes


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


def extract(blob: bytes, out: Path, restored_name: str = "") -> dict[str, Any]:
    """Write every file of the package under ``out``; the listing (without the data) is returned.
    With ``restored_name`` the packed program itself, restored (``restore``), is written too."""
    res = parse(blob)
    if restored_name and blob[:2] == b"MZ":
        r = restore(blob)
        if "data" in r:
            name = Path(restored_name).name or "restored.exe"
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            (out / name).write_bytes(r["data"])
            res["restored"] = {"name": name, "size": len(r["data"]), "notes": r["notes"],
                               "sha256": hashlib.sha256(r["data"]).hexdigest(), "signature": pe_signature(r["data"])}
        else:
            res["restore_error"] = r["error"]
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
    out = {"offset": res.get("offset"), "files": [{k: v for k, v in f.items() if k != "data"}
                                                  for f in res.get("files") or []][:500],
           "folders": (res.get("folders") or [])[:200], "errors": res.get("errors") or []}
    for k in ("layout", "restored", "restore_error"):
        if res.get(k):
            out[k] = res[k]
    return out


def pe_signature(b: bytes) -> str:
    """What a restored program is, independent of header fields a restorer may set differently:
    its sections (name + SHA-256 of the raw data) and its import / relocation / TLS / exception
    directories."""
    try:
        lay = _pe_layout(b)
    except (ValueError, struct.error):
        return ""
    secs = ",".join(f"{s['name'].decode('latin-1')}:{hashlib.sha256(b[s['rptr']:s['rptr'] + s['rsize']]).hexdigest()[:12]}"
                    for s in lay["secs"])
    dirs = ",".join("{:x}/{:x}".format(*struct.unpack_from("<II", b, lay["dirs"] + 8 * i)) for i in (1, 3, 5, 9))
    return f"{secs}|{dirs}"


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
    rest = own.get("restored") or {}
    if rest and tool_out.is_dir():
        # the restored program: compared by what it is (sections + directories), not byte for byte
        mine.add(f"{rest['name']} (restored program) {rest['signature']}")
        theirs.discard(next((t for t in theirs if t.startswith(rest["name"] + " ")), ""))
        theirs_pe = tool_out / rest["name"]
        if theirs_pe.is_file():
            theirs.add(f"{rest['name']} (restored program) {pe_signature(theirs_pe.read_bytes())}")
    return {"both": sorted(mine & theirs)[:500], "only_evbunpack": sorted(theirs - mine)[:500],
            "only_docutracex": sorted(mine - theirs)[:500]}


# --- restoring the packed program -------------------------------------------------------------

_IMPORT_AT = (84, 80, 76, 120, 108, 104)          # where EVB versions keep the original directories


def _pe_layout(b: bytes) -> dict[str, Any]:
    lfanew = struct.unpack_from("<I", b, 0x3C)[0]
    if b[:2] != b"MZ" or b[lfanew:lfanew + 4] != b"PE\x00\x00":
        raise ValueError("not a PE")
    nsec, = struct.unpack_from("<H", b, lfanew + 6)
    opt_size, = struct.unpack_from("<H", b, lfanew + 20)
    opt = lfanew + 24
    magic, = struct.unpack_from("<H", b, opt)
    pe64 = magic == 0x20B
    dirs = opt + (112 if pe64 else 96)
    sec_tab = opt + opt_size
    secs = []
    for i in range(nsec):
        o = sec_tab + 40 * i
        name = b[o:o + 8].rstrip(b"\x00")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", b, o + 8)
        secs.append({"name": name, "vsize": vsize, "va": va, "rsize": rsize, "rptr": rptr, "hdr": o})
    return {"lfanew": lfanew, "opt": opt, "pe64": pe64, "dirs": dirs, "sec_tab": sec_tab, "secs": secs,
            "nsec_at": lfanew + 6}


def _rva_off(lay: dict[str, Any], rva: int, skip: tuple[bytes, ...] = ()) -> int | None:
    for s in lay["secs"]:
        if s["name"] in skip:
            continue
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]) and rva - s["va"] < s["rsize"]:
            return s["rptr"] + rva - s["va"]
    return None


def _import_ok(b: bytes, lay: dict[str, Any], rva: int, size: int) -> bool:
    skip = (b".enigma1", b".enigma2")
    off = _rva_off(lay, rva, skip)
    if off is None or not 20 <= size <= 0x100000:
        return False
    name_rva = struct.unpack_from("<I", b, off + 12)[0]
    noff = _rva_off(lay, name_rva, skip)
    if noff is None:
        return False
    name = b[noff:noff + 64].split(b"\x00")[0].lower()
    return name.endswith((b".dll", b".drv", b".exe", b".sys")) and all(32 < c < 127 for c in name)


def restore(blob: bytes) -> dict[str, Any]:
    """The packed program without the EVB layer: ``.enigma1`` / ``.enigma2`` removed (the
    overlay kept), and the import, relocation, TLS and exception directories EVB moved put
    back from the copy it keeps at the start of ``.enigma1``. ``{"data", "notes"}`` or
    ``{"error"}``. The header copy is found by checking each known place (and then every
    dword) for an import table that really is one, so no version table is needed."""
    try:
        lay = _pe_layout(blob)
    except (ValueError, struct.error) as exc:
        return {"error": str(exc)}
    names = [s["name"] for s in lay["secs"]]
    if names[-2:] != [b".enigma1", b".enigma2"]:
        return {"error": "the last two sections are not .enigma1 / .enigma2"}
    e1, e2 = lay["secs"][-2], lay["secs"][-1]
    head = blob[e1["rptr"]:e1["rptr"] + 0x200]
    notes: list[str] = []
    found = None
    for at in (*_IMPORT_AT, *range(64, 0x100, 4)):
        if at + 24 > len(head):
            continue
        imp, imp_n, rel, rel_n, tls, tls_n = struct.unpack_from("<6I", head, at)
        if _import_ok(blob, lay, imp, imp_n):
            found = (at, imp, imp_n, rel, rel_n, tls, tls_n)
            break
    if found is None:
        return {"error": "the original import table was not found in .enigma1"}
    at, imp, imp_n, rel, rel_n, _tls, _tls_n = found
    out = bytearray(blob[:e1["rptr"]] + blob[e2["rptr"] + e2["rsize"]:])
    d = lay["dirs"]
    struct.pack_into("<II", out, d + 8, imp, imp_n)                      # 1: import
    struct.pack_into("<II", out, d + 5 * 8, rel, rel_n)                  # 5: base relocation
    notes.append(f"directories from .enigma1+0x{at:X}: import 0x{imp:X}/{imp_n}, relocations 0x{rel:X}/{rel_n}")
    keep = (b".enigma1", b".enigma2")
    # TLS: EVB keeps a copy of the directory at the start of .enigma1; the original is still in a section
    tls_len = 40 if lay["pe64"] else 24
    tls_copy = head[:tls_len]
    tls_rva = 0
    if tls_copy.strip(b"\x00"):
        for s in lay["secs"][:-2]:
            i = blob.find(tls_copy[:12], s["rptr"], s["rptr"] + s["rsize"])
            if i != -1:
                tls_rva = s["va"] + i - s["rptr"]
                break
    struct.pack_into("<II", out, d + 9 * 8, tls_rva, tls_len if tls_rva else 0)
    if tls_rva:
        notes.append(f"TLS directory at 0x{tls_rva:X}")
    # Exception directory (x64): EVB appends its loader's entries; keep the program's own
    exc_rva, exc_n = struct.unpack_from("<II", blob, d + 3 * 8)
    exc_off = _rva_off(lay, exc_rva) if exc_rva else None
    if exc_off is not None and exc_n:
        rows = []
        for i in range(0, exc_n - exc_n % 12, 12):
            begin = struct.unpack_from("<I", blob, exc_off + i)[0]
            sec = next((s for s in lay["secs"] if s["va"] <= begin < s["va"] + max(s["vsize"], s["rsize"])), None)
            if sec is None or sec["name"] in keep:
                break
            rows.append(blob[exc_off + i:exc_off + i + 12])
        table = b"".join(rows)
        place = None
        if table and _rva_off(lay, exc_rva, keep) is not None:
            place = exc_rva                                       # still inside the program's sections
        elif table:
            for s in lay["secs"][:-2]:
                j = out.find(b"\x00" * len(table), s["rptr"], s["rptr"] + s["rsize"])
                if j != -1:
                    out[j:j + len(table)] = table
                    place = s["va"] + j - s["rptr"]
                    break
        struct.pack_into("<II", out, d + 3 * 8, place or 0, len(table) if place else 0)
        notes.append(f"exception directory: {len(rows)} entr(y/ies)" if place else "exception directory dropped")
    # drop the two section headers, fix the count and the image size
    for s in (e1, e2):
        out[s["hdr"]:s["hdr"] + 40] = bytes(40)
    struct.pack_into("<H", out, lay["nsec_at"], len(lay["secs"]) - 2)
    sa = struct.unpack_from("<I", blob, lay["opt"] + 32)[0] or 0x1000
    last = lay["secs"][-3]
    struct.pack_into("<I", out, lay["opt"] + 56, (last["va"] + max(last["vsize"], last["rsize"]) + sa - 1) // sa * sa)
    return {"data": bytes(out), "notes": notes}
