"""Own reader for Nuitka onefile executables (the files a onefile binary unpacks at run time).

DocuTraceX's replacement for nuitka-extractor. Nuitka's onefile mode attaches a payload
to its bootstrap: on Windows inside the RCDATA resource 27, on Linux appended to the
ELF, on macOS compiled into the binary. The payload is ``KA`` + a compression byte
(``X`` plain, ``Y`` zstd), then one entry per file — its relative name ending in a NUL
(UTF-16LE on Windows, UTF-8 elsewhere), on POSIX a flags byte (1 = executable,
2 = symlink, whose target name follows instead of data), the size (uint64), a CRC32
(uint32) when the binary checks its files, and in archive mode the compressed size
(uint32) with each file a zstd frame of its own — and an empty name to close. In the
default mode the whole entry stream is one zstd stream. A uint64 after the payload
gives its size, so the start is found from the end.

Which optional fields are present is a build option the payload does not record, so
every layout is tried and the one that reads cleanly to the closing empty name, with
sane names, wins. nuitka-extractor always assumes the CRC32 and knows neither the
archive mode nor symlinks.

zstd comes from the ``zstandard`` package (or ``compression.zstd`` on Python 3.14+);
without it a compressed payload is reported, not read. Paths are made safe; sizes and
counts are bounded; a damaged payload gives what could be read, never an exception.
Nothing is executed.
"""

from __future__ import annotations

import hashlib
import itertools
import struct
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

MAGIC = b"KA"
RES_ID = 27                       # RT_RCDATA name Nuitka uses on Windows
MAX_FILES = 50000
MAX_TOTAL = 1024 * 1024 * 1024
MAX_FILE = 512 * 1024 * 1024
MAX_NAME = 4096
FLAG_EXEC, FLAG_LINK = 1, 2


class NuitkaError(ValueError):
    pass


# --- zstd ----------------------------------------------------------------------------------

def _zstd():
    try:
        from compression import zstd  # type: ignore[import-not-found]  # Python 3.14+
        return "stdlib", zstd
    except ImportError:
        pass
    try:
        import zstandard
        return "zstandard", zstandard
    except ImportError:
        return None, None


def zstd_available() -> bool:
    return _zstd()[0] is not None


def _unzstd(data: bytes, limit: int) -> bytes:
    """All the frames in ``data`` decompressed, at most ``limit`` bytes."""
    kind, mod = _zstd()
    if kind is None:
        raise NuitkaError("zstd payload and no zstd decoder (install the zstandard package)")
    out = bytearray()
    while data[:4] == b"\x28\xb5\x2f\xfd" and len(out) < limit:    # frame after frame; padding ends it
        if kind == "stdlib":
            d = mod.ZstdDecompressor()
            out += d.decompress(data, max_length=limit - len(out))
            if not d.eof:
                break
            data = d.unused_data
            continue
        d = mod.ZstdDecompressor().decompressobj()
        pos = 0
        while pos < len(data) and not d.eof and len(out) < limit:
            out += d.decompress(data[pos:pos + (1 << 20)])
            pos += 1 << 20
        if not d.eof:
            break
        data = d.unused_data + data[pos:]
    if len(out) > limit:
        del out[limit:]
    return bytes(out)


def _zstd_compress(data: bytes) -> bytes:
    kind, mod = _zstd()
    if kind is None:
        raise NuitkaError("no zstd encoder")
    if kind == "stdlib":
        return mod.compress(data)
    return mod.ZstdCompressor(level=3).compress(data)


# --- locating the payload ------------------------------------------------------------------

def _container(blob: bytes) -> str:
    if blob[:2] == b"MZ":
        return "pe"
    if blob[:4] == b"\x7fELF":
        return "elf"
    if blob[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    return "raw"


def _pe_resource(blob: bytes) -> tuple[int, int] | None:
    """(file offset, size) of the RCDATA resource 27, or None."""
    try:
        import pefile
        pe = pefile.PE(data=blob, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:  # noqa: BLE001
        return None
    for t in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []) or []:
        if t.id != 10:                                   # RT_RCDATA
            continue
        for n in getattr(getattr(t, "directory", None), "entries", []) or []:
            if n.id != RES_ID:
                continue
            for lang in getattr(getattr(n, "directory", None), "entries", []) or []:
                ds = lang.data.struct
                try:
                    off = pe.get_offset_from_rva(ds.OffsetToData)
                except Exception:  # noqa: BLE001, S112  (a bad resource entry: try the next)
                    continue
                return off, ds.Size
    return None


def find(blob: bytes) -> dict[str, Any] | None:
    """Where the payload is: ``{"start", "end", "container", "where"}`` (``end`` is where
    the size trailer starts, or None when only the magic was found)."""
    kind = _container(blob)
    cands: list[tuple[int, str]] = []
    if kind == "pe":
        r = _pe_resource(blob)
        if r:
            cands.append((min(r[0] + r[1], len(blob)), "RCDATA 27"))
    cands.append((len(blob), "appended"))
    for res_end, where in cands:
        if res_end < 11:
            continue
        size = struct.unpack_from("<Q", blob, res_end - 8)[0]
        start = res_end - 8 - size
        if 0 <= start < res_end - 8 and blob[start:start + 2] == MAGIC and blob[start + 2:start + 3] in b"XY":
            return {"start": start, "end": res_end - 8, "container": kind, "where": where}
    # macOS (payload compiled in) or a damaged trailer: the magic followed by a sane start
    for m in (b"KAY\x28\xb5\x2f\xfd", b"KAX", b"KAY"):
        i = blob.find(m)
        while i != -1:
            if _plausible(blob, i, kind):
                return {"start": i, "end": None, "container": kind, "where": "embedded"}
            i = blob.find(m, i + 1)
    return None


def _plausible(blob: bytes, i: int, kind: str) -> bool:
    head = blob[i + 3:i + 3 + 64]
    if head[:4] == b"\x28\xb5\x2f\xfd":
        return True
    try:
        if kind == "pe":
            name = head.split(b"\x00\x00")[0]
            name.decode("utf-16le")
            return len(name) > 2 and all(32 <= c < 127 for c in name[::2])
        name = head.split(b"\x00")[0]
        return len(name) > 1 and all(32 <= c < 127 for c in name)
    except UnicodeDecodeError:
        return False


# --- the entry stream ----------------------------------------------------------------------

class _Layout:
    def __init__(self, wide: bool, flags: bool, crc: bool, archive: bool):
        self.wide, self.flags, self.crc, self.archive = wide, flags, crc, archive

    def __repr__(self) -> str:
        return (f"{'utf-16le' if self.wide else 'utf-8'} names"
                + (", flags byte" if self.flags else "") + (", CRC32" if self.crc else "")
                + (", archive (zstd per file)" if self.archive else ""))


def _name(buf: bytes, pos: int, wide: bool) -> tuple[str, int]:
    if wide:
        j = pos
        while True:
            j = buf.find(b"\x00\x00", j)
            if j == -1 or (j - pos) % 2 == 0:
                break
            j += 1
        if j == -1 or j - pos > MAX_NAME * 2:
            raise NuitkaError("unterminated name")
        return buf[pos:j].decode("utf-16le"), j + 2
    j = buf.find(b"\x00", pos)
    if j == -1 or j - pos > MAX_NAME:
        raise NuitkaError("unterminated name")
    return buf[pos:j].decode("utf-8"), j + 1


def _sane(name: str) -> bool:
    return bool(name) and all(c >= " " and c not in "<>|\"?*" for c in name) and not name.startswith(("/", "\\"))


def _entries(buf: bytes, lay: _Layout, with_data: bool) -> tuple[list[dict[str, Any]], int]:
    """The entries read with ``lay``; raises on anything that does not fit."""
    pos, out, total = 0, [], 0
    while True:
        name, pos = _name(buf, pos, lay.wide)
        if not name:
            return out, pos
        if not _sane(name):
            raise NuitkaError(f"implausible name {name[:40]!r}")
        if len(out) >= MAX_FILES:
            raise NuitkaError("too many entries")
        ent: dict[str, Any] = {"name": name}
        flags = 0
        if lay.flags:
            if pos >= len(buf):
                raise NuitkaError("truncated")
            flags = buf[pos]
            pos += 1
            if flags & ~3:
                raise NuitkaError("bad flags")
            if flags & FLAG_LINK:
                target, pos = _name(buf, pos, lay.wide)
                ent.update(link=target, size=0)
                out.append(ent)
                continue
            ent["executable"] = bool(flags & FLAG_EXEC)
        if pos + 8 > len(buf):
            raise NuitkaError("truncated")
        size = struct.unpack_from("<Q", buf, pos)[0]
        pos += 8
        if size > MAX_FILE:
            raise NuitkaError("implausible size")
        if lay.crc:
            if pos + 4 > len(buf):
                raise NuitkaError("truncated")
            ent["crc32"] = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        stored = size
        if lay.archive:
            if pos + 4 > len(buf):
                raise NuitkaError("truncated")
            stored = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
        if pos + stored > len(buf):
            raise NuitkaError("truncated data")
        raw = buf[pos:pos + stored]
        pos += stored
        total += size
        if total > MAX_TOTAL:
            raise NuitkaError("payload too large")
        ent["size"] = size
        if lay.archive:
            if raw[:4] != b"\x28\xb5\x2f\xfd":
                raise NuitkaError("archive entry is not a zstd frame")
            ent["stored"] = stored
            if with_data:
                ent["data"] = _unzstd(raw, size + 1)
                if len(ent["data"]) != size:
                    raise NuitkaError("archive entry size mismatch")
        elif with_data:
            ent["data"] = raw
        if lay.crc and "data" in ent and ent["crc32"] not in (zlib.crc32(ent["data"]), 1):
            raise NuitkaError("CRC32 mismatch")
        out.append(ent)


def parse(blob: bytes, with_data: bool = True) -> dict[str, Any]:
    """``{"found", "offset", "container", "where", "compressed", "layout", "files", "errors"}``.
    Each file: ``name``, ``size`` and, when read, ``sha256`` / ``executable`` / ``link`` /
    ``crc32``; with ``with_data`` also ``data``."""
    res: dict[str, Any] = {"found": False, "files": [], "errors": []}
    loc = find(blob)
    if loc is None:
        res["errors"].append("no Nuitka onefile payload (KA header) found")
        return res
    start, end = loc["start"], loc["end"]
    res.update(found=True, offset=start, container=loc["container"], where=loc["where"])
    ind = blob[start + 2:start + 3]
    body = blob[start + 3:end] if end is not None else blob[start + 3:]
    res["compressed"] = ind == b"Y"
    streams: list[tuple[bytes, bool]] = []          # (entry stream, archive?)
    if ind == b"Y" and body[:4] == b"\x28\xb5\x2f\xfd":
        try:
            streams.append((_unzstd(body, MAX_TOTAL + 1), False))
        except Exception as exc:  # noqa: BLE001
            res["errors"].append(f"zstd: {exc}"[:300])
            return res
    elif ind == b"Y":
        streams.append((body, True))                # archive mode: each file its own frame
    else:
        streams.append((body, False))
    wide_first = loc["container"] == "pe"
    best: tuple[list[dict[str, Any]], _Layout] | None = None
    last_err = ""
    for buf, archive in streams:
        for wide, flags, crc in itertools.product((wide_first, not wide_first), (not wide_first, wide_first),
                                                  (True, False)):
            lay = _Layout(wide, flags, crc, archive)
            try:
                ents, used = _entries(buf, lay, with_data)
            except (NuitkaError, UnicodeDecodeError, struct.error) as exc:
                last_err = str(exc)
                continue
            rest = buf[used:]
            if end is not None and (len(rest) > 8 or rest.strip(b"\x00")):
                last_err = f"{len(rest)} byte(s) left after the last entry"
                continue
            best = (ents, lay)
            break
        if best:
            break
    if best is None:
        res["errors"].append(f"entry table unreadable ({last_err})"[:300])
        return res
    ents, lay = best
    res["layout"] = repr(lay)
    for e in ents:
        if "data" in e:
            e["sha256"] = hashlib.sha256(e["data"]).hexdigest()
    res["files"] = ents
    return res


def _safe(name: str) -> str:
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    clean = [p.replace(":", "_") for p in parts]
    return str(PurePosixPath(*clean)) if clean else ""


def extract(blob: bytes, out: Path) -> dict[str, Any]:
    """Write the payload's files under ``out``; adds ``written`` (relative paths)."""
    res = parse(blob, with_data=True)
    res["written"] = []
    for f in res["files"]:
        rel = _safe(f["name"])
        if not rel or "data" not in f:
            continue
        dest = out / rel
        if dest.exists():
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(f["data"])
        res["written"].append(rel)
    return res


def summary(res: dict[str, Any]) -> dict[str, Any]:
    keep = ("found", "offset", "container", "where", "compressed", "layout", "errors")
    return {**{k: res.get(k) for k in keep},
            "files": [{k: v for k, v in f.items() if k != "data"} for f in res.get("files", [])][:500],
            "count": len(res.get("files", []))}


def compare(own: dict[str, Any], tool_out: Path) -> dict[str, Any]:
    """Files (path + SHA-256) found by the own reader and by nuitka-extractor."""
    mine = {f"{_safe(f['name'])}  {f['sha256'][:16]}" for f in own.get("files", []) if f.get("sha256")}
    theirs = set()
    for p in sorted(tool_out.rglob("*")) if tool_out.is_dir() else []:
        if p.is_file():
            theirs.add(f"{p.relative_to(tool_out).as_posix()}  {hashlib.sha256(p.read_bytes()).hexdigest()[:16]}")
    return {"both": sorted(mine & theirs)[:500], "only_nuitka_extractor": sorted(theirs - mine)[:500],
            "only_docutracex": sorted(mine - theirs)[:500]}


def build(files: dict[str, bytes], *, wide: bool = True, compress: bool = True, crc: bool = True,
          archive: bool = False, executable: set[str] | None = None) -> bytes:
    """A payload the way Nuitka writes it (for samples and tests): ``KA`` + indicator, the
    entries, the closing empty name, padding to 8 on Windows and the uint64 size."""
    enc = "utf-16le" if wide else "utf-8"
    ex = executable or set()
    stream = bytearray()
    for name, data in files.items():
        stream += (name + "\0").encode(enc)
        if not wide:
            stream.append(FLAG_EXEC if name in ex else 0)
        stream += struct.pack("<Q", len(data))
        if crc:
            stream += struct.pack("<I", zlib.crc32(data) or 1)
        if archive and compress:
            frame = _zstd_compress(data)
            stream += struct.pack("<I", len(frame)) + frame
        else:
            stream += data
    stream += "\0".encode(enc)
    body = _zstd_compress(bytes(stream)) if compress and not archive else bytes(stream)
    out = bytearray(MAGIC + (b"Y" if compress else b"X") + body)
    if wide and len(out) % 8:
        out += bytes(8 - len(out) % 8)
    return bytes(out) + struct.pack("<Q", len(out))
