"""Own reader for Nuitka onefile executables (the files a onefile binary unpacks at run time).

Checked against real Nuitka by scripts/nuitka_check.py. Nuitka's onefile mode attaches a payload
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
sane names, wins.

Nuitka 4.x writes something else, and marks it with nothing: two uint64 (the size of a
table of contents and the size of what follows it), the table (per file: flags uint32 —
1 = executable, 2 = symlink, 4 = last —, a CRC32 when the binary checks its files, the
size uint64, the name and a symlink's target, each ending in a NUL) and then the contents
one after another, as one zstd stream or as they are. It is kept in the same resource, at
the end of the file (before the certificate of a signed one) or compiled into the program,
where it is found by its own table: every entry sane, ending exactly where the header says.

zstd comes from the ``zstandard`` package (or ``compression.zstd`` on Python 3.14+);
without it a compressed payload is reported, not read. Paths are made safe; sizes and
counts are bounded; a damaged payload gives what could be read, never an exception.
Nothing is executed.
"""

from __future__ import annotations

import hashlib
import itertools
import re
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
FLAG_EXEC, FLAG_LINK, FLAG_LAST = 1, 2, 4
ZSTD = b"\x28\xb5\x2f\xfd"
TOC_MAGIC = b"KAYKAY!"            # only in debug builds
MAX_TOC = 256 * 1024 * 1024
# the header of a table (its size, the size of the contents) and the flags of its first entry: high bytes are zero
_TOC_HEAD = re.compile(rb"(?s)(?=(?:[^\0]..|\0[^\0].)[\0-\x0f]\0{4}.{4}\0{4}[\0-\x07]\0{3})")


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
    while data[:4] == ZSTD and len(out) < limit:    # frame after frame; padding ends it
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
            out += d.decompress(data[pos:pos + 2048])
            pos += 2048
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


def _pe_certificate(blob: bytes) -> int:
    """Where the certificate of a signed PE starts (what was appended before signing ends there), or 0."""
    try:
        pe = struct.unpack_from("<I", blob, 0x3C)[0]
        at = pe + 24 + (144 if struct.unpack_from("<H", blob, pe + 24)[0] == 0x20B else 128)
        off, size = struct.unpack_from("<II", blob, at)
    except struct.error:
        return 0
    return off if size and off < len(blob) else 0


def find(blob: bytes) -> dict[str, Any] | None:
    """Where the payload is: ``{"start", "end", "container", "where"}`` (``end`` is where
    the size trailer starts, or None when only the magic was found)."""
    kind = _container(blob)
    cands: list[tuple[int, str]] = []
    if kind == "pe":
        r = _pe_resource(blob)
        if r:
            cands.append((min(r[0] + r[1], len(blob)), "RCDATA 27"))
        if cert := _pe_certificate(blob):
            cands.append((cert, "appended"))
    cands.append((len(blob), "appended"))
    for res_end, where in cands:
        if res_end < 11:
            continue
        size = struct.unpack_from("<Q", blob, res_end - 8)[0]
        start = res_end - 8 - size
        if 0 <= start < res_end - 8 and blob[start:start + 2] == MAGIC and blob[start + 2:start + 3] in b"XY":
            return {"start": start, "end": res_end - 8, "container": kind, "where": where}
    if toc := _find_toc(blob, kind, cands):
        return toc
    # macOS (payload compiled in) or a damaged trailer: the magic followed by a sane start
    for m in (b"KAY\x28\xb5\x2f\xfd", b"KAX", b"KAY"):
        i = blob.find(m)
        while i != -1:
            if _plausible(blob, i, kind):
                return {"start": i, "end": None, "container": kind, "where": "embedded"}
            i = blob.find(m, i + 1)
    return None


def _toc(blob: bytes, at: int, wide_first: bool) -> dict[str, Any] | None:
    """The table of contents whose header is at ``at``, if it reads whole: every entry sane and the last one, and only
    it, marked as such, just where the table ends."""
    if at < 0 or at + 16 > len(blob):
        return None
    size, body = struct.unpack_from("<QQ", blob, at)
    first, end = at + 16, at + 16 + size
    if not 14 <= size <= MAX_TOC or end + body > len(blob):
        return None
    for wide, crc in ((wide_first, True), (wide_first, False), (not wide_first, True), (not wide_first, False)):
        pos, out, total, last = first, [], 0, False
        try:
            while not last and len(out) < MAX_FILES:
                flags = struct.unpack_from("<I", blob, pos)[0]
                n = struct.unpack_from("<Q", blob, pos + (8 if crc else 4))[0]
                if flags & ~7 or n > MAX_FILE:
                    raise NuitkaError("bad entry")
                ent: dict[str, Any] = {"size": n}
                if crc:
                    ent["crc32"] = struct.unpack_from("<I", blob, pos + 4)[0]
                ent["name"], pos = _name(blob, pos + (16 if crc else 12), wide)
                if not _sane(ent["name"]):
                    raise NuitkaError("implausible name")
                if flags & FLAG_LINK:
                    ent["link"], pos = _name(blob, pos, wide)
                else:
                    ent["executable"] = bool(flags & FLAG_EXEC)
                if pos > end:
                    raise NuitkaError("past the table")
                total += n
                out.append(ent)
                last = bool(flags & FLAG_LAST)
        except (NuitkaError, UnicodeDecodeError, struct.error):
            continue
        if last and pos == end:
            lay = f"table of contents, {'utf-16le' if wide else 'utf-8'} names" + (", CRC32" if crc else "")
            return {"entries": out, "body": end, "stored": body, "total": total, "layout": lay}
    return None


def _find_toc(blob: bytes, kind: str, cands: list[tuple[int, str]]) -> dict[str, Any] | None:
    """The payload of Nuitka 4.x (see the top): at the end with its size after it, in the resource, or compiled in,
    where nothing marks it but its own table."""
    wide = kind == "pe"

    def there(at: int, where: str) -> dict[str, Any] | None:
        if 0 <= at and blob[at:at + 7] == TOC_MAGIC:
            at += 7
        t = _toc(blob, at, wide)
        return {"start": at, "end": t["body"] + t["stored"], "container": kind, "where": where, "toc": t} if t else None

    for end, where in cands:
        if end >= 8 and (got := there(end - 8 - struct.unpack_from("<Q", blob, end - 8)[0], where)):
            return got
    i = blob.find(TOC_MAGIC)
    while i != -1:
        if got := there(i, "embedded"):
            return got
        i = blob.find(TOC_MAGIC, i + 1)
    for m in _TOC_HEAD.finditer(blob):
        size, body = struct.unpack_from("<QQ", blob, m.start())
        if 14 <= size <= MAX_TOC and body and m.start() + 16 + size + body <= len(blob) and (got := there(m.start(), "embedded")):
            return got
    return None


def _plausible(blob: bytes, i: int, kind: str) -> bool:
    """Does the magic at ``i`` start a payload: a zstd stream, or a first entry with a sane name and size?"""
    if blob[i + 3:i + 7] == ZSTD:
        return True
    try:
        name, pos = _name(blob, i + 3, kind == "pe")
        sizes = [struct.unpack_from("<Q", blob, pos + n)[0] for n in (0, 1)]
    except (NuitkaError, UnicodeDecodeError, struct.error):
        return False
    return len(name) > 1 and _sane(name) and any(0 < n <= MAX_FILE for n in sizes)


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
            if raw[:4] != ZSTD:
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
    if "toc" in loc:
        return _read_toc(blob, loc["toc"], res, with_data)
    ind = blob[start + 2:start + 3]
    body = blob[start + 3:end] if end is not None else blob[start + 3:]
    res["compressed"] = ind == b"Y"
    streams: list[tuple[bytes, bool]] = []          # (entry stream, archive?)
    if ind == b"Y" and body[:4] == ZSTD:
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


def _read_toc(blob: bytes, toc: dict[str, Any], res: dict[str, Any], with_data: bool) -> dict[str, Any]:
    ents, stored = toc["entries"], toc["stored"]
    res.update(files=ents, layout=toc["layout"])
    body = blob[toc["body"]:toc["body"] + stored]
    res["compressed"] = stored != toc["total"] and body[:4] == ZSTD
    if not with_data:
        return res
    if toc["total"] > MAX_TOTAL:
        res["errors"].append("payload too large")
        return res
    if res["compressed"]:
        try:
            body = _unzstd(body, toc["total"] + 1)
        except Exception as exc:  # noqa: BLE001
            res["errors"].append(f"zstd: {exc}"[:300])
            return res
    pos = 0
    for e in ents:
        if "link" in e:
            continue
        data = body[pos:pos + e["size"]]
        pos += e["size"]
        if len(data) != e["size"] or e.get("crc32") and e["crc32"] != (zlib.crc32(data) or 1):
            res["errors"].append(f"{e['name']}: damaged"[:300])
            continue
        e.update(data=data, sha256=hashlib.sha256(data).hexdigest())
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


def build(files: dict[str, bytes], *, wide: bool = True, compress: bool = True, crc: bool = True,
          archive: bool = False, executable: set[str] | None = None, toc: bool = False,
          links: dict[str, str] | None = None) -> bytes:
    """A payload the way Nuitka writes it (for samples and tests): ``KA`` + indicator, the
    entries, the closing empty name, padding to 8 on Windows and the uint64 size; with
    ``toc``, the one of Nuitka 4.x (table of contents first; it can have symlinks)."""
    enc = "utf-16le" if wide else "utf-8"
    ex = executable or set()
    if toc:
        names = [*files, *(links or {})]
        table = bytearray()
        for name in names:
            link = (links or {}).get(name)
            data = files.get(name, b"")
            flags = (FLAG_LINK if link else FLAG_EXEC if name in ex else 0) | (FLAG_LAST if name == names[-1] else 0)
            table += struct.pack("<I", flags) + (struct.pack("<I", zlib.crc32(data) or 1) if crc else b"")
            table += struct.pack("<Q", len(data)) + (name + "\0" + (link + "\0" if link else "")).encode(enc)
        body = b"".join(files.values())
        body = _zstd_compress(body) if compress else body
        out = bytearray(struct.pack("<QQ", len(table), len(body)) + table + body)
        if wide and len(out) % 8:
            out += bytes(8 - len(out) % 8)
        return bytes(out) + struct.pack("<Q", len(out))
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
