"""Entries and files of an Inno Setup installer, read by DocuTraceX itself (innounp / innoextract replacement).

Static, nothing runs. After the setup header (:mod:`inno_read`):

1. setup-0, first block: every record in the order Setup reads them (languages, messages, permissions, types,
   components, tasks, directories, signature keys, files, icons, INI, registry, deletions, [Run], [UninstallRun]),
   with the layouts of :mod:`inno_layout` (Inno Setup 5.4.2 to 7.2);
2. setup-0, second block: one location per stored file (chunk, offset inside it, size, hash). Its length must be
   exactly the number of files times the record: a wrong layout is noticed here, and nothing is extracted;
3. setup-1: chunks (``zlb\\x1a`` + data stored / zlib / bzip2 / LZMA1 / LZMA2) holding one or more files each. The
   CALL / JMP transform of executables is undone and every file is checked against its SHA-1 / SHA-256.

Not read: encrypted files (they need the password), disk-spanned setups (the data is in other files) and zstd.
"""

from __future__ import annotations

import bz2
import hashlib
import lzma
import re
import struct
import time
import zlib
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import inno_layout

CHUNK_ID = b"zlb\x1a"
BLOCK = 65536                       # the transform works on the same 64 KiB pieces as the compiler
MAX_ENTRIES = 200_000               # per record type
MAX_FILES = 20_000
MAX_TOTAL = 4 << 30
ORDER = (("Language", "LanguageEntry"), ("CustomMessage", "CustomMessageEntry"), ("Permission", "PermissionEntry"),
         ("Type", "TypeEntry"), ("Component", "ComponentEntry"), ("Task", "TaskEntry"), ("Dir", "DirEntry"),
         ("ISSigKey", "ISSigKeyEntry"), ("File", "FileEntry"), ("Icon", "IconEntry"), ("Ini", "IniEntry"),
         ("Registry", "RegistryEntry"), ("InstallDelete", "DeleteEntry"), ("UninstallDelete", "DeleteEntry"),
         ("Run", "RunEntry"), ("UninstallRun", "RunEntry"))
FIRST = (5, 4, 2)


class Layout(ValueError):
    """The records do not fit the layout known for this version (a modified or newer Inno Setup)."""


@lru_cache(maxsize=256)
def _fields(record: str, ver: tuple[int, ...], unicode: bool) -> tuple[tuple[Any, ...], ...] | None:
    """((name, kind, size, values), …) of a record in that version, strings first as they are on disk."""
    hist = (inno_layout.UNICODE if unicode else inno_layout.ANSI).get(record) or []
    text = next((t for since, t in reversed(hist) if ver >= since), None)
    if text is None:
        return None
    wide, ansi, rest = [], [], []
    for f in text.split():
        name, _, typ = f.partition(":")
        typ, _, vals = typ.partition("=")
        values = tuple(vals.split(",")) if vals else ()
        if not typ:
            wide.append((name, "S", 0, ()))
        elif typ == "A":
            ansi.append((name, "A", 0, ()))
        else:
            rest.append((name, typ[0], int(typ[1:] or 1), values))
    return tuple(wide + ansi + rest)


def _record(buf: bytes, p: int, fields: tuple[tuple[Any, ...], ...], unicode: bool) -> tuple[dict[str, Any], int]:
    out: dict[str, Any] = {}
    n = len(buf)
    for name, kind, size, values in fields:
        if kind in "SA":
            if p + 4 > n:
                raise Layout(f"{name}: past the end")
            ln = struct.unpack_from("<i", buf, p)[0]
            p += 4
            if ln < 0 or p + ln > n:
                raise Layout(f"{name}: bad length {ln}")
            raw = buf[p:p + ln]
            p += ln
            out[name] = raw if kind == "A" else raw.decode(
                "utf-16-le" if unicode or name == "LanguageName" else "cp1252", "replace")
            continue
        if p + size > n:
            raise Layout(f"{name}: past the end")
        raw = buf[p:p + size]
        p += size
        if kind == "x":
            out[name] = raw
        elif kind == "s":
            bits = int.from_bytes(raw, "little")
            out[name] = [v for i, v in enumerate(values) if bits >> i & 1]
        else:
            v = int.from_bytes(raw, "little", signed=kind == "i")
            if kind == "e":
                if v >= len(values):
                    raise Layout(f"{name}: value {v} out of range")
                out[name] = values[v]
            else:
                out[name] = v
    return out, p


def entries(first: bytes, second: bytes, ver: tuple[int, ...], unicode: bool) -> dict[str, Any]:
    """Every record of setup-0: ``{"Header": {…}, "File": [...], …, "FileLocation": [...]}``. Raises Layout."""
    fields = _fields("Header", ver, unicode)
    if fields is None:
        raise Layout(f"Inno Setup {'.'.join(map(str, ver))} is older than the layouts known (5.4.2)")
    head, p = _record(first, 0, fields, unicode)
    out: dict[str, Any] = {"Header": head}
    for name, rec in ORDER:
        num = "Num" + name + "Entries"
        count = head.get(num, 0)
        if not 0 <= count <= MAX_ENTRIES:
            raise Layout(f"{num}: {count}")
        rows = []
        if count:
            fields = _fields(rec, ver, unicode)
            if fields is None:
                raise Layout(f"no layout for {rec}")
            for _ in range(count):
                row, p = _record(first, p, fields, unicode)
                rows.append(row)
        out[name] = rows
    count = head.get("NumFileLocationEntries", 0)
    fields = _fields("FileLocationEntry", ver, unicode) or ()
    size = sum(f[2] for f in fields)
    if not 0 <= count <= MAX_ENTRIES or len(second) != count * size:
        raise Layout(f"file locations: {len(second)} bytes for {count} record(s) of {size}")
    rows, p = [], 0
    for _ in range(count):
        row, p = _record(second, p, fields, unicode)
        rows.append(row)
    out["FileLocation"] = rows
    return out


# --- setup-1 -------------------------------------------------------------------------------------------------------

def _untransform(buf: bytearray, offset: int) -> None:
    """Absolute CALL / JMP targets back to relative ones, in one 64 KiB piece at ``offset`` of the file."""
    end = len(buf) - 4
    i = 0
    find = re.compile(b"[\xe8\xe9]").search
    while i < end:
        m = find(buf, i, end)
        if m is None:
            return
        i = m.end()
        hi = buf[i + 3]
        if hi in (0, 0xFF):
            rel = (buf[i] | buf[i + 1] << 8 | buf[i + 2] << 16) - ((offset + i + 4) & 0xFFFFFF)
            if rel & 0x800000:
                buf[i + 3] = hi ^ 0xFF
            buf[i:i + 3] = (rel & 0xFFFFFF).to_bytes(3, "little")
        i += 4


class _Stream:
    """The data of a chunk, decompressed as it is asked for."""

    def __init__(self, data: Any, start: int, size: int, method: str, plain: int) -> None:
        """``plain``: the size of what it holds. No dictionary needs to be larger, whatever the file claims."""
        self.data, self.p, self.end = data, start, start + size
        self.buf = bytearray()
        self.pos = 0                                        # bytes given or skipped so far
        self.dec: Any = None
        if method == "cmZip":
            self.dec = zlib.decompressobj()
        elif method == "cmBzip":
            self.dec = bz2.BZ2Decompressor()
        elif method == "cmLZMA":
            if size < 5:
                raise ValueError("bad LZMA properties")
            props, dic = self.data[self.p], struct.unpack_from("<I", self.data, self.p + 1)[0]
            if props >= 225:
                raise ValueError("bad LZMA properties")
            self.p += 5
            self.dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA1, "dict_size": max(min(dic, plain), 4096), "lc": props % 9, "lp": props // 9 % 5,
                 "pb": props // 45}])
        elif method == "cmLZMA2":
            b = self.data[self.p] if size else 41
            if b > 40:
                raise ValueError("bad LZMA2 properties")
            self.p += 1
            dic = 0xFFFFFFFF if b == 40 else (2 | b & 1) << (b // 2 + 11)
            self.dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
                {"id": lzma.FILTER_LZMA2, "dict_size": max(min(dic, plain), 4096)}])
        elif method != "cmStored":
            raise ValueError(f"compression method {method[2:]} not read")

    def _more(self) -> bool:
        if self.dec is None:
            piece = self.data[self.p:min(self.p + BLOCK, self.end)]
            self.p += len(piece)
            self.buf += piece
            return bool(piece)
        if getattr(self.dec, "eof", False):
            return False
        limit = 1 << 20                                     # never a whole bomb in memory
        if isinstance(self.dec, (lzma.LZMADecompressor, bz2.BZ2Decompressor)):
            piece = b""
            if self.dec.needs_input:
                piece = self.data[self.p:min(self.p + BLOCK, self.end)]
                self.p += len(piece)
                if not piece:
                    return False
            self.buf += self.dec.decompress(piece, limit)
            return True
        piece = self.dec.unconsumed_tail
        if not piece:
            piece = self.data[self.p:min(self.p + BLOCK, self.end)]
            self.p += len(piece)
            if not piece:
                return False
        self.buf += self.dec.decompress(piece, limit)
        return True

    def read(self, n: int) -> bytearray:
        while len(self.buf) < n:
            if not self._more():
                raise ValueError("the compressed data ends before the file does")
        out = self.buf[:n]
        del self.buf[:n]
        self.pos += n
        return out

    def skip(self, n: int) -> None:
        while n > 0:
            n -= len(self.read(min(n, BLOCK)))


_BAD = re.compile(r'[\x00-\x1f<>:"|?*]')
_DEVICE = re.compile(r"(?i)^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)")


def safe_name(name: str) -> str:
    """``{app}\\bin\\x.exe`` → ``{app}/bin/x.exe``, never out of the output folder."""
    parts = []
    for part in re.split(r"[\\/]+", name):
        part = _BAD.sub("_", part).rstrip(". ")[:150]
        if part and part != "..":
            parts.append("_" + part if _DEVICE.match(part) else part)
    return "/".join(parts[-20:]) or "unnamed"


def file_name(entry: dict[str, Any], n: int) -> str:
    if entry.get("FileType") == "ftUninstExe" and not entry.get("DestName"):
        return "{app}\\unins000.exe"
    return (entry.get("DestName") or entry.get("SourceFilename") or f"file_{n}").replace("{{", "{")


def extract(data: Any, offset1: int, ents: dict[str, Any], out: Path, *, timeout: float = 300) -> dict[str, Any]:
    """Write every stored file under ``out``. ``{"files": [{name, size, sha256}], "skipped": […], "errors": […]}``;
    a file whose hash does not match is not kept."""
    res: dict[str, Any] = {"files": [], "skipped": [], "errors": [], "encrypted": 0, "stored": 0}
    locs = ents["FileLocation"]
    names: dict[int, list[str]] = {}
    for n, e in enumerate(ents["File"]):
        if 0 <= e["LocationEntry"] < len(locs):
            names.setdefault(e["LocationEntry"], []).append(file_name(e, n))
    res["stored"] = len(locs)
    if not locs:
        return res
    if not offset1:
        res["errors"].append("disk-spanned setup: the files are in its .bin parts, next to the EXE")
        return res
    method = ents["Header"].get("CompressMethod", "cmStored")
    chunks: dict[tuple[int, int], list[int]] = {}
    for i, loc in enumerate(locs):
        chunks.setdefault((loc["FirstSlice"], loc["StartOffset"]), []).append(i)
    used: dict[str, str] = {}
    t0, total = time.monotonic(), 0
    for (_slice, start), members in sorted(chunks.items()):
        members.sort(key=lambda i: (locs[i]["ChunkSuboffset"], i))
        first = locs[members[0]]
        flags = {f.lower().removeprefix("flo").removeprefix("fo") for f in first["Flags"]}
        if "chunkencrypted" in flags:
            res["encrypted"] += len(members)
            continue
        at = offset1 + start
        stream: _Stream | None = None
        for i in members:
            loc = locs[i]
            label = names.get(i, [f"file_{i}"])[0]
            if time.monotonic() - t0 > timeout:
                res["errors"].append(f"stopped after {timeout:g} s")
                return res
            if len(res["files"]) >= MAX_FILES or total + loc["OriginalSize"] > MAX_TOTAL:
                res["errors"].append("stopped at the size / number of files limit")
                return res
            try:
                if stream is None or loc["ChunkSuboffset"] < stream.pos:
                    size = loc["ChunkCompressedSize"]
                    if start < 0 or size < 0 or loc["OriginalSize"] < 0 or at + 4 + size > len(data):
                        raise ValueError("outside the installer (truncated?)")
                    if data[at:at + 4] != CHUNK_ID:
                        raise ValueError("no chunk where the table says")
                    stream = _Stream(data, at + 4, size, method if "chunkcompressed" in flags else "cmStored",
                                     max(locs[k]["ChunkSuboffset"] + locs[k]["OriginalSize"] for k in members))
                stream.skip(loc["ChunkSuboffset"] - stream.pos)
                rel = _unique(safe_name(label), used)
                dest = out / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                want = loc.get("SHA256Sum") or loc.get("SHA1Sum")
                check, sha = hashlib.new("sha256" if len(want) == 32 else "sha1"), hashlib.sha256()
                calls = any(f.lower().endswith("callinstructionoptimized") for f in loc["Flags"])
                left, off = loc["OriginalSize"], 0
                with dest.open("wb") as fh:
                    while left:
                        piece = stream.read(min(left, BLOCK))
                        if calls and len(piece) >= 5:
                            _untransform(piece, off)
                        check.update(piece)
                        sha.update(piece)
                        fh.write(piece)
                        off += len(piece)
                        left -= len(piece)
                total += off
                if check.digest() != want:
                    dest.unlink()
                    used.pop(rel.lower(), None)
                    res["errors"].append(f"{label}: hash mismatch")
                    continue
                res["files"].append({"name": rel, "size": off, "sha256": sha.hexdigest(),
                                     **({"also": names[i][1:20]} if len(names.get(i, [])) > 1 else {})})
            except (ValueError, OSError, EOFError, zlib.error, lzma.LZMAError, IndexError, struct.error) as exc:
                res["errors"].append(f"{label}: {exc}"[:300])
                stream = None
                if len(res["errors"]) >= 50:
                    res["errors"].append("too many errors: stopped")
                    return res
    if res["encrypted"]:
        res["skipped"].append(f"{res['encrypted']} encrypted file(s): the setup needs its password")
    return res


def _unique(rel: str, used: dict[str, str]) -> str:
    """Two files for the same path (one per architecture, say): the second is ``name,1.ext``, as innounp does."""
    cand, n = rel, 0
    stem, dot, ext = rel.rpartition(".")
    if not dot or "/" in ext:
        stem, dot, ext = rel, "", ""
    while cand.lower() in used:
        n += 1
        cand = f"{stem},{n}{dot}{ext}"
    used[cand.lower()] = rel
    return cand


# --- the script view -------------------------------------------------------------------------------------------------

_ROOTS = {0x80000000: "HKCR", 0x80000001: "HKCU", 0x80000002: "HKLM", 0x80000003: "HKU", 0x80000005: "HKCC", 1: "HKA"}
_BITS = {"eb32Bit": "32bit", "eb64Bit": "64bit", "ebNativeBit": "nativebit", "ebCurrentProcessBit": "currentprocessbit"}
_VALUE = {"rtNone": "none", "rtString": "string", "rtExpandString": "expandsz", "rtDWord": "dword", "rtBinary": "binary",
          "rtMultiString": "multisz", "rtQWord": "qword"}
_COMMON = ("Components", "Tasks", "Languages", "Check", "AfterInstall", "BeforeInstall")


def _q(v: Any) -> str:
    return '"' + str(v).replace('"', '""').replace("\r", " ").replace("\n", " ") + '"'


def _flags(row: dict[str, Any], extra: tuple[str, ...] = ()) -> str:
    names = [f[2:].lower() for f in row.get("Options") or [] if f not in ("ioHasValue",)]
    names = [{"run32bit": "32bit", "run64bit": "64bit"}.get(n, n) for n in names]
    if row.get("Bitness") in _BITS:
        names.append(_BITS[row["Bitness"]])
    return " ".join([*names, *extra])


def _line(pairs: list[tuple[str, Any]], row: dict[str, Any], flags: str = "") -> str:
    out = [f"{k}: {v if raw else _q(v)}" for k, v, raw in
           ((p[0], p[1], len(p) > 2) for p in pairs) if v not in (None, "")]
    out += [f"{k}: {_q(row[k])}" for k in _COMMON if row.get(k)]
    if flags:
        out.append(f"Flags: {flags}")
    return "; ".join(out)


def root_name(row: dict[str, Any]) -> str:
    root = _ROOTS.get(row["RootKey"] & 0xFFFFFFFF, f"0x{row['RootKey'] & 0xFFFFFFFF:X}")
    opts = row.get("Options") or []
    if "ro64Bit" in opts or row.get("Bitness") == "eb64Bit":
        return root + "64"
    return root + "32" if "ro32Bit" in opts or row.get("Bitness") == "eb32Bit" else root


def value_data(row: dict[str, Any]) -> str:
    """The data of a [Registry] entry; binary values, kept as one character per byte, back in hexadecimal."""
    v = row["ValueData"]
    return " ".join(f"{ord(c) & 0xFF:02x}" for c in v[:65536]) if row["Typ"] == "rtBinary" else v


def _run_line(r: dict[str, Any]) -> str:
    wait = {"rwNoWait": ("nowait",), "rwWaitUntilIdle": ("waituntilidle",)}.get(r.get("Wait", ""), ())
    show = {0: ("runhidden",), 2: ("runminimized",), 3: ("runmaximized",), 7: ("runminimized",)}.get(r.get("ShowCmd", 1), ())
    return _line([("Filename", r["Name"]), ("Parameters", r["Parameters"]), ("WorkingDir", r["WorkingDir"]),
                  ("RunOnceId", r["RunOnceId"]), ("StatusMsg", r["StatusMsg"]), ("Verb", r.get("Verb")),
                  ("Description", r["Description"])], r, _flags(r, wait + show))


def sections(ents: dict[str, Any]) -> list[tuple[str, list[str]]]:
    """The entries as the lines of an ``.iss`` script: [(section, lines)]."""
    files = []
    for n, f in enumerate(ents["File"]):
        if f.get("FileType") == "ftUninstExe":
            continue
        name = file_name(f, n)
        folder, _, base = name.rpartition("\\")
        files.append(_line([("Source", name if f["LocationEntry"] >= 0 else f["SourceFilename"]), ("DestDir", folder),
                            ("DestName", base), ("FontInstall", f.get("InstallFontName"))], f,
                           _flags(f, ("external",) if f["LocationEntry"] < 0 else ())))
    out = [
        ("Languages", [_line([("Name", x["Name"])], {}) for x in ents["Language"]]),
        ("Types", [_line([("Name", x["Name"]), ("Description", x["Description"])], x) for x in ents["Type"]]),
        ("Components", [_line([("Name", x["Name"]), ("Description", x["Description"]), ("Types", x["Types"])], {})
                        for x in ents["Component"]]),
        ("Tasks", [_line([("Name", x["Name"]), ("Description", x["Description"])],
                         {"Components": x["Components"], "Check": x["Check"]}, _flags(x)) for x in ents["Task"]]),
        ("Dirs", [_line([("Name", x["DirName"])], x, _flags(x)) for x in ents["Dir"]]),
        ("Files", files),
        ("Icons", [_line([("Name", x["IconName"]), ("Filename", x["Filename"]), ("Parameters", x["Parameters"]),
                          ("WorkingDir", x["WorkingDir"]), ("IconFilename", x["IconFilename"]), ("Comment", x["Comment"])],
                         x, _flags(x)) for x in ents["Icon"]]),
        ("INI", [_line([("Filename", x["Filename"]), ("Section", x["Section"]), ("Key", x["Entry"]), ("String", x["Value"])],
                       x, _flags(x)) for x in ents["Ini"]]),
        ("Registry", [_line([("Root", root_name(x), True), ("Subkey", x["Subkey"]),
                             ("ValueType", "" if x["Typ"] == "rtNone" else _VALUE[x["Typ"]], True),
                             ("ValueName", x["ValueName"]), ("ValueData", value_data(x))], x,
                            _flags({"Options": [o for o in x["Options"] if o not in ("ro32Bit", "ro64Bit")]}))
                      for x in ents["Registry"]]),
        ("InstallDelete", [_line([("Type", {"dfFiles": "files", "dfFilesAndOrSubdirs": "filesandordirs",
                                            "dfDirIfEmpty": "dirifempty"}[x["DeleteType"]], True), ("Name", x["Name"])], x)
                           for x in ents["InstallDelete"]]),
        ("UninstallDelete", [_line([("Type", {"dfFiles": "files", "dfFilesAndOrSubdirs": "filesandordirs",
                                              "dfDirIfEmpty": "dirifempty"}[x["DeleteType"]], True), ("Name", x["Name"])], x)
                             for x in ents["UninstallDelete"]]),
        ("Run", [_run_line(x) for x in ents["Run"]]),
        ("UninstallRun", [_run_line(x) for x in ents["UninstallRun"]]),
    ]
    return [(k, v) for k, v in out if v]
