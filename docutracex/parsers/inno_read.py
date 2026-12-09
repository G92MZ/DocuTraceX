"""Inno Setup installers read by DocuTraceX itself (first step to replace innounp).

Static, nothing runs. From the setup EXE:

1. the loader offset table (``rDlPtS`` + revision 1 with 32-bit fields, or
   revision 2 with 64-bit fields since Inno Setup 6.5; CRC-checked) gives where
   ``setup-0`` (the setup data) starts; without it, the ``Inno Setup Setup
   Data (x.y.z)`` identifier is looked for;
2. after that 64-byte identifier: the encryption header of 6.5+ (CRC-checked;
   ``full`` encryption means the setup data needs the password), then the first
   compressed block: header CRC, stored size (32-bit, 64-bit since 6.7) and the
   compressed flag, the data in 4 KiB chunks each preceded by its CRC32,
   compressed with LZMA1 (4.1.6+) or zlib;
3. the setup header: its leading ``String`` fields (UTF-16 in Unicode builds —
   AppName, AppVersion, AppPublisher, DefaultDirName… — counts per version from
   Inno Setup's own ``Struct.pas``, 5.5 to 7.2) and the four ``AnsiString``
   fields whose last one, ``CompiledCodeText``, is the compiled ``[Code]``
   (RemObjects Pascal Script ``IFPS``, read by :mod:`ifps`);
4. the rest of the block (languages, messages, files, icons, registry, [Run]…)
   scanned for its length-prefixed strings: paths with Inno constants
   (``{app}``, ``{tmp}``…), executables, URLs.

Files are not extracted yet (setup-1 / data entries): innoextract / innounp
still do that and are compared with this reader.
"""

from __future__ import annotations

import lzma
import re
import struct
import zlib
from typing import Any

LOADER_ID = b"rDlPtS\xcd\xe6\xd7\x7b\x0b\x2a"
SETUP_ID = b"Inno Setup Setup Data ("
MAX_HEADER = 64 * 1024 * 1024
MAX_STRINGS = 5000

# The String fields of TSetupHeader, by the Setup ID version that introduced the layout
# (Inno Setup's Projects/Src/Shared.Struct.pas at each release tag).
_BASE = ["AppName", "AppVerName", "AppId", "AppCopyright", "AppPublisher", "AppPublisherURL", "AppSupportPhone",
         "AppSupportURL", "AppUpdatesURL", "AppVersion", "DefaultDirName", "DefaultGroupName", "BaseFilename",
         "UninstallFilesDir", "UninstallDisplayName", "UninstallDisplayIcon", "AppMutex", "DefaultUserInfoName",
         "DefaultUserInfoOrg", "DefaultUserInfoSerial", "AppReadmeFile", "AppContact", "AppComments",
         "AppModifyPath", "CreateUninstallRegKey", "Uninstallable", "CloseApplicationsFilter"]
_V557 = _BASE + ["SetupMutex"]
_V600 = _V557 + ["ChangesEnvironment", "ChangesAssociations"]
_V630 = _V600 + ["ArchitecturesAllowed", "ArchitecturesInstallIn64BitMode"]
_V650 = _V630 + ["CloseApplicationsFilterExcludes", "SevenZipLibraryName"]
_V670 = _V650 + ["UsePreviousAppDir", "UsePreviousGroup", "UsePreviousSetupType", "UsePreviousTasks",
                 "UsePreviousUserInfo"]
_V720 = [n for n in _V670 if n != "BaseFilename"]
_LAYOUTS: list[tuple[tuple[int, ...], list[str]]] = [
    ((7, 2, 0), _V720), ((6, 7, 0), _V670), ((6, 5, 0), _V650), ((6, 3, 0), _V630), ((6, 0, 0), _V600),
    ((5, 5, 7), _V557), ((5, 5, 0), _BASE)]
_ANSI_FIELDS = ["LicenseText", "InfoBeforeText", "InfoAfterText", "CompiledCodeText"]

_CONST = re.compile(r"\{(?:app|tmp|sys|syswow64|sysnative|win|pf|pf32|pf64|autopf|commonpf|commonpf32|commonpf64|"
                    r"userpf|src|srcexe|cmd|group|autoappdata|userappdata|localappdata|commonappdata|userdocs|"
                    r"commondocs|autodocs|userdesktop|commondesktop|autodesktop|userstartup|commonstartup|"
                    r"autostartup|userstartmenu|commonstartmenu|autostartmenu|userprograms|commonprograms|"
                    r"autoprograms|sd|fonts|dotnet\w*|uninstallexe|usertemplates|commontemplates)\}", re.IGNORECASE)
_EXE = re.compile(r"(?i)\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta|msi|com|cpl|lnk)\b")
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>()]+")
_U16 = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")
_A8 = re.compile(rb"[\x20-\x7e]{6,}")


def _crc(b: bytes) -> int:
    return zlib.crc32(b) & 0xFFFFFFFF


def loader_table(data: bytes) -> dict[str, Any] | None:
    """The SetupLdr offset table (resource RCDATA 11111), CRC-checked."""
    pos = data.find(LOADER_ID)
    while pos >= 0:
        try:
            rev = struct.unpack_from("<I", data, pos + 12)[0]
            if rev == 1:
                f = struct.unpack_from("<IIIiII", data, pos + 16)
                body_len = 16 + 24
                out = {"revision": 1, "total_size": f[0], "offset_exe": f[1], "size_exe": f[2],
                       "offset0": f[4], "offset1": f[5]}
            elif rev == 2:
                f = struct.unpack_from("<qqIiqqI", data, pos + 16)
                body_len = 16 + 44
                out = {"revision": 2, "total_size": f[0], "offset_exe": f[1], "size_exe": f[2],
                       "offset0": f[4], "offset1": f[5]}
            else:
                out, body_len = None, 0
            if out is not None:
                crc = struct.unpack_from("<I", data, pos + body_len)[0]
                out["crc_ok"] = crc == _crc(data[pos:pos + body_len])
                out["at"] = pos
                return out
        except struct.error:
            pass
        pos = data.find(LOADER_ID, pos + 1)
    return None


def _version(setup_id: str) -> tuple[int, ...]:
    m = re.search(r"\((\d+)\.(\d+)\.(\d+)", setup_id)
    return tuple(int(x) for x in m.groups()) if m else (0, 0, 0)


def _layout(ver: tuple[int, ...]) -> list[str] | None:
    for since, names in _LAYOUTS:
        if ver >= since:
            return names
    return None


def _block(data: bytes, p: int, res: dict[str, Any]) -> tuple[bytes, bool] | None:
    """The first compressed block at ``p``: (stored data without chunk CRCs, compressed)."""
    try:
        hcrc = struct.unpack_from("<I", data, p)[0]
    except struct.error:
        return None
    for size, fmt in ((9, "<qB"), (5, "<IB")):
        hdr = data[p + 4:p + 4 + size]
        if len(hdr) == size and _crc(hdr) == hcrc:
            stored, compressed = struct.unpack(fmt, hdr)
            break
    else:
        return None
    q = p + 4 + size
    end = min(q + stored, len(data))
    if q + stored > len(data):
        res["errors"].append("setup data truncated")
    out = bytearray()
    bad = 0
    while q < end and len(out) < MAX_HEADER:
        crc = struct.unpack_from("<I", data, q)[0] if q + 4 <= end else None
        chunk = data[q + 4:min(q + 4 + 4096, end)]
        if crc is None or not chunk:
            break
        if _crc(chunk) != crc:
            bad += 1
        out += chunk
        q += 4 + len(chunk)
    if bad:
        res["errors"].append(f"{bad} chunk CRC mismatch(es)")
    return bytes(out), bool(compressed)


def _lzma1(raw: bytes, res: dict[str, Any]) -> bytes:
    if len(raw) < 5:
        return b""
    props, dict_size = raw[0], struct.unpack_from("<I", raw, 1)[0]
    if props >= 9 * 5 * 5:
        res["errors"].append("bad LZMA properties")
        return b""
    lc, rest = props % 9, props // 9
    lp, pb = rest % 5, rest // 5
    dec = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": max(dict_size, 4096), "lc": lc, "lp": lp, "pb": pb}])
    out = bytearray()
    body = raw[5:]
    try:
        for i in range(0, len(body), 65536):           # in pieces: a late error keeps what came before
            out += dec.decompress(body[i:i + 65536], max_length=MAX_HEADER - len(out))
            if len(out) >= MAX_HEADER or dec.eof:
                break
    except lzma.LZMAError as exc:
        res["errors"].append(f"LZMA: {exc}")
    return bytes(out)


def _strings_after(buf: bytes, start: int, unicode: bool) -> list[str]:
    """Length-prefixed strings in the entries that follow the setup header."""
    out: list[str] = []
    i, n = start, min(len(buf), start + 16 * 1024 * 1024)
    while i + 8 <= n and len(out) < MAX_STRINGS:
        ln = struct.unpack_from("<I", buf, i)[0]
        if 4 <= ln <= 8192 and i + 4 + ln <= n and (not unicode or ln % 2 == 0):
            raw = buf[i + 4:i + 4 + ln]
            s = raw.decode("utf-16-le", "replace") if unicode else raw.decode("cp1252", "replace")
            if s.isprintable() and "�" not in s and any(ch.isalnum() for ch in s):
                out.append(s)
                i += 4 + ln
                continue
        i += 1
    return out


def read(data: bytes) -> dict[str, Any] | None:
    """The Inno Setup header of a setup EXE; None when it is not Inno Setup."""
    res: dict[str, Any] = {"engine": "docutracex", "setup_id": "", "version": "", "unicode": False,
                           "loader_table": None, "encryption": "none", "compression": "", "header": {},
                           "compiled_code": None, "strings": [], "paths": [], "executables": [], "urls": [],
                           "errors": []}
    table = loader_table(data)
    off0 = None
    if table:
        res["loader_table"] = {k: v for k, v in table.items() if k != "at"}
        if 0 <= table["offset0"] < len(data) and data[table["offset0"]:table["offset0"] + 23] == SETUP_ID:
            off0 = table["offset0"]
    if off0 is None:
        off0 = data.find(SETUP_ID)
        if off0 < 0:
            return None if table is None else {**res, "errors": ["setup data not found (disk-spanned setup?)"]}
    sid = data[off0:off0 + 64].split(b"\0", 1)[0].decode("latin-1", "replace")
    res["setup_id"] = sid
    ver = _version(sid)
    res["version"] = ".".join(map(str, ver))
    res["unicode"] = "(u)" in sid or ver >= (6, 3, 0)
    p = off0 + 64
    try:
        ecrc = struct.unpack_from("<I", data, p)[0]
        enc = data[p + 4:p + 4 + 49]
        if len(enc) == 49 and _crc(enc) == ecrc and enc[0] <= 2:
            res["encryption"] = ("none", "files", "full")[enc[0]]
            p += 4 + 49
    except struct.error:
        return {**res, "errors": ["setup data truncated"]}
    if res["encryption"] == "full":
        res["errors"].append("setup data encrypted (Encryption=full): needs the password")
        return res
    blk = _block(data, p, res)
    if blk is None:
        res["errors"].append("unknown or corrupt compressed block header (Inno Setup older than 4.0.9?)")
        return res
    raw, compressed = blk
    if not compressed:
        res["compression"] = "stored"
        buf = raw
    elif ver >= (4, 1, 6):
        res["compression"] = "lzma"
        buf = _lzma1(raw, res)
    else:
        res["compression"] = "zlib"
        try:
            buf = zlib.decompressobj().decompress(raw, MAX_HEADER)
        except zlib.error as exc:
            res["errors"].append(f"zlib: {exc}")
            buf = b""
    res["header_size"] = len(buf)
    names = _layout(ver)
    q = 0
    if names is None:
        res["errors"].append(f"setup header layout of Inno Setup {res['version']} not known: strings only")
    else:
        fields = [(n, res["unicode"]) for n in names] + [(n, False) for n in _ANSI_FIELDS]
        for name, wide in fields:
            if q + 4 > len(buf):
                res["errors"].append("setup header truncated")
                break
            ln = struct.unpack_from("<I", buf, q)[0]
            if ln > len(buf) - q - 4:
                res["errors"].append(f"bad length for {name}")
                break
            raw_s = buf[q + 4:q + 4 + ln]
            q += 4 + ln
            if name == "CompiledCodeText":
                if raw_s:
                    res["compiled_code"] = raw_s
            elif raw_s:
                res["header"][name] = (raw_s.decode("utf-16-le", "replace") if wide
                                       else raw_s.decode("cp1252", "replace"))[:4000]
    if res["compiled_code"] is None:                      # unknown layout: the IFPS blob by its magic
        k = buf.find(b"IFPS")
        if k >= 4:
            ln = struct.unpack_from("<I", buf, k - 4)[0]
            if 0 < ln <= len(buf) - k:
                res["compiled_code"] = buf[k:k + ln]
    strings = _strings_after(buf, q, res["unicode"])
    res["strings"] = strings
    res["paths"] = _dedupe(s for s in strings if _CONST.search(s))[:500]
    res["executables"] = _dedupe(s for s in strings if _EXE.search(s) and ("\\" in s or "{" in s))[:500]
    blob = "\n".join(list(res["header"].values()) + strings)
    code = res["compiled_code"] or b""
    blob += "\n" + "\n".join(m.decode("utf-16-le") for m in _U16.findall(code))
    blob += "\n" + "\n".join(m.decode("latin-1") for m in _A8.findall(code))
    res["urls"] = _dedupe(u.rstrip(".,;)") for u in _URL.findall(blob))[:200]
    return res


def _dedupe(items: Any) -> list[Any]:
    seen: set[Any] = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


_SCRIPT_KEYS = ("AppName", "AppVerName", "AppId", "AppVersion", "AppPublisher", "AppPublisherURL", "AppSupportURL",
                "AppUpdatesURL", "AppCopyright", "DefaultDirName", "DefaultGroupName", "OutputBaseFilename",
                "AppMutex", "SetupMutex", "UninstallDisplayName", "ArchitecturesAllowed",
                "ArchitecturesInstallIn64BitMode", "AppContact", "AppComments")


def script_text(res: dict[str, Any]) -> str:
    """An ``install_script.iss``-style view of what was read (the [Setup] keys, the paths
    and executables the entries name). Not a full script: files and [Run] entries are
    not decoded yet."""
    h = dict(res.get("header") or {})
    if "BaseFilename" in h:
        h["OutputBaseFilename"] = h.pop("BaseFilename")
    lines = [(f"; Inno Setup {res.get('version')} — setup header read by DocuTraceX "
              f"({res.get('setup_id')}, {res.get('compression') or 'n/a'})"),
             "; Files and [Run] entries are not decoded yet: the strings the entries carry are listed below.",
             "", "[Setup]"]
    lines += [f"{k}={h[k]}" for k in _SCRIPT_KEYS if h.get(k)]
    if res.get("compiled_code"):
        lines += ["", "[Code]", (f"; compiled Pascal Script ({len(res['compiled_code'])} bytes): "
                                 "embedded/CompiledCode.bin")]
    for title, key in (("Paths with Inno Setup constants", "paths"), ("Executables named by the entries",
                                                                       "executables"), ("URLs", "urls")):
        if res.get(key):
            lines += ["", f"; {title}"] + [f";   {s}" for s in res[key][:200]]
    return "\n".join(lines) + "\n"
