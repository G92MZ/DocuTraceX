"""Own reader for Windows shortcuts (.lnk, MS-SHLLINK).

DocuTraceX's replacement for LnkParse3 / pylnk3. Reads the ShellLinkHeader, the
LinkTargetIDList (shell items: root folder, volume, folders / files with their long
names from the 0xBEEF0004 extension, URIs), the LinkInfo (volume ID with drive type,
serial and label, local base path, network share), the StringData (description,
relative path, working directory, arguments, icon location — ANSI or UTF-16) and every
ExtraData block (environment variables, console, tracker with machine ID and object
IDs, console code page, special / known folder, Darwin, icon environment, shim layer,
property store with its string and integer values, Vista ID list).

The result has the same shape and key names as LnkParse3's ``get_json()``, so the
rest of DocuTraceX reads either. Malformed shortcuts are read as far as they go:
every offset and count is checked against the file, a field that does not fit ends
that part with an entry in ``errors`` instead of an exception. What lies after the
terminal block is reported as ``appended`` (offset, size, first bytes) — payloads
hidden in shortcuts sit there. Nothing is executed or resolved.
"""

from __future__ import annotations

import re
import struct
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

CLSID = "00021401-0000-0000-C000-000000000046"
MAX_SIZE = 64 * 1024 * 1024
MAX_STRING = 65535

LINK_FLAGS = ["HasTargetIDList", "HasLinkInfo", "HasName", "HasRelativePath", "HasWorkingDir", "HasArguments",
              "HasIconLocation", "IsUnicode", "ForceNoLinkInfo", "HasExpString", "RunInSeparateProcess",
              "Unused1", "HasDarwinID", "RunAsUser", "HasExpIcon", "NoPidlAlias", "Unused2",
              "RunWithShimLayer", "ForceNoLinkTrack", "EnableTargetMetadata", "DisableLinkPathTracking",
              "DisableKnownFolderTracking", "DisableKnownFolderAlias", "AllowLinkToLink", "UnaliasOnSave",
              "PreferEnvironmentPath", "KeepLocalIDListForUNCTarget"]
FILE_FLAGS = ["FILE_ATTRIBUTE_READONLY", "FILE_ATTRIBUTE_HIDDEN", "FILE_ATTRIBUTE_SYSTEM", "Reserved1",
              "FILE_ATTRIBUTE_DIRECTORY", "FILE_ATTRIBUTE_ARCHIVE", "Reserved2", "FILE_ATTRIBUTE_NORMAL",
              "FILE_ATTRIBUTE_TEMPORARY", "FILE_ATTRIBUTE_SPARSE_FILE", "FILE_ATTRIBUTE_REPARSE_POINT",
              "FILE_ATTRIBUTE_COMPRESSED", "FILE_ATTRIBUTE_OFFLINE", "FILE_ATTRIBUTE_NOT_CONTENT_INDEXED",
              "FILE_ATTRIBUTE_ENCRYPTED"]
SHOW = {1: "SW_SHOWNORMAL", 3: "SW_SHOWMAXIMIZED", 7: "SW_SHOWMINNOACTIVE"}
DRIVE = {0: "DRIVE_UNKNOWN", 1: "DRIVE_NO_ROOT_DIR", 2: "DRIVE_REMOVABLE", 3: "DRIVE_FIXED", 4: "DRIVE_REMOTE",
         5: "DRIVE_CDROM", 6: "DRIVE_RAMDISK"}
BLOCKS = {0xA0000001: "ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK", 0xA0000002: "CONSOLE_PROPERTIES_BLOCK",
          0xA0000003: "DISTRIBUTED_LINK_TRACKER_BLOCK", 0xA0000004: "CONSOLE_CODEPAGE_BLOCK",
          0xA0000005: "SPECIAL_FOLDER_LOCATION_BLOCK", 0xA0000006: "DARWIN_BLOCK",
          0xA0000007: "ICON_LOCATION_BLOCK", 0xA0000008: "SHIM_LAYER_BLOCK",
          0xA0000009: "METADATA_PROPERTIES_BLOCK", 0xA000000A: "VISTA_AND_ABOVE_IDLIST_DATA_BLOCK",
          0xA000000B: "KNOWN_FOLDER_LOCATION_BLOCK", 0xA000000C: "SHELL_ITEM_IDENTIFIER_BLOCK"}
ROOT_GUIDS = {"20D04FE0-3AEA-1069-A2D8-08002B30309D": "My Computer",
              "450D8FBA-AD25-11D0-98A8-0800361B1103": "My Documents",
              "208D2C60-3AEA-1069-A2D7-08002B30309D": "Network",
              "59031A47-3F72-44A7-89C5-5595FE6B30EE": "Users Files",
              "871C5380-42A0-1069-A2EA-08002B30309D": "Internet Explorer",
              "21EC2020-3AEA-1069-A2DD-08002B30309D": "Control Panel"}


class _Short(ValueError):
    pass


def _guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b))).upper()


def _filetime(v: int) -> str | None:
    if not v:
        return None
    try:
        return str((datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=v // 10)).replace(microsecond=0))
    except OverflowError:
        return None


def _cstr(b: bytes, off: int, wide: bool, end: int | None = None) -> str:
    end = len(b) if end is None else min(end, len(b))
    if off < 0 or off >= end:
        return ""
    if wide:
        j = off
        while j + 1 < end and b[j:j + 2] != b"\x00\x00":
            j += 2
        return b[off:j].decode("utf-16le", "replace")
    j = b.find(b"\x00", off, end)
    return b[off:end if j == -1 else j].decode("cp1252", "replace")


def _u(fmt: str, b: bytes, off: int) -> tuple:
    if off < 0 or off + struct.calcsize(fmt) > len(b):
        raise _Short(f"field at {off} past the end")
    return struct.unpack_from(fmt, b, off)


# --- shell items ---------------------------------------------------------------------------

def _beef0004(ext: bytes) -> str:
    """The long name in a 0xBEEF0004 extension block (offset by version, per libfwsi)."""
    if len(ext) < 20 or ext[4:8] != b"\x04\x00\xef\xbe":
        return ""
    ver = struct.unpack_from("<H", ext, 2)[0]
    off = 18
    if ver >= 7:
        off += 18
    if ver >= 3:
        off += 2
    if ver >= 9:
        off += 4
    if ver >= 8:
        off += 4
    return _cstr(ext, off, True)


def _item(d: bytes) -> dict[str, Any]:
    t = d[0] if d else 0
    if t == 0x1F and len(d) >= 18:
        g = _guid(d[2:18])
        return {"class": "Root Folder", "sort_index": ROOT_GUIDS.get(g, "Unknown"), "sort_index_value": d[1], "guid": g}
    if t & 0x70 == 0x20:
        return {"class": "Volume Item", "flags": hex(t & 0x0F), "volume_name": _cstr(d, 1, False, 1 + 24)}
    if t & 0x70 == 0x30 and len(d) >= 12:
        size, _date, _time, attrs = struct.unpack_from("<IHHH", d, 2)
        wide = bool(t & 0x04)
        name = _cstr(d, 12, wide)
        it: dict[str, Any] = {"class": "File entry", "flags": "Is directory" if t & 0x01 else "Is file",
                              "file_size": size, "file_attribute_flags": attrs, "primary_name": name}
        k = d.find(b"\x04\x00\xef\xbe", 12)
        if k >= 4:
            long_name = _beef0004(d[k - 4:])
            if long_name:
                it["long_name"] = long_name
        return it
    if t == 0x61:
        wide = bool(d[1] & 0x80) if len(d) > 1 else False
        raw = d[4:].decode("utf-16le" if wide else "cp1252", "replace")
        m = re.search(r"[A-Za-z][\w+.-]*://[^\x00]+", raw)
        if m:
            return {"class": "URI", "uri": m.group(0)}
    return {"class": "Unknown", "type": hex(t), "size": len(d) + 2}


def _idlist(b: bytes, off: int) -> tuple[dict[str, Any], int]:
    (size,) = _u("<H", b, off)
    end = off + 2 + size
    if end > len(b):
        raise _Short("IDList past the end")
    items, p = [], off + 2
    while p + 2 <= end:
        (n,) = struct.unpack_from("<H", b, p)
        if n == 0:
            break
        if n < 2 or p + n > end:
            items.append({"class": "Unknown", "error": "shell item past the IDList"})
            break
        items.append(_item(b[p + 2:p + n]))
        p += n
    return {"size": size, "items": items}, end


# --- LinkInfo ------------------------------------------------------------------------------

def _link_info(b: bytes, off: int) -> tuple[dict[str, Any], int]:
    size, hsize, flags, vol_off, lbp_off, cnr_off, cps_off = _u("<7I", b, off)
    end = off + size
    if size < 0x1C or end > len(b):
        raise _Short("LinkInfo past the end")
    li = b[off:end]
    r: dict[str, Any] = {"link_info_size": size, "link_info_header_size": hsize, "link_info_flags": flags,
                         "volume_id_offset": vol_off, "local_base_path_offset": lbp_off,
                         "common_network_relative_link_offset": cnr_off, "common_path_suffix_offset": cps_off}
    if hsize >= 0x24 and len(li) >= 0x24:
        lbp_u, cps_u = struct.unpack_from("<II", li, 0x1C)
        if flags & 1 and lbp_u:
            r["local_base_path_unicode"] = _cstr(li, lbp_u, True)
        if cps_u:
            r["common_path_suffix_unicode"] = _cstr(li, cps_u, True)
    if flags & 1:
        r["local_base_path"] = _cstr(li, lbp_off, False)
        r["location"] = "Local"
        if vol_off and vol_off + 16 <= len(li):
            vs, dt, serial, lab = struct.unpack_from("<4I", li, vol_off)
            loc = {"volume_id_size": vs, "r_drive_type": dt, "drive_type": DRIVE.get(dt, "DRIVE_UNKNOWN"),
                   "drive_serial_number": hex(serial), "volume_label_offset": lab}
            if lab == 0x14 and vol_off + 20 <= len(li):
                loc["volume_label_unicode"] = _cstr(li, vol_off + struct.unpack_from("<I", li, vol_off + 16)[0], True)
            else:
                loc["volume_label"] = _cstr(li, vol_off + lab, False, vol_off + vs)
            r["location_info"] = loc
    if flags & 2 and cnr_off and cnr_off + 20 <= len(li):
        cs, cf, net_off, dev_off, prov = struct.unpack_from("<5I", li, cnr_off)
        loc = {"common_network_relative_link_size": cs, "common_network_relative_link_flags": cf,
               "net_name": _cstr(li, cnr_off + net_off, False), "r_network_provider_type": hex(prov)}
        if cf & 1 and dev_off:
            loc["device_name"] = _cstr(li, cnr_off + dev_off, False)
        if flags & 1:                                   # both: the volume keeps location_info
            r["location"] = "Local and network"
            r["network_location_info"] = loc
        else:                                           # LnkParse3 keeps a share in location_info
            r["location"] = "Network"
            r["location_info"] = loc
    if cps_off:
        r["common_path_suffix"] = _cstr(li, cps_off, False)
    return r, end


# --- ExtraData -----------------------------------------------------------------------------

def _props(d: bytes) -> list[dict[str, Any]]:
    """Serialized property stores: their string / integer values."""
    out, p = [], 0
    while p + 24 <= len(d):
        (ssize,) = struct.unpack_from("<I", d, p)
        if ssize < 24 or d[p + 4:p + 8] != b"1SPS":
            break
        fmt = _guid(d[p + 8:p + 24])
        named = fmt == "D5CDD505-2E9C-101B-9397-08002B2CF9AE"
        q, end = p + 24, min(p + ssize, len(d))
        while q + 9 <= end:
            (vsize,) = struct.unpack_from("<I", d, q)
            if vsize == 0 or q + vsize > end:
                break
            if named:
                (nlen,) = struct.unpack_from("<I", d, q + 4)
                key: Any = _cstr(d, q + 9, True, q + 9 + nlen)
                val_off = q + 9 + nlen
            else:
                key = struct.unpack_from("<I", d, q + 4)[0]
                val_off = q + 9
            ent: dict[str, Any] = {"format_id": fmt, "id": key}
            if val_off + 4 <= q + vsize:
                (vt,) = struct.unpack_from("<H", d, val_off)
                v = val_off + 4
                ent["value_type"] = hex(vt)
                if vt == 0x1F and v + 4 <= q + vsize:
                    ent["value"] = _cstr(d, v + 4, True, q + vsize)
                elif vt == 0x1E and v + 4 <= q + vsize:
                    ent["value"] = _cstr(d, v + 4, False, q + vsize)
                elif vt in (0x13, 0x03) and v + 4 <= q + vsize:
                    ent["value"] = struct.unpack_from("<I", d, v)[0]
                elif vt in (0x15, 0x14, 0x40) and v + 8 <= q + vsize:
                    ent["value"] = struct.unpack_from("<Q", d, v)[0]
                elif vt == 0x48 and v + 16 <= q + vsize:
                    ent["value"] = _guid(d[v:v + 16])
            out.append(ent)
            q += vsize
        p += ssize
    return out


def _block(sig: int, d: bytes) -> dict[str, Any]:
    """``d`` is the whole block, size and signature included."""
    r: dict[str, Any] = {"size": len(d)}
    if sig in (0xA0000001, 0xA0000006, 0xA0000007) and len(d) >= 788:
        a, w = _cstr(d, 8, False, 268), _cstr(d, 268, True, 788)
        if sig == 0xA0000006:
            r.update(darwin_data_ansi=a, darwin_data_unicode=w)
        else:
            r.update(target_ansi=a, target_unicode=w)
    elif sig == 0xA0000003 and len(d) >= 96:
        length, version = struct.unpack_from("<II", d, 8)
        r.update(length=length, version=version, machine_identifier=_cstr(d, 16, False, 32),
                 droid_volume_identifier=_guid(d[32:48]), droid_file_identifier=_guid(d[48:64]),
                 birth_droid_volume_identifier=_guid(d[64:80]), birth_droid_file_identifier=_guid(d[80:96]))
    elif sig == 0xA0000004 and len(d) >= 12:
        r["code_page"] = struct.unpack_from("<I", d, 8)[0]
    elif sig == 0xA0000005 and len(d) >= 16:
        r["special_folder_id"], r["offset"] = struct.unpack_from("<II", d, 8)
    elif sig == 0xA000000B and len(d) >= 28:
        r["known_folder_id"] = _guid(d[8:24])
        r["offset"] = struct.unpack_from("<I", d, 24)[0]
    elif sig == 0xA0000008:
        r["layer_name"] = _cstr(d, 8, True)
    elif sig == 0xA0000009:
        r["property_store"] = _props(d[8:])
    elif sig == 0xA0000002 and len(d) >= 204:
        r["face_name"] = _cstr(d, 44, True, 108)
    elif sig in (0xA000000A, 0xA000000C):
        try:
            r["items"] = _idlist(struct.pack("<H", len(d) - 8) + d[8:], 0)[0]["items"]
        except _Short:
            pass
    return r


# --- the shortcut --------------------------------------------------------------------------

def parse(b: bytes) -> dict[str, Any]:
    """LnkParse3-shaped dict, plus ``errors`` and (when present) ``appended`` / ``anomalies``."""
    b = b[:MAX_SIZE]
    out: dict[str, Any] = {"size": len(b), "header": {}, "target": {}, "link_info": {}, "data": {}, "extra": {},
                           "errors": []}
    if len(b) < 0x4C or struct.unpack_from("<I", b, 0)[0] != 0x4C or _guid(b[4:20]) != CLSID:
        out["errors"].append("not a shell link (header size / CLSID)")
        return out
    lf, ff, ct, at, wt, fsize, icon, show, hk = struct.unpack_from("<IIQQQIiIH", b, 20)
    out["header"] = {"guid": CLSID, "r_link_flags": lf, "r_file_flags": ff,
                     "creation_time": _filetime(ct), "accessed_time": _filetime(at), "modified_time": _filetime(wt),
                     "file_size": fsize, "icon_index": icon, "windowstyle": SHOW.get(show, "SW_SHOWNORMAL"),
                     "r_windowstyle": show, "r_hotkey": hk,
                     "link_flags": [n for i, n in enumerate(LINK_FLAGS) if lf >> i & 1],
                     "file_flags": [n for i, n in enumerate(FILE_FLAGS) if ff >> i & 1]}
    flags = set(out["header"]["link_flags"])
    p = 0x4C
    try:
        if "HasTargetIDList" in flags:
            out["target"], p = _idlist(b, p)
        if "HasLinkInfo" in flags:
            (li_size,) = _u("<I", b, p)
            if "ForceNoLinkInfo" not in flags:
                out["link_info"], p = _link_info(b, p)
            else:
                p += li_size
        wide = "IsUnicode" in flags
        for flag, key in (("HasName", "description"), ("HasRelativePath", "relative_path"),
                          ("HasWorkingDir", "working_directory"), ("HasArguments", "command_line_arguments"),
                          ("HasIconLocation", "icon_location")):
            if flag not in flags:
                continue
            (n,) = _u("<H", b, p)
            if key in ("description", "relative_path", "working_directory") and n > 260:
                # Windows reads at most 260 characters of these and the next field starts right
                # after them: a larger count hides the real arguments behind a "padded" one.
                out.setdefault("anomalies", []).append(
                    f"{key} declares {n} characters; Windows reads 260 and the rest belongs to the next field")
                n = 260
            nb = n * 2 if wide else n
            if p + 2 + nb > len(b):
                raise _Short(f"{key} ({n} characters) past the end")
            raw = b[p + 2:p + 2 + nb]
            out["data"][key] = raw.decode("utf-16le", "replace") if wide else raw.decode("cp1252", "replace")
            p += 2 + nb
        while p + 4 <= len(b):
            (size,) = struct.unpack_from("<I", b, p)
            if size < 4:
                p += 4
                break
            if size < 8 or p + size > len(b):
                raise _Short(f"extra data block of {size} bytes past the end")
            (sig,) = struct.unpack_from("<I", b, p + 4)
            name = BLOCKS.get(sig, f"UNKNOWN_BLOCK_{sig:08X}")
            out["extra"][name if name not in out["extra"] else f"{name}_{p}"] = _block(sig, b[p:p + size])
            p += size
    except _Short as exc:
        out["errors"].append(str(exc))
        return out
    if p < len(b):
        tail = b[p:]
        out["appended"] = {"offset": p, "size": len(tail), "head": tail[:16].hex(),
                           "zeros": not tail.strip(b"\x00")}
    return out


def target(d: dict[str, Any], long_names: bool = True) -> str:
    """The target path: LinkInfo, else the environment block, else the IDList (with the long
    names of the 0xBEEF0004 extensions, or the 8.3 primary names)."""
    link = d.get("link_info") or {}
    env = (d.get("extra") or {}).get("ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK") or {}
    lbp = str(link.get("local_base_path_unicode") or link.get("local_base_path") or "")
    if lbp and link.get("common_path_suffix"):
        lbp = lbp.rstrip("\\") + "\\" + str(link["common_path_suffix"])
    net = (link.get("network_location_info") or link.get("location_info") or {}).get("net_name")
    if not lbp and net:
        lbp = str(net).rstrip("\\") + ("\\" + str(link["common_path_suffix"]) if link.get("common_path_suffix") else "")
    if lbp:
        return lbp
    if env.get("target_unicode") or env.get("target_ansi"):
        return str(env.get("target_unicode") or env.get("target_ansi"))
    parts: list[str] = []
    for it in (d.get("target") or {}).get("items") or []:
        if it.get("volume_name"):
            parts = [str(it["volume_name"]).rstrip("\\")]
        elif it.get("long_name") or it.get("primary_name"):
            parts.append(str((long_names and it.get("long_name")) or it.get("primary_name")))
        elif it.get("uri"):
            parts = [str(it["uri"])]
    return "\\".join(parts) if len(parts) > 1 or (parts and "://" in parts[0]) else ""


def fields(d: dict[str, Any]) -> set[str]:
    """``name=value`` for what DocuTraceX uses, the same way for either reader (for comparing)."""
    data, hdr, extra = d.get("data") or {}, d.get("header") or {}, d.get("extra") or {}
    tr = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK") or {}
    env = extra.get("ENVIRONMENTAL_VARIABLES_LOCATION_BLOCK") or {}
    loc = (d.get("link_info") or {}).get("location_info") or {}
    out = {f"target={target(d, long_names=False)}"} if target(d, long_names=False) else set()
    if target(d) != target(d, long_names=False):
        out.add(f"target_long={target(d)}")
    for k in ("description", "relative_path", "working_directory", "command_line_arguments", "icon_location"):
        if data.get(k):
            out.add(f"{k}={str(data[k]).strip()}")
    for k in ("machine_identifier", "droid_file_identifier", "birth_droid_file_identifier",
              "droid_volume_identifier"):
        if tr.get(k):
            out.add(f"{k}={str(tr[k]).upper()}")
    if env.get("target_unicode") or env.get("target_ansi"):
        out.add(f"env_target={env.get('target_unicode') or env.get('target_ansi')}")
    for k in ("drive_serial_number", "volume_label", "drive_type"):
        if loc.get(k) not in (None, ""):
            v = loc[k]
            out.add(f"{k}={hex(v) if isinstance(v, int) and k == 'drive_serial_number' else v}")
    if hdr.get("windowstyle"):
        out.add(f"windowstyle={hdr['windowstyle']}")
    out |= {f"flag={f}" for f in hdr.get("link_flags") or [] if not f.startswith("Unused")}
    return out


def compare(own: dict[str, Any], lnkparse3: dict[str, Any]) -> dict[str, Any]:
    a, b = fields(own), fields(lnkparse3)
    return {"both": sorted(a & b)[:300], "only_lnkparse3": sorted(b - a)[:300],
            "only_docutracex": sorted(a - b)[:300]}


# --- building (samples and tests) ----------------------------------------------------------

def _str(s: str) -> bytes:
    return struct.pack("<H", len(s)) + s.encode("utf-16le")


def build(*, target_path: str, arguments: str = "", working_dir: str = "", icon: str = "", description: str = "",
          show: int = 1, machine_id: str = "", droid: tuple[str, str] | None = None,
          volume: tuple[int, str] = (0, ""), env_target: str = "", known_folder: str = "",
          properties: list[tuple[str, int, str]] | None = None, appended: bytes = b"",
          file_size: int = 0, wd_overflow: bool = False) -> bytes:
    """A unicode shortcut with IDList, LinkInfo (local), StringData and the ExtraData asked for.
    ``wd_overflow``: the working directory padded to 260 characters and declared longer, so its
    count also covers the arguments (Windows reads 260 and then the real arguments)."""
    flags = 1 | 2 | 0x80
    strings = b""
    for bit, s in ((2, description), (4, working_dir), (5, arguments), (6, icon)):
        if s:
            flags |= 1 << bit
            if bit == 4 and wd_overflow:
                strings += struct.pack("<H", 260 + 1 + len(arguments)) + s.ljust(260).encode("utf-16le")
            else:
                strings += _str(s)
    if env_target:
        flags |= 1 << 9
    hdr = struct.pack("<I16sIIQQQIiIH", 0x4C, uuid.UUID(CLSID).bytes_le, flags, 0x20,
                      0x01DC5A1F2E3B4000, 0x01DC5A1F2E3B4000, 0x01DC5A1F2E3B4000, file_size, 0, show, 0) + bytes(10)
    drive, rest = target_path[:3], target_path[3:]
    items = b"\x1f\x50" + uuid.UUID("20D04FE0-3AEA-1069-A2D8-08002B30309D").bytes_le
    items = struct.pack("<H", len(items) + 2) + items
    vol = b"\x2f" + drive.encode() + bytes(20)
    items += struct.pack("<H", len(vol) + 2) + vol
    parts = [x for x in rest.split("\\") if x]
    for i, part in enumerate(parts):
        short = part.encode("cp1252", "replace")[:12]
        body = bytes([0x32 if i == len(parts) - 1 else 0x31, 0]) + struct.pack("<IHHH", 0, 0x5B4E, 0, 0x20)
        body += short + b"\x00" + (b"\x00" if len(short) % 2 == 0 else b"")
        ext = struct.pack("<HHI", 0, 9, 0xBEEF0004) + bytes(10) + bytes(18) + bytes(2) + bytes(8)
        ext += part.encode("utf-16le") + b"\x00\x00" + struct.pack("<H", 0)
        ext = struct.pack("<H", len(ext)) + ext[2:]
        body += ext
        items += struct.pack("<H", len(body) + 2) + body
    idlist = struct.pack("<H", len(items) + 2) + items + b"\x00\x00"
    serial, label = volume
    vid = struct.pack("<IIII", 0, 3, serial, 0x10) + label.encode() + b"\x00"
    vid = struct.pack("<I", len(vid)) + vid[4:]
    lbp = target_path.encode("cp1252", "replace") + b"\x00"
    li_head = 0x1C
    vol_off, lbp_off = li_head, li_head + len(vid)
    cps_off = lbp_off + len(lbp)
    li = struct.pack("<7I", 0, li_head, 1, vol_off, lbp_off, 0, cps_off) + vid + lbp + b"\x00"
    li = struct.pack("<I", len(li)) + li[4:]
    extra = b""
    if env_target:
        e = env_target.encode("cp1252", "replace")[:259].ljust(260, b"\x00")
        e += env_target.encode("utf-16le")[:518].ljust(520, b"\x00")
        extra += struct.pack("<II", 788, 0xA0000001) + e
    if properties:
        store = b""
        for fmt, pid, val in properties:
            v = struct.pack("<HH", 0x1F, 0) + struct.pack("<I", len(val) + 1) + (val + "\0").encode("utf-16le")
            v += bytes(-len(v) % 4)
            rec = struct.pack("<IIB", 9 + len(v), pid, 0) + v
            store += rec
        store += bytes(4)
        st = struct.pack("<I", 24 + len(store)) + b"1SPS" + uuid.UUID(fmt).bytes_le + store
        st += bytes(4)
        extra += struct.pack("<II", 8 + len(st), 0xA0000009) + st
    if known_folder:
        extra += struct.pack("<II", 28, 0xA000000B) + uuid.UUID(known_folder).bytes_le + struct.pack("<I", 0)
    if machine_id:
        v, f = droid or ("00000000-0000-0000-0000-000000000000",) * 2
        tr = struct.pack("<II", 0x58, 0) + machine_id.encode()[:15].ljust(16, b"\x00")
        tr += uuid.UUID(v).bytes_le + uuid.UUID(f).bytes_le + uuid.UUID(v).bytes_le + uuid.UUID(f).bytes_le
        extra += struct.pack("<II", 0x60, 0xA0000003) + tr
    return hdr + idlist + li + strings + extra + bytes(4) + appended
