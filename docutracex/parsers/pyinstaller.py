"""PyInstaller unpacker: recover the bundled Python from a frozen ``.exe``.

A PyInstaller executable is an ordinary PE with a **CArchive** appended, marked
by the cookie ``MEI\\014\\013\\012\\013\\016``. The archive holds the entry
script(s) and, inside a **PYZ** (ZlibArchive), the bundled modules — all as
marshalled Python code objects. This module finds the cookie, parses the TOC
and the PYZ, and writes each module back out as a ``.pyc`` (with a synthesised
header so the Python engine and a decompiler can read it), to be analysed by
:mod:`python` directly and through the nested path. Pure ``struct`` + ``zlib`` +
``marshal``; nothing is executed.

The files bundled with the program (``--add-data`` / ``--add-binary``: a second program, a decoy, a
configuration) are written out too, under ``DATA/``; the ones PyInstaller itself brings (Python and Visual C++
libraries, Tcl/Tk, certificates, packages' own data) are only counted.

Scope: PyInstaller only. Nuitka (compiled C), py2exe and cx_Freeze use other
layouts; a py2exe/cx_Freeze bundle still surfaces its ``.pyc`` through the normal
archive/categorisation paths.
"""

from __future__ import annotations

import re
import struct
import zlib
from pathlib import Path
from typing import Any

from .. import inflate

from .python import _PYC_MAGIC

MAGIC = b"MEI\014\013\012\013\016"
_MAX_ENTRIES = 2000
_MAX_TOTAL = 200 * 1024 * 1024
_MAX_DATA = 200                       # bundled files written out, and their size together
_MAX_DATA_SIZE = 96 * 1024 * 1024
# What every PyInstaller program carries: Python's and Windows' libraries, and the data of well-known packages
_RUNTIME = re.compile(r"""(?ix) ^(?:
    (?:python\d*|vcruntime\d+(?:_\d)?|msvc[pr]\d+(?:_\d+)?|ucrtbase|concrt\d+|mfc\w+|api-ms-win-[\w-]+|libcrypto[\w.-]*|libssl[\w.-]*
       |libeay32|ssleay32|libffi[\w.-]*|sqlite3|tcl\w*|tk\w*|zlib\d*|liblzma[\w.-]*|libbz2[\w.-]*|pywintypes\d+|pythoncom\d+)\.dll
    | (?:_\w+|select|unicodedata|pyexpat|win32\w*)(?:\.cp\d+[\w-]*)?\.pyd
    | python\d\.\d+/lib-dynload/.* | lib(?:python|bz2|crypto|ssl|expat|ffi|lzma|readline|tinfo|ncurses\w*|z|uuid|sqlite3|mpdec|stdc\+\+|gcc_s)[\w.-]*\.so[\d.]*
    | base_library\.zip | pyi[-_][\w.-]*(?:\s.*)? | [^/]*\.manifest | VERSION
    | (?:tcl\d*|tk\d*|_tcl_data|_tk_data|tcl8|certifi|tzdata|pytz|dateutil|setuptools|pkg_resources|wheel|pip|include|lib2to3|Include|lib
       |win32|win32com|pywin32_system32|numpy|pandas|scipy|matplotlib|PIL|cv2|torch|sklearn|lxml|cryptography|Crypto|Cryptodome|nacl|bcrypt
       |psutil|PyQt\d|PySide\d|shiboken\d|qt\d?_plugins|wx|kivy\w*|pygame|babel|jinja2|charset_normalizer|google|grpc|selenium|docx|pptx|reportlab)/.*
    | [^/]+\.(?:dist-info|egg-info|libs)/.*
)$""")
_VER_TO_MAGIC = {v: k for k, v in _PYC_MAGIC.items()}


_SCRIPT = re.compile(r"(?i)\.(?:exe|dll|scr|com|bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|msi|jar|py|pyw|au3|a3x)$")


def is_pyinstaller(blob: bytes) -> bool:
    return MAGIC in blob[-4 * 1024 * 1024:]


def _ver_str(pyvers: int) -> str:
    if pyvers >= 100:
        return f"{pyvers // 100}.{pyvers % 100}"
    if pyvers >= 10:
        return f"{pyvers // 10}.{pyvers % 10}"
    return "unknown"


def _pyc_header(ver: str) -> bytes:
    """A 16-byte .pyc header for the detected version (magic + null timestamp)."""
    magic_val = _VER_TO_MAGIC.get(ver) or _VER_TO_MAGIC.get(ver.rstrip("+"), 3495)
    return struct.pack("<H", magic_val) + b"\r\n" + b"\x00" * 12


def _finding(rule: str, severity: str, detail: str, location: str, evidence: str = "") -> dict:
    return {"tool": "pyinstaller", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


def runtime_file(name: str) -> bool:
    """A file PyInstaller or a well-known package brings, not one the author added."""
    return bool(_RUNTIME.match(name.replace("\\", "/")))


def _parse_pyz(data: bytes, hdr: bytes) -> list[tuple[str, bytes]]:
    """Extract (name, .pyc-bytes) from a PYZ (ZlibArchive) blob."""
    import marshal

    out: list[tuple[str, bytes]] = []
    if data[:4] != b"PYZ\x00" or len(data) < 12:
        return out
    toc_pos = struct.unpack(">I", data[8:12])[0]
    try:
        toc = marshal.loads(data[toc_pos:])
    except Exception:  # noqa: BLE001
        return out
    entries = toc.items() if isinstance(toc, dict) else toc
    total = 0
    for item in entries:
        try:
            name, (_ispkg, pos, length) = item
            raw = data[pos:pos + length]
            code = inflate.unzlib(raw, limit=_MAX_TOTAL - total)
            total += len(code)
            out.append((str(name), hdr + code))
        except Exception:  # noqa: BLE001
            continue
        if len(out) >= _MAX_ENTRIES:
            break
    return out


def extract(path: Path, out_dir: Path) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "pyinstaller", "status": "ok", "is_pyinstaller": False,
                           "python_version": "", "pylib": "", "entries": [], "findings": [],
                           "_files": []}
    try:
        blob = path.read_bytes()
    except OSError as exc:
        res["status"] = "error"
        res["findings"].append(_finding("pyinstaller_error", "low", str(exc), f"file:{path.name}"))
        return res

    idx = blob.rfind(MAGIC)
    if idx == -1:
        return res
    res["is_pyinstaller"] = True
    loc = f"file:{path.name}"

    # Cookie: magic(8) pkgLen(4) toc(4) tocLen(4) pyvers(4) [pylibname(64)].
    cookie = blob[idx:idx + 88]
    try:
        pkg_len, toc_off, toc_len, pyvers = struct.unpack(">IIII", cookie[8:24])
    except struct.error:
        res["findings"].append(_finding("pyinstaller_truncated", "medium",
                                        "PyInstaller cookie present but truncated", loc))
        return res
    pylib = ""
    if len(cookie) >= 88:
        pylib = cookie[24:88].split(b"\x00", 1)[0].decode("latin-1", "replace")
    ver = _ver_str(pyvers)
    if ver == "unknown" and pylib:
        import re as _re
        m = _re.search(r"python(\d)(\d+)", pylib, _re.I)
        if m:
            ver = f"{m.group(1)}.{m.group(2)}"
    res.update(python_version=ver, pylib=pylib)
    hdr = _pyc_header(ver)

    # The archive ends with its cookie (88 bytes with the Python library name, 24 before PyInstaller 2.1),
    # not at the end of the file: a signed executable has its Authenticode blob after it
    end = idx + (88 if pylib else 24)
    overlay = end - pkg_len
    if overlay < 0:
        overlay = len(blob) - pkg_len
    toc_start = overlay + toc_off
    toc = blob[toc_start:toc_start + toc_len]

    out_dir.mkdir(parents=True, exist_ok=True)
    pos = 0
    total = 0
    n_scripts = 0
    pyz_count = 0
    bundled: list[dict[str, Any]] = []
    data_size = runtime = left = 0
    while pos + 18 <= len(toc) and len(res["entries"]) < _MAX_ENTRIES and total < _MAX_TOTAL:
        entry_len, entry_pos, csize, usize, flag = struct.unpack(">IIIIB", toc[pos:pos + 17])
        typ = toc[pos + 17:pos + 18].decode("latin-1", "replace")
        name = toc[pos + 18:pos + entry_len].split(b"\x00", 1)[0].decode("latin-1", "replace") or f"entry{pos}"
        pos += entry_len
        if entry_len < 18:
            break
        data = blob[overlay + entry_pos:overlay + entry_pos + csize]
        if flag == 1:
            try:
                data = inflate.unzlib(data, limit=_MAX_TOTAL)
            except zlib.error:
                continue
        total += len(data)
        res["entries"].append({"name": name, "type": typ, "size": usize or len(data)})
        safe = name.replace("..", "_").replace("/", "_").replace("\\", "_").strip() or f"entry{pos}"

        if typ in ("s", "m", "M"):  # entry script / importable module (bare code object)
            p = out_dir / f"{safe}.pyc"
            try:
                p.write_bytes(hdr + data)
                res["_files"].append((str(p), f"{safe}.pyc"))
                if typ == "s":
                    n_scripts += 1
            except OSError:
                pass
        elif typ == "z" or (typ == "Z" and data[:4] == b"PYZ\x00"):  # PYZ archive of modules
            for mod_name, pyc_bytes in _parse_pyz(data, hdr):
                if len(res["_files"]) >= _MAX_ENTRIES or total >= _MAX_TOTAL:
                    break
                total += len(pyc_bytes)
                pyz_count += 1
                safe_m = mod_name.replace("..", "_").replace("/", "_") or f"mod{pyz_count}"
                mp = out_dir / "PYZ" / f"{safe_m}.pyc"
                try:
                    mp.parent.mkdir(parents=True, exist_ok=True)
                    mp.write_bytes(pyc_bytes)
                    res["_files"].append((str(mp), f"PYZ/{safe_m}.pyc"))
                except OSError:
                    pass
        elif typ in ("x", "b", "Z"):  # a file bundled with the program (data, binary)
            rel = "/".join(x for x in re.split(r"[\\/]+", name) if x not in ("", ".", "..") and ":" not in x)
            if not rel or runtime_file(rel):
                runtime += 1
                continue
            if len(bundled) >= _MAX_DATA or data_size + len(data) > _MAX_DATA_SIZE:
                left += 1
                continue
            data_size += len(data)
            p = out_dir / "DATA" / f"{len(bundled):03d}_{re.sub(r'[^A-Za-z0-9._-]+', '_', rel.rsplit('/', 1)[-1])[-80:]}"
            try:
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            except OSError:
                continue
            res["_files"].append((str(p), f"DATA/{rel}"))
            bundled.append({"name": rel, "size": len(data), "program": data[:2] == b"MZ" or data[:4] == b"\x7fELF"
                            or bool(_SCRIPT.search(rel))})

    res["pyz_modules"] = pyz_count
    res["bundled"], res["runtime_files"], res["bundled_left_out"] = bundled, runtime, left
    f = res["findings"]
    f.append(_finding("pyinstaller_bundle", "medium",
                      f"PyInstaller-frozen executable (Python {ver or 'unknown'}"
                      + (f", {pylib}" if pylib else "") + f"); {len(res['entries'])} archive entries, "
                      f"{pyz_count} PYZ modules — Python recovered for analysis", loc, "", ))
    if n_scripts:
        f.append(_finding("pyinstaller_entry_script", "medium",
                          f"{n_scripts} entry script(s) recovered and analysed as Python", loc))
    if bundled:
        progs = [b["name"] for b in bundled if b["program"]]
        names = ", ".join(b["name"] for b in sorted(bundled, key=lambda b: not b["program"])[:12])
        f.append(_finding("pyinstaller_bundled_files", "medium" if progs else "info",
                          f"{len(bundled)} file(s) bundled with the program"
                          + (f", {len(progs)} of them a program or script" if progs else "") + f": {names}"
                          + (" …" if len(bundled) > 12 else "") + ". It finds them in sys._MEIPASS, its temporary folder; analysed as nested files"
                          + (f" ({left} more not extracted: limits)" if left else ""), loc, "\n".join(b["name"] for b in bundled)))
    res["counts"] = {"findings": len(f), "entries": len(res["entries"]),
                     "extracted": len(res["_files"])}
    res["status"] = "ok_with_findings"
    return res
