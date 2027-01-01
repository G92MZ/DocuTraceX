"""Encrypted documents and archives: detect, unlock with known passwords, and
hand a decrypted copy to the analysis.

An encrypted Office file or PDF hides almost everything from static tools
(macros, objects, JavaScript, links), so the analysis only scratches the
surface. When the password is known — typed by the analyst at upload, given in
the email body that carried the file, or one of the well-known defaults that
malware uses to stay encrypted while still opening automatically — the file is
decrypted to ``extracted/decrypted/`` and that copy becomes the subject of the
analysis. The original stays untouched; it keeps only the encryption findings.

* Office (OOXML agile/standard, legacy .doc/.xls/.ppt RC4/CryptoAPI): msoffcrypto-tool.
* PDF (RC4/AES user or owner password): pikepdf, pypdf as fallback; an "owner-only" PDF opens with
  the empty password but its strings/streams are still encrypted on disk.
* ZIP (ZipCrypto and WinZip AES: pyzipper, stdlib fallback) and 7z (py7zr):
  entries extracted with bounds against archive bombs.
* RAR (RAR4 and RAR5, also with encrypted headers): the 7-Zip command line (``7z``),
  the same bounds; 7-Zip is the one in tools/7zip/, never one installed on
  the computer (see ``parsers.unpack.sevenzip_exe``).

Nothing is brute-forced: only the candidates above are tried.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from . import renpy
from .logging_config import get_logger

log = get_logger(__name__)

# Well-known defaults (not a cracking list). Office: Excel's built-in
# "VelvetSweatshop" opens without prompting, a classic AV evasion. Archives:
# the conventions used to pass malware around.
OFFICE_DEFAULTS = ["VelvetSweatshop"]
ARCHIVE_DEFAULTS = ["infected", "malware", "virus"]

import os as _os

# Bounds for archives / installers (zip bombs, crafted archives): by size, not by
# count — an installer kit carries hundreds or thousands of files and every one is
# extracted and analysed in Nested. DOCUTRACEX_ARCHIVE_MAX_ENTRIES caps the count
# (unset or 0 = no cap).
MAX_ENTRIES = int(_os.environ.get("DOCUTRACEX_ARCHIVE_MAX_ENTRIES", "0") or 0) or 10**9
MAX_FILE = 100 * 1024 * 1024
MAX_TOTAL = int(_os.environ.get("DOCUTRACEX_ARCHIVE_MAX_MB", "500") or 500) * 1024 * 1024
# Binary padding (T1027.001): an installer that expands far beyond its own size holds a
# pumped file (a small PE + hundreds of MB of one repeated byte). Such a member is
# extracted up to this size and only its debloated binary is kept.
PADDED_MAX = int(_os.environ.get("DOCUTRACEX_PADDED_MAX_MB", "1024") or 1024) * 1024 * 1024
PADDED_RATIO = 20      # expanded size / container size above which a big member counts as padded

_7Z_MAGIC = b"7z\xbc\xaf\x27\x1c"
# RAR 1.5-4.x and RAR 5.0 signatures.
RAR_MAGICS = (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")
RAR_TIMEOUT = 300


def is_rar(head: bytes) -> bool:
    return head.startswith(RAR_MAGICS)


# --- candidates -------------------------------------------------------------

def candidates(user: str | None = None, harvested: list[dict[str, Any]] | None = None,
               kind: str = "document", words: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    """Ordered, de-duplicated passwords to try: the analyst's, the ones found in
    the carrying email, the defaults for the kind of file and, when the analyst
    asked for it, every word of the email (``words``, see passwords.email_words)."""
    out: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(pw: str | None, source: str, context: str = "") -> None:
        if pw is None or pw in seen:
            return
        seen.add(pw)
        out.append({"password": pw, "source": source, **({"context": context} if context else {})})

    if user:
        add(user, "user")
    for h in harvested or []:
        add(h.get("password"), "email", h.get("context", ""))
    archive = kind in ("zip", "7z", "rar", "archive")
    if not archive:
        add("", "empty")  # PDFs only: an "owner-only" PDF opens with it
    if archive:
        for pw in ARCHIVE_DEFAULTS:
            add(pw, "default")
    else:
        # k: gmzpt
        for pw in OFFICE_DEFAULTS:
            add(pw, "default")
    for w in words or []:
        add(w.get("password"), "email_words", w.get("origin", ""))
    return out


def _sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --- detection --------------------------------------------------------------

def detect(path: Path) -> dict[str, Any]:
    """``{encrypted, kind, detail}`` — kind: office | pdf | zip | 7z | rar | cab | tar | iso | None."""
    try:
        with path.open("rb") as fh:
            head = fh.read(1024)
    except OSError as exc:
        return {"encrypted": False, "kind": None, "detail": str(exc)}
    if head.startswith(b"%PDF") or b"%PDF-" in head:
        try:
            from pypdf import PdfReader
            r = PdfReader(str(path), strict=False)
            if r.is_encrypted:
                enc = r.trailer.get("/Encrypt")
                enc = enc.get_object() if enc is not None else {}
                return {"encrypted": True, "kind": "pdf",
                        "detail": f"PDF /Encrypt V={enc.get('/V')} R={enc.get('/R')} "
                                  f"filter={enc.get('/Filter')}"}
        except Exception as exc:  # noqa: BLE001
            return {"encrypted": False, "kind": "pdf", "detail": f"pypdf: {exc}"}
        return {"encrypted": False, "kind": "pdf", "detail": ""}
    if is_rar(head):
        return _rar_detect(path, head)
    if head.startswith(_7Z_MAGIC):
        try:
            import py7zr
            with py7zr.SevenZipFile(path) as sz:
                return {"encrypted": bool(sz.needs_password()), "kind": "7z", "detail": "7-Zip archive"}
        except ImportError:
            return {"encrypted": False, "kind": "7z", "detail": "py7zr not installed"}
        except Exception as exc:  # noqa: BLE001  (encrypted headers need the password to list)
            enc = "password" in str(exc).lower() or "encrypt" in str(exc).lower()
            return {"encrypted": enc, "kind": "7z",
                    "detail": "7-Zip archive (encrypted headers)" if enc else f"7-Zip archive ({exc})"[:200]}
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06", b"Cr24")):                  # Cr24: a Chrome extension, a ZIP behind its signature
        try:
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
                if "[Content_Types].xml" in names and "extension.vsixmanifest" not in names:
                    return {"encrypted": False, "kind": None, "detail": "OOXML package"}
                enc = any(i.flag_bits & 0x1 for i in zf.infolist())
                aes = any(i.compress_type == 99 for i in zf.infolist())
                return {"encrypted": enc, "kind": "zip",
                        "detail": "ZIP archive" + (" (WinZip AES)" if aes else " (ZipCrypto)" if enc else "")}
        except zipfile.BadZipFile as exc:
            return {"encrypted": False, "kind": None, "detail": str(exc)}
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        try:
            import msoffcrypto
            with path.open("rb") as fh:
                of = msoffcrypto.OfficeFile(fh)
                if of.is_encrypted():
                    return {"encrypted": True, "kind": "office",
                            "detail": f"Office {type(of).__name__.replace('File', '')} encryption"}
        except Exception as exc:  # noqa: BLE001  (OLE that msoffcrypto doesn't know: .msg, ...)
            return {"encrypted": False, "kind": None, "detail": str(exc)}
        return {"encrypted": False, "kind": "office", "detail": ""}
    # Containers (never password-protected the way ZIP/7z are): tar(.gz/.bz2/.xz),
    # Microsoft Cabinet, ISO9660/UDF optical images.
    if head.startswith(b"MSCF"):
        return {"encrypted": False, "kind": "cab", "detail": "Microsoft Cabinet"}
    if renpy.is_archive(head):
        return {"encrypted": False, "kind": "rpa", "detail": "archive of a Ren'Py game"}
    if head.startswith(b"xar!"):
        return {"encrypted": False, "kind": "7zip:xar", "detail": "XAR archive (a macOS .pkg installer)"}
    if head.startswith((b"070707", b"070701", b"070702", b"\xc7\x71", b"\x71\xc7")):
        return {"encrypted": False, "kind": "7zip:cpio", "detail": "cpio archive"}
    if head.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ\x00")):
        return {"encrypted": False, "kind": "tar", "detail": "compressed stream / tarball"}
    if len(head) >= 263 and head[257:263] in (b"ustar\x00", b"ustar "):
        return {"encrypted": False, "kind": "tar", "detail": "tar archive"}
    try:
        with path.open("rb") as fh:
            fh.seek(0x8001)
            vol = fh.read(5)
            if vol == b"CD001":
                return {"encrypted": False, "kind": "iso", "detail": "ISO9660 image"}
            if vol == b"BEA01":                          # UDF with no ISO9660 beside it: Windows mounts it all the same
                fh.seek(0x8801)
                if fh.read(4) == b"NSR0":
                    return {"encrypted": False, "kind": "7zip:udf", "detail": "UDF disk image"}
    except OSError:
        pass
    return {"encrypted": False, "kind": None, "detail": ""}


# --- single-file documents (Office, PDF) -----------------------------------

def _try_office(path: Path, pw: str, out: Path) -> bool:
    import msoffcrypto

    try:
        with path.open("rb") as fh:
            of = msoffcrypto.OfficeFile(fh)
            try:
                of.load_key(password=pw, verify_password=True)
            except TypeError:  # older msoffcrypto without verify_password
                of.load_key(password=pw)
            with out.open("wb") as o:
                of.decrypt(o)
    except Exception:  # noqa: BLE001  (wrong password / unsupported variant)
        out.unlink(missing_ok=True)
        return False
    return out.is_file() and out.stat().st_size > 0


def _try_pdf(path: Path, pw: str, out: Path) -> bool:
    """pikepdf (qpdf) keeps the objects and strings as they are; pypdf is the
    fallback (it re-escapes strings, which raw scanners read less well)."""
    try:
        import pikepdf
    except ImportError:
        pikepdf = None
    if pikepdf is not None:
        try:
            with pikepdf.open(str(path), password=pw) as pdf:
                pdf.save(str(out), encryption=False)
            return out.is_file() and out.stat().st_size > 0
        except pikepdf.PasswordError:
            return False
        except Exception as exc:  # noqa: BLE001  (damaged file: let pypdf try)
            log.debug("pikepdf decrypt failed: %s", exc)
            out.unlink(missing_ok=True)

    from pypdf import PdfReader, PdfWriter

    try:
        reader = PdfReader(str(path), strict=False)
        if not reader.decrypt(pw):
            return False
        writer = PdfWriter(clone_from=reader)
        with out.open("wb") as o:
            writer.write(o)
    except Exception as exc:  # noqa: BLE001
        log.debug("pdf decrypt failed: %s", exc)
        out.unlink(missing_ok=True)
        return False
    return out.is_file() and out.stat().st_size > 0


ARCHIVE_LABEL = {"office": "Office document", "pdf": "PDF", "zip": "ZIP archive", "7z": "7z archive",
                 "rar": "RAR archive", "rpa": "Ren'Py archive"}


def archive_label(kind: str | None, fallback: str | None) -> str | None:
    """``ARCHIVE_LABEL.get(kind, fallback)``, plus ``7zip:<type>`` (an archive only
    7-Zip recognised, see ``probe_7z``), which reads as e.g. "ARJ archive (7-Zip)"."""
    if isinstance(kind, str) and kind.startswith("7zip:"):
        return f"{kind[5:].upper() or 'Unknown'} archive (7-Zip)"
    return ARCHIVE_LABEL.get(kind, fallback)  # type: ignore[arg-type]


def _finding(rule: str, severity: str, detail: str, location: str = "document") -> dict[str, Any]:
    return {"tool": "unlock", "rule": rule, "severity": severity, "detail": detail, "location": location}


def _decrypted_findings(kind: str, used: dict[str, str], name: str, location: str) -> list[dict[str, Any]]:
    """What the way it was unlocked says about the file."""
    src, pw = used["source"], used["password"]
    what = archive_label(kind, kind)
    if src == "default" and kind == "office":
        return [_finding("encrypted_default_password", "high",
                         f"{what} decrypts with the default password '{pw}' — opens without a prompt "
                         "while hiding its content from scanners (a common malware evasion).", location)]
    if src == "empty":
        return [_finding("encrypted_empty_password", "medium",
                         "PDF encrypted with an empty user password: it opens without a prompt, the "
                         "encryption only hides strings/streams from scanners.", location)]
    if src == "email":
        return [_finding("password_in_email", "medium",
                         f"Encrypted {what} '{name}' opens with a password given in the email "
                         f"('{pw}') — encryption used to get the payload past mail gateways and AV.",
                         location)]
    if src == "email_words":
        return [_finding("password_in_email", "medium",
                         f"Encrypted {what} '{name}' opens with '{pw}', a word of the email "
                         f"({used.get('context') or 'body'}) found by trying every word — the "
                         "password was sent with the payload, disguised.", location)]
    if src == "default":
        return [_finding("encrypted_archive_default", "low",
                         f"{what} protected with the conventional password '{pw}'.", location)]
    return [_finding("encrypted_document", "low",
                     f"{what} was encrypted; decrypted with the password provided by the analyst "
                     "and analysed in full.", location)]


def unlock_file(path: Path, out_dir: Path, tries: list[dict[str, str]],
                location: str = "document", name: str | None = None) -> dict[str, Any]:
    """Detect encryption of a document and, if possible, write a decrypted copy.

    Returns a record ``{encrypted, kind, decrypted, password_source, decrypted_file,
    findings, ...}``; ``decrypted_file`` is the absolute path of the copy.
    """
    path = Path(path)
    det = detect(path)
    rec: dict[str, Any] = {"encrypted": bool(det["encrypted"]), "kind": det["kind"],
                           "detail": det["detail"], "decrypted": False, "findings": [],
                           "tried": 0}
    if not det["encrypted"] or det["kind"] not in ("office", "pdf"):
        return rec
    kind = det["kind"]
    tries = [t for t in tries if kind == "pdf" or t["password"] != ""]
    out_dir.mkdir(parents=True, exist_ok=True)
    # k: gmzpt
    out = out_dir / f"{path.stem}.decrypted{path.suffix or ('.pdf' if kind == 'pdf' else '.bin')}"
    fn = _try_office if kind == "office" else _try_pdf
    for t in tries:
        rec["tried"] += 1
        if fn(path, t["password"], out):
            rec.update(decrypted=True, password=t["password"], password_source=t["source"],
                       decrypted_file=str(out), decrypted_sha256=_sha256(out),
                       decrypted_size=out.stat().st_size)
            rec["findings"] = _decrypted_findings(kind, t, name or path.name, location)
            return rec
    rec["findings"] = [_finding(
        "encrypted_document", "medium",
        f"{'Office document' if kind == 'office' else 'PDF'} is encrypted and none of the known "
        f"passwords opened it ({rec['tried']} tried) — analysis is partial. Provide the password "
        "to decrypt it and analyse the content.", location)]
    return rec


# --- archives (ZIP, 7z) -----------------------------------------------------

def _safe_name(name: str, used: set[str]) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].strip() or "entry.bin"
    base = "".join(c if c.isprintable() and c not in '<>:"|?*' else "_" for c in base)[:150]
    cand, n = base, 1
    while cand.lower() in used:
        stem, dot, ext = base.rpartition(".")
        cand = f"{stem}_{n}.{ext}" if dot else f"{base}_{n}"
        n += 1
    used.add(cand.lower())
    return cand


def _zip_open(path: Path):
    try:
        import pyzipper
        return pyzipper.AESZipFile(path)
    except ImportError:
        return zipfile.ZipFile(path)


# Registry of archive/container extractors, keyed by detect() kind. Populated
# at the end of the module, once every extractor function is defined.
_ARCHIVE_EXTRACTORS: dict[str, Any] = {}


def _zip_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    """Extract (bounded); raises on a wrong password."""
    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    total = 0
    with _zip_open(path) as zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        for info in infos[:MAX_ENTRIES]:
            if info.file_size > MAX_FILE or total + info.file_size > MAX_TOTAL:
                entries.append({"name": info.filename, "size": info.file_size, "skipped": "too large"})
                continue
            target = out_dir / _safe_name(info.filename, used)
            out_dir.mkdir(parents=True, exist_ok=True)
            n = 0
            with zf.open(info, pwd=pw.encode("utf-8") if pw is not None else None) as src, \
                    target.open("wb") as dst:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    n += len(chunk)
                    if n > MAX_FILE:
                        raise ValueError(f"entry {info.filename!r} expands beyond its declared size")
                    dst.write(chunk)
            total += n
            entries.append({"name": info.filename, "size": n, "file": str(target),
                            "encrypted": bool(info.flag_bits & 0x1)})
        if len(infos) > MAX_ENTRIES:
            entries.append({"name": f"... {len(infos) - MAX_ENTRIES} more entries", "skipped": "limit"})
    return entries


def _7z_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    import py7zr

    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="dtx7z-") as tmp:
        with py7zr.SevenZipFile(path, password=pw, max_extract_size=MAX_TOTAL) as sz:
            infos = [i for i in sz.list() if not i.is_directory]
            if len(infos) > MAX_ENTRIES:
                raise ValueError(f"too many entries ({len(infos)})")
            if sum(i.uncompressed or 0 for i in infos) > MAX_TOTAL:
                raise ValueError("archive expands beyond the size limit")
            sz.extractall(path=tmp)
        root = Path(tmp)
        out_dir.mkdir(parents=True, exist_ok=True)
        for f in sorted(p for p in root.rglob("*") if p.is_file()):
            target = out_dir / _safe_name(f.relative_to(root).as_posix(), used)
            shutil.move(str(f), target)
            entries.append({"name": f.relative_to(root).as_posix(), "size": target.stat().st_size,
                            "file": str(target), "encrypted": pw is not None})
    if pw is not None and entries and all(e.get("size", 0) == 0 for e in entries):
        raise ValueError("empty output (wrong password?)")
    return entries


def _tar_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    """Extract a tar(.gz/.bz2/.xz); a plain .gz/.bz2/.xz single stream becomes
    one entry. Bounded against decompression bombs."""
    import tarfile

    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    try:
        tf = tarfile.open(path, "r:*")
    except (tarfile.TarError, OSError, EOFError):
        return _single_stream_extract(path, out_dir, used)
    total = 0
    with tf:
        members = [m for m in tf.getmembers() if m.isfile()][:MAX_ENTRIES]
        out_dir.mkdir(parents=True, exist_ok=True)
        for m in members:
            if m.size > MAX_FILE or total + m.size > MAX_TOTAL:
                entries.append({"name": m.name, "size": m.size, "skipped": "too large"})
                continue
            target = out_dir / _safe_name(m.name, used)
            src = tf.extractfile(m)
            if src is None:
                continue
            n = 0
            with src, target.open("wb") as dst:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    n += len(chunk)
                    if n > MAX_FILE:
                        raise ValueError(f"entry {m.name!r} expands beyond the size limit")
                    dst.write(chunk)
            total += n
            entries.append({"name": m.name, "size": n, "file": str(target)})
    return entries


def _single_stream_extract(path: Path, out_dir: Path, used: set[str]) -> list[dict[str, Any]]:
    """A lone gzip/bzip2/xz (not a tarball): decompress to one entry."""
    import bz2
    import gzip
    import lzma

    head = path.read_bytes()[:6]
    opener = (gzip.open if head.startswith(b"\x1f\x8b")
              else bz2.open if head.startswith(b"BZh")
              else lzma.open if head.startswith(b"\xfd7zXZ\x00") else None)
    if opener is None:
        raise ValueError("unsupported compressed stream")
    name = path.stem or "payload"
    out_dir.mkdir(parents=True, exist_ok=True)
    target = out_dir / _safe_name(name, used)
    n = 0
    with opener(path) as src, target.open("wb") as dst:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            n += len(chunk)
            if n > MAX_FILE:
                raise ValueError("stream expands beyond the size limit")
            dst.write(chunk)
    return [{"name": name, "size": n, "file": str(target)}]


def _cab_needs_7z(blob: bytes) -> bool:
    """LZX / Quantum folders or a member over the per-file limit (padding): 7-Zip reads those,
    when it is installed."""
    import struct as _s
    try:
        from .parsers.unpack import sevenzip_exe
        if sevenzip_exe() is None:
            return False
        coff_files, _r3, _vmin, _vmaj, c_folders, c_files, flags = _s.unpack_from("<IIBBHHH", blob, 16)
        pos = 36
        reserve = 0
        if flags & 0x0004:
            cb_header, reserve, _cb_data = _s.unpack_from("<HBB", blob, pos)
            pos += 4 + cb_header
        for bit in (0x0001, 0x0002):
            if flags & bit:
                for _ in range(2):
                    pos = blob.index(b"\x00", pos) + 1
        for _ in range(c_folders):
            if _s.unpack_from("<IHH", blob, pos)[2] & 0x000F not in (0, 1):
                return True
            pos += 8 + reserve
        pos = coff_files
        for _ in range(min(c_files, MAX_ENTRIES)):
            if _s.unpack_from("<I", blob, pos)[0] > MAX_FILE:
                return True
            pos = blob.index(b"\x00", pos + 16) + 1
    except Exception:  # noqa: BLE001
        return False
    return False


def _cab_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    """Extract a Microsoft Cabinet (MSZIP / uncompressed). LZX/Quantum folders
    are listed but skipped (rare; need a dedicated decompressor)."""
    import struct as _s
    import zlib

    blob = path.read_bytes()
    if blob[:4] != b"MSCF" or len(blob) < 36:
        raise ValueError("not a cabinet")
    if _cab_needs_7z(blob):
        return _rar_extract(path, out_dir, pw)
    coff_files, _r3, _vmin, _vmaj, c_folders, c_files, flags = _s.unpack_from("<IIBBHHH", blob, 16)
    pos = 36
    cb_folder_reserve = 0
    if flags & 0x0004:  # RESERVE_PRESENT
        cb_header, cb_folder_reserve, _cb_data = _s.unpack_from("<HBB", blob, pos)
        pos += 4 + cb_header
    if flags & 0x0001:  # PREV_CABINET: szCabinetPrev, szDiskPrev
        for _ in range(2):
            pos = blob.index(b"\x00", pos) + 1
    if flags & 0x0002:  # NEXT_CABINET
        for _ in range(2):
            pos = blob.index(b"\x00", pos) + 1

    folders = []
    for _ in range(c_folders):
        coff_start, c_cfdata, type_c = _s.unpack_from("<IHH", blob, pos)
        pos += 8 + cb_folder_reserve
        folders.append((coff_start, c_cfdata, type_c & 0x000f))

    # Decompress each folder's data stream.
    folder_data: list[bytes] = []
    for coff_start, c_cfdata, comp in folders:
        data = bytearray()
        dpos = coff_start
        history = b""
        if len(data) > MAX_TOTAL:
            break
        for _ in range(c_cfdata):
            _csum, cb_data, cb_uncomp = _s.unpack_from("<IHH", blob, dpos)
            dpos += 8
            raw = blob[dpos:dpos + cb_data]
            dpos += cb_data
            if comp == 0:          # uncompressed
                out = raw
            elif comp == 1:        # MSZIP: 'CK' + raw deflate, prev folder bytes as dict
                if raw[:2] != b"CK":
                    out = b""
                else:
                    d = zlib.decompressobj(-15, zdict=history[-32768:]) if history else zlib.decompressobj(-15)
                    out = d.decompress(raw[2:], 32768)       # a block is never larger
            else:                  # LZX / Quantum: unsupported here
                out = b""
            data += out
            history += out
            if len(data) > MAX_TOTAL:
                break
        folder_data.append(bytes(data))

    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    out_dir.mkdir(parents=True, exist_ok=True)
    pos = coff_files
    for _ in range(min(c_files, MAX_ENTRIES)):
        if pos + 16 > len(blob):
            break
        cb_file, uoff, i_folder = _s.unpack_from("<IIH", blob, pos)
        pos += 16
        end = blob.index(b"\x00", pos)
        fname = blob[pos:end].decode("latin-1", "replace")
        pos = end + 1
        if i_folder >= len(folder_data) or cb_file > MAX_FILE:
            entries.append({"name": fname, "size": cb_file, "skipped": "unsupported/too large"})
            continue
        stream = folder_data[i_folder]
        chunk = stream[uoff:uoff + cb_file]
        if not chunk:
            entries.append({"name": fname, "size": cb_file, "skipped": "compression unsupported"})
            continue
        target = out_dir / _safe_name(fname, used)
        target.write_bytes(chunk)
        entries.append({"name": fname, "size": len(chunk), "file": str(target)})
    return entries


def _iso_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    """Extract files from an ISO9660 / Joliet / UDF image (pycdlib), bounded."""
    import pycdlib

    iso = pycdlib.PyCdlib()
    iso.open(str(path))
    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    total = 0
    out_dir.mkdir(parents=True, exist_ok=True)
    # Prefer the richest namespace available.
    if iso.has_udf():
        walk_kw, get_kw = "udf_path", "udf_path"
    elif iso.has_joliet():
        walk_kw, get_kw = "joliet_path", "joliet_path"
    elif iso.has_rock_ridge():
        walk_kw, get_kw = "rr_path", "rr_path"
    else:
        walk_kw, get_kw = "iso_path", "iso_path"
    try:
        for dirpath, _dirs, files in iso.walk(**{walk_kw: "/"}):
            for fn in files:
                if len(entries) >= MAX_ENTRIES or total >= MAX_TOTAL:
                    break
                full = (dirpath.rstrip("/") + "/" + fn)
                # with its folder, like the other archives; without the ISO9660 ";1" version
                clean = full.lstrip("/").split(";")[0]
                import io
                bio = io.BytesIO()
                try:
                    iso.get_file_from_iso_fp(bio, **{get_kw: full})
                except Exception:  # noqa: BLE001
                    continue
                data = bio.getvalue()[:MAX_FILE]
                total += len(data)
                target = out_dir / _safe_name(clean, used)
                target.write_bytes(data)
                entries.append({"name": clean, "size": len(data), "file": str(target)})
    finally:
        iso.close()
    return entries


# --- RAR (7-Zip command line) ----------------------------------------------------

class SevenZipMissing(ImportError):
    """7-Zip is needed for RAR and was not found (shown as '<name> not installed')."""

    def __init__(self) -> None:
        super().__init__("7-Zip (needed for RAR)", name="7-Zip (needed for RAR)")


def _sevenzip() -> Path:
    from .parsers.unpack import sevenzip_exe
    exe = sevenzip_exe()
    if exe is None:
        raise SevenZipMissing()
    return exe


def _7z_run(args: list[str], timeout: int = RAR_TIMEOUT) -> dict[str, Any]:
    """Run 7z (bounded, killed with its process tree on timeout, never interactive)."""
    from .proctools import run_bounded
    return run_bounded([str(_sevenzip()), *args], timeout)


def _pw_switch(pw: str | None) -> str:
    # "-p-" never prompts; with a candidate, 7z fails fast on a wrong one. A list, not a
    # shell string: the password is never parsed by a shell.
    return "-p-" if pw is None else f"-p{pw}"


def _slt_entries(text: str) -> list[dict[str, Any]]:
    """Parse ``7z l -slt`` (technical listing): one block per entry after the '----------' line."""
    body = text.split("\n----------", 1)[1] if "\n----------" in text else ""
    entries: list[dict[str, Any]] = []
    for block in re.split(r"\r?\n\r?\n", body):
        kv = {}
        for line in block.splitlines():
            k, sep, v = line.partition(" = ")
            if sep:
                kv[k.strip()] = v.strip()
        if "Path" not in kv:
            continue
        is_dir = kv.get("Folder") == "+" or "D" in kv.get("Attributes", "")[:1]
        entries.append({"name": kv["Path"], "size": int(kv.get("Size") or 0), "dir": is_dir,
                        "encrypted": kv.get("Encrypted") == "+"})
    return entries


def _rar_list(path: Path, pw: str | None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    r = _7z_run(["l", "-slt", "-y", _pw_switch(pw), "--", str(path)], timeout=120)
    return r, _slt_entries(r.get("out") or "")


def _rar_detect(path: Path, head: bytes) -> dict[str, Any]:
    ver = "RAR5" if head.startswith(RAR_MAGICS[1]) else "RAR4"
    try:
        r, entries = _rar_list(path, None)
    except SevenZipMissing:
        return {"encrypted": False, "kind": "rar", "detail": f"{ver} archive (7-Zip not found: cannot list it)"}
    err = ((r.get("err") or "") + (r.get("out") or "")).lower()
    headers_enc = not entries and ("password" in err or "encrypted" in err or "wrong" in err)
    enc = headers_enc or any(e["encrypted"] for e in entries)
    detail = f"{ver} archive" + (" (encrypted headers)" if headers_enc else " (encrypted)" if enc else "")
    return {"encrypted": enc, "kind": "rar", "detail": detail}


def _rar_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    """Extract a RAR with 7-Zip, bounded like ZIP/7z; raises on a wrong password."""
    r, listed = _rar_list(path, pw)
    files = [e for e in listed if not e["dir"]]
    if not files:
        err = ((r.get("err") or "") + " " + (r.get("out") or "")).strip()[-300:]
        raise ValueError(f"7-Zip could not list the RAR: {err or 'no entries'}")
    if len(files) > MAX_ENTRIES:
        raise ValueError(f"too many entries ({len(files)})")
    padded = _is_padded([(str(e.get("name") or e.get("path") or ""), e["size"]) for e in files],
                        path.stat().st_size)
    if sum(e["size"] for e in files) > MAX_TOTAL and not padded:
        raise ValueError("archive expands beyond the size limit")
    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="dtxrar-") as tmp:
        # Into a private temp folder; -aou renames clashes; nothing outside it is kept (checked below).
        rx = _7z_run(["x", "-y", "-aou", _pw_switch(pw), f"-o{tmp}", "--", str(path)])
        if rx.get("timed_out"):
            raise ValueError(f"7-Zip timed out after {RAR_TIMEOUT}s")
        root = Path(tmp).resolve()
        got = sorted(p for p in root.rglob("*") if p.is_file() and not p.is_symlink())
        if rx.get("rc") not in (0, 1) and not got:      # 1 = warnings (some entries still extracted)
            err = ((rx.get("err") or "") + " " + (rx.get("out") or "")).strip()[-300:]
            raise ValueError(f"7-Zip could not extract the RAR: {err}")
        out_dir.mkdir(parents=True, exist_ok=True)
        total = 0
        for f in got:
            if root not in f.resolve().parents:            # path traversal (defence in depth)
                continue
            size = f.stat().st_size
            rel = f.relative_to(root).as_posix()
            deb = None
            if size > MAX_FILE and padded:
                f, deb = _debloat_member(f, rel, "archive", {"findings": []})
                size = f.stat().st_size if deb else size
            if size > MAX_FILE or total + size > MAX_TOTAL:
                entries.append({"name": rel, "size": size, "skipped": "too large"})
                continue
            target = out_dir / _safe_name(rel, used)
            shutil.move(str(f), target)
            total += size
            entries.append({"name": rel, "size": size, "file": str(target), "encrypted": pw is not None,
                            **({"debloated": deb} if deb else {})})
    if pw is not None and entries and all(e.get("size", 0) == 0 for e in entries):
        raise ValueError("empty output (wrong password?)")
    return entries


# --- 7-Zip probe for files nothing else recognised ---------------------------
# A file with no known extension and no signature the app reads (an ARJ, LZH, WIM,
# a self-extractor's payload...) may still be an archive 7-Zip opens. Only real
# archive/container formats are accepted: 7-Zip also "opens" documents and
# executables (OLE compound files, PE, ELF, PDF, CHM...), and dumping their raw
# streams would hide them from the parsers that actually understand them.
SEVENZIP_ARCHIVE_TYPES = frozenset({
    "zip", "7z", "rar", "rar5", "gzip", "bzip2", "xz", "lzma", "lzma86", "z", "zstd", "lz4", "lzip",
    "tar", "cpio", "ar", "arj", "lzh", "cab", "iso", "udf", "wim", "xar", "rpm", "deb", "squashfs",
    "cramfs", "vhd", "vhdx", "vmdk", "vdi", "qcow", "dmg", "hfs", "apfs", "fat", "ntfs", "ext",
})
# Deliberately NOT accepted (7-Zip opens them, but they are not archives to unpack
# here): Compound (OLE: MSI, .doc, .msg — see msi.is_msi_file / the OLE parsers),
# PE / ELF / MachO / NSIS (the binary branch unpacks those), PDF, CHM, MBR / GPT
# (a stray 0x55AA at offset 510 is enough for 7-Zip to "see" a partition table).


def _slt_archive_type(text: str) -> str:
    """The container's ``Type = …`` from a ``7z l -slt`` listing (the header block
    before the first '----------' line), lower-cased; '' when absent."""
    head = text.split("\n----------", 1)[0]
    found = ""
    for line in head.splitlines():
        k, sep, v = line.partition(" = ")
        if sep and k.strip() == "Type":
            found = v.strip().lower()           # several levels: the last Type line wins
    return found


def probe_7z(path: Path) -> dict[str, Any]:
    """Ask 7-Zip what an otherwise unrecognised file is (listing only, never extracts).

    ``{"archive": bool, "type": str, "detail": str, "encrypted": bool}``. ``archive``
    is True only for a type in SEVENZIP_ARCHIVE_TYPES with at least one file listed.
    Never raises: a missing 7-Zip, a timeout or a non-archive just give ``archive=False``.
    """
    out: dict[str, Any] = {"archive": False, "type": "", "detail": "", "encrypted": False}
    try:
        r = _7z_run(["l", "-slt", "-y", "-p-", "--", str(path)], timeout=120)
    except SevenZipMissing:
        out["detail"] = "7-Zip not found"
        return out
    except Exception as exc:  # noqa: BLE001  (a probe must never fail the analysis)
        out["detail"] = f"7-Zip probe failed: {exc}"[:200]
        return out
    if r.get("timed_out"):
        out["detail"] = "7-Zip listing timed out"
        return out
    text = r.get("out") or ""
    typ = _slt_archive_type(text)
    out["type"] = typ
    files = [e for e in _slt_entries(text) if not e["dir"]]
    errtxt = ((r.get("err") or "") + " " + text).lower()
    headers_enc = not files and ("password" in errtxt or "encrypted" in errtxt or "wrong" in errtxt)
    out["encrypted"] = headers_enc or any(e["encrypted"] for e in files)
    if not typ:
        out["detail"] = "7-Zip does not recognise it as an archive"
    elif typ not in SEVENZIP_ARCHIVE_TYPES:
        out["detail"] = f"7-Zip reads it as '{typ}', not an archive format (left to the file parsers)"
    elif not files and not headers_enc:
        out["detail"] = f"7-Zip reads it as '{typ}' but lists no files"
    else:
        out["archive"] = True
        out["detail"] = f"{typ} archive (recognised by 7-Zip)" + (" (encrypted)" if out["encrypted"] else "")
    return out


def _sevenzip_generic_extract(path: Path, out_dir: Path, pw: str | None) -> list[dict[str, Any]]:
    """Any archive type 7-Zip accepted in ``probe_7z``: the same bounded extraction as RAR."""
    return _rar_extract(path, out_dir, pw)


def extract_with_7z(path: Path, out_dir: Path, tries: list[dict[str, str]],
                    probe: dict[str, Any], location: str = "document",
                    name: str | None = None) -> dict[str, Any]:
    """Extract a file ``probe_7z`` accepted as an archive, with the bounds and
    password handling of ``extract_archive`` (same record shape)."""
    kind = "7zip:" + (probe.get("type") or "archive")
    det = {"encrypted": bool(probe.get("encrypted")), "kind": kind,
           "detail": probe.get("detail") or "archive (recognised by 7-Zip)"}
    return _extract_with(path, out_dir, tries, det, _sevenzip_generic_extract, location, name)


_PADDED_EXTS = (".exe", ".dll", ".scr", ".com", ".cpl", ".ocx", ".sys", ".msi")


def _is_padded(members: list[tuple[str, int]], container_size: int) -> bool:
    """A few huge executables (or extension-less files) in a container that expands far beyond
    its own size: binary padding (one repeated byte compresses to nothing), not a bomb — extract
    them and keep only what debloat recovers (anything else over the limit is still skipped)."""
    sizes = [n for _name, n in members]
    big = [(name, n) for name, n in members if n > MAX_FILE]
    if not big or any(not (name.lower().endswith(_PADDED_EXTS) or "." not in name.rsplit("/", 1)[-1])
                      for name, _n in big):
        return False
    return (len(big) <= 3 and max(n for _name, n in big) <= PADDED_MAX
            and sum(sizes) > container_size * PADDED_RATIO
            and sum(n for n in sizes if n <= MAX_FILE) <= MAX_TOTAL)


def _padded_finding(rel: str, deb: dict[str, Any], location: str) -> dict[str, Any]:
    from .parsers import debloat_pe
    return _finding(
        "installer_padded_file", "high",
        f"'{rel}' is padded to {debloat_pe._mb(deb['size_before'])} to get past size limits "
        f"({deb.get('method')}); the real {debloat_pe._mb(deb['size_after'])} binary is analysed · T1027.001",
        location)


def _debloat_member(fp: Path, rel: str, location: str, rec: dict[str, Any]) -> tuple[Path, dict[str, Any] | None]:
    """A pumped member of an installer: the real binary without its padding (debloat), or as is."""
    from .parsers import debloat_pe
    out = fp.with_name(fp.name + ".debloated")
    r = debloat_pe.run(fp, out)
    if r.get("status") != "debloated" or not out.is_file():
        return fp, None
    fp.unlink(missing_ok=True)
    deb = {"method": r.get("method", ""), "size_before": r["size_before"], "size_after": r["size_after"]}
    rec["findings"].append(_padded_finding(rel, deb, location))
    return out, deb


def extract_msi(path: Path, out_dir: Path, location: str = "document",
                name: str | None = None) -> dict[str, Any]:
    """Extract an MSI with 7-Zip only (never invoke Windows Installer).

    The listing is checked before extraction and the resulting files are copied
    into a flat, collision-safe directory, retaining the original member path.
    Partial extraction (7-Zip exit code 1) is retained but explicitly reported.
    """
    path = Path(path)
    rec: dict[str, Any] = {"kind": "msi", "entries": [], "findings": [],
                           "extracted": False, "error": None}
    try:
        listing = _7z_run(["l", "-slt", "-y", "-p-", "--", str(path)], timeout=120)
    except SevenZipMissing as exc:
        rec["error"] = str(exc)
        rec["findings"].append(_finding(
            "msi_not_extracted", "medium",
            f"MSI '{name or path.name}' was not extracted: 7-Zip is unavailable "
            "(tools/7zip/; Retry on 7-Zip in Diagnostics downloads it). MSI static metadata analysis was retained.",
            location))
        return rec
    if listing.get("timed_out"):
        rec["error"] = "7-Zip listing timed out after 120s"
    elif listing.get("rc") != 0:
        detail = ((listing.get("err") or "") + " " + (listing.get("out") or "")).strip()[-400:]
        rec["error"] = f"7-Zip could not list MSI contents: {detail or 'exit code ' + str(listing.get('rc'))}"
    else:
        listed = [e for e in _slt_entries(listing.get("out") or "") if not e.get("dir")]
        rec["listed_files"] = len(listed)
        sizes = [max(0, int(e.get("size") or 0)) for e in listed]
        big = [n for n in sizes if n > MAX_FILE]
        padded = _is_padded([(str(e.get("path") or e.get("name") or ""), max(0, int(e.get("size") or 0)))
                             for e in listed], path.stat().st_size)
        if not listed:
            rec["error"] = "7-Zip listing returned no files"
        elif len(listed) > MAX_ENTRIES:
            rec["error"] = f"too many MSI entries ({len(listed)}; limit {MAX_ENTRIES})"
        elif sum(sizes) > MAX_TOTAL and not padded:
            rec["error"] = f"MSI expands beyond the total size limit ({MAX_TOTAL} bytes)"
        elif big and not padded:
            rec["error"] = f"an MSI entry exceeds the per-file size limit ({MAX_FILE} bytes)"
        else:
            shutil.rmtree(out_dir, ignore_errors=True)
            try:
                with tempfile.TemporaryDirectory(prefix="dtxmsi-") as tmp:
                    rx = _7z_run(["x", "-y", "-aou", "-p-", f"-o{tmp}", "--", str(path)],
                                 timeout=RAR_TIMEOUT)
                    if rx.get("timed_out"):
                        raise ValueError(f"7-Zip extraction timed out after {RAR_TIMEOUT}s")
                    root = Path(tmp).resolve()
                    got = sorted(x for x in root.rglob("*") if x.is_file() and not x.is_symlink())
                    if rx.get("rc") not in (0, 1) and not got:
                        detail = ((rx.get("err") or "") + " " + (rx.get("out") or "")).strip()[-400:]
                        raise ValueError(f"7-Zip extraction failed: {detail or 'exit code ' + str(rx.get('rc'))}")
                    out_dir.mkdir(parents=True, exist_ok=True)
                    used: set[str] = set()
                    total = 0
                    for fp in got:
                        if root not in fp.resolve().parents:
                            continue
                        size = fp.stat().st_size
                        rel = fp.relative_to(root).as_posix()
                        deb: dict[str, Any] | None = None
                        if size > MAX_FILE and padded:
                            fp, deb = _debloat_member(fp, rel, location, rec)
                            size = fp.stat().st_size if deb else size
                        if size > MAX_FILE or total + size > MAX_TOTAL:
                            rec["entries"].append({"name": rel, "size": size, "skipped": "size limit"})
                            continue
                        target = out_dir / _safe_name(rel, used)
                        shutil.move(str(fp), target)
                        total += size
                        rec["entries"].append({"name": rel, "size": size, "file": str(target),
                                               **({"debloated": deb} if deb else {})})
                    skipped = any(e.get("skipped") for e in rec["entries"])
                    incomplete = rx.get("rc") == 1 or skipped or len(got) < len(listed)
                    if incomplete:
                        reasons = []
                        if rx.get("rc") == 1:
                            reasons.append("7-Zip reported warnings")
                        if skipped:
                            reasons.append("one or more files exceeded extraction limits")
                        if len(got) < len(listed):
                            reasons.append(f"only {len(got)} of {len(listed)} listed files were written")
                        rec["warning"] = "; ".join(reasons)
                        rec["findings"].append(_finding(
                            "msi_partial_extraction", "medium",
                            f"MSI '{name or path.name}' was only partially extracted ({rec['warning']}); "
                            "the extracted files were still sent to Nested.", location))
                    if not rec["entries"] or not any(e.get("file") for e in rec["entries"]):
                        raise ValueError("7-Zip completed but produced no usable files")
                    rec["extracted"] = True
            except Exception as exc:  # noqa: BLE001
                shutil.rmtree(out_dir, ignore_errors=True)
                rec["error"] = str(exc)
    if rec.get("error"):
        rec["findings"].append(_finding(
            "msi_not_extracted", "medium",
            f"MSI '{name or path.name}' was not fully extracted: {rec['error']}. "
            "The MSI's static metadata analysis was retained; embedded files were not fully analysed.",
            location))
    return rec


_ARCHIVE_EXTRACTORS.update(zip=_zip_extract, **{"7z": _7z_extract}, rar=_rar_extract,
                           tar=_tar_extract, cab=_cab_extract, iso=_iso_extract, rpa=renpy.extract)
_ARCHIVE_EXTRACTORS.update({"7zip:xar": _sevenzip_generic_extract, "7zip:cpio": _sevenzip_generic_extract,
                            "7zip:udf": _sevenzip_generic_extract})


def extract_archive(path: Path, out_dir: Path, tries: list[dict[str, str]],
                    location: str = "document", name: str | None = None) -> dict[str, Any]:
    """Extract a ZIP/7z/RAR/tar/CAB/ISO (bounded), trying candidates when encrypted."""
    path = Path(path)
    det = detect(path)
    return _extract_with(path, out_dir, tries, det, _ARCHIVE_EXTRACTORS.get(det["kind"]), location, name)


def _extract_with(path: Path, out_dir: Path, tries: list[dict[str, str]], det: dict[str, Any],
                  fn, location: str = "document", name: str | None = None) -> dict[str, Any]:  # noqa: ANN001
    """Shared extraction loop (bounds, passwords, findings) for ``extract_archive``
    and ``extract_with_7z``; ``det`` is ``{encrypted, kind, detail}``."""
    path = Path(path)
    rec: dict[str, Any] = {"encrypted": bool(det["encrypted"]), "kind": det["kind"],
                           "detail": det["detail"], "decrypted": False, "entries": [],
                           "findings": [], "tried": 0}
    if fn is None:
        rec["error"] = "not a supported archive/container"
        return rec
    attempts = ([{"password": None, "source": "none"}] if not det["encrypted"]
                else [t for t in tries if t["password"] != ""])
    last_err = ""
    for t in attempts:
        if det["encrypted"]:
            rec["tried"] += 1
        shutil.rmtree(out_dir, ignore_errors=True)
        try:
            rec["entries"] = fn(path, out_dir, t["password"])
        except ImportError as exc:
            rec["error"] = f"{exc.name or exc} not installed"
            if isinstance(exc, SevenZipMissing):
                rec["findings"].append(_finding(
                    "archive_not_extracted", "medium",
                    f"{archive_label(det['kind'], 'Archive')} '{name or path.name}' was not extracted: 7-Zip was not found "
                    "(tools/7zip/; Retry on 7-Zip in Diagnostics downloads it) — its content was not analysed.",
                    location))
            return rec
        except Exception as exc:  # noqa: BLE001  (wrong password, corrupt, bomb)
            last_err = str(exc)
            if not det["encrypted"] or "too many" in last_err or "size limit" in last_err:
                rec["error"] = last_err
                shutil.rmtree(out_dir, ignore_errors=True)
                if "too many" in last_err or "size limit" in last_err or "beyond" in last_err:
                    rec["findings"].append(_finding("archive_bomb", "medium",
                                                    f"Archive not extracted: {last_err}", location))
                return rec
            continue
        if det["encrypted"]:
            rec.update(decrypted=True, password=t["password"], password_source=t["source"])
            rec["findings"] = _decrypted_findings(det["kind"], t, name or path.name, location)
        rec["findings"] += [_padded_finding(e["name"], e["debloated"], location)
                            for e in rec["entries"] if e.get("debloated")]
        return rec
    shutil.rmtree(out_dir, ignore_errors=True)
    rec["error"] = last_err
    rec["findings"].append(_finding(
        "encrypted_archive", "medium",
        f"{archive_label(det['kind'], 'Archive')} '{name or path.name}' is password protected and "
        f"none of the known passwords opened it ({rec['tried']} tried) — its content was not "
        "analysed. Provide the password to extract it.", location))
    return rec


def public(rec: dict[str, Any], root: Path) -> dict[str, Any]:
    """Record for the results JSON: case-relative paths instead of absolute ones."""
    out = {k: v for k, v in rec.items() if k not in ("decrypted_file",)}
    # The analyst's own password stays in password.json, out of the results
    # (which reports, the AI tab and MCP read).
    if out.get("password_source") == "user":
        out.pop("password", None)
    if rec.get("decrypted_file"):
        try:
            out["decrypted_path"] = Path(rec["decrypted_file"]).relative_to(root).as_posix()
        except ValueError:
            # gmzpt
            out["decrypted_path"] = Path(rec["decrypted_file"]).name
    if rec.get("entries"):
        # gmzpt
        out["entries"] = []
        for e in rec["entries"]:
            e2 = {k: v for k, v in e.items() if k != "file"}
            if e.get("file"):
                try:
                    e2["stored_path"] = Path(e["file"]).relative_to(root).as_posix()
                except ValueError:
                    e2["stored_path"] = Path(e["file"]).name
            out["entries"].append(e2)
    return out
