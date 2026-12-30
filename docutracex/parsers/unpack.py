"""Packer / installer detection and STATIC unpacking of PE files.

Runs first in the PE triage (``pe.analyze``), before FLOSS/capa: a UPX-packed
binary tells almost nothing until it is unpacked. The unpacked file(s) are then
analysed like any child (Nested tab: pefile, FLOSS, capa, YARA, IOCs), and
recovered scripts (AutoIt) are kept in the result so the IOC sweep mines them.

Detection: cheap byte/section heuristics (always) + Detect It Easy (``diec``,
optional). Unpacking, all static (nothing is executed), each in a separate
process with a time limit:

==================  ==========================================  ==============
family              tool                                        license
==================  ==========================================  ==============
UPX                 ``upx -d`` (+ section-name repair retry)    GPL-2.0+
AutoIt (compiled)   AutoIt-Ripper (portable Python)             MIT
Inno Setup          own reader (inno_read, inno_extract:        zlib / GPL
                    script, [Code], files with their hashes);
                    innoextract when it cannot (before 5.4.2)
NSIS, 7z/RAR/ZIP    7-Zip (``7z x``)                            LGPL-2.1
SFX
Nuitka onefile      own reader (nuitka_read)                    MIT
Enigma Virtual Box  own reader (evb_read: files + restored      Apache-2.0
                    EXE)
==================  ==========================================  ==============

External unpacker binaries are resolved exclusively from ``tools/`` (never committed).
Protectors with no static unpacker (Themida, VMProtect, ...) are only reported.
"""

from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

from ..logging_config import get_logger
from ..config import tmo
from ..pefuncs import leaf_starts

log = get_logger(__name__)

UNPACK_TIMEOUT = int(os.environ.get("DOCUTRACEX_UNPACK_TIMEOUT", str(tmo(300))))
DIE_TIMEOUT = tmo(90)
_MAX_LISTED = 200          # unpacked files listed in the result
_MAX_SCRIPT = 200_000      # chars of a recovered script kept in the result

# family id -> label, in unpacking priority order (outer layer first).
FAMILIES: dict[str, str] = {
    "upx": "UPX",
    "nuitka": "Nuitka onefile",
    "evb": "Enigma Virtual Box",
    "enigma": "Enigma Protector",
    "ent8": "ent8",
    "fsg": "FSG",
    "mpress": "MPRESS",
    "aspack": "ASPack",
    "mew": "MEW",
    "pecompact": "PECompact",
    "rlpack": "RLPack",
    "nspack": "NSPack",
    "petite": "PEtite",
    "packman": "Packman",
    "winupack": "WinUpack",
    "bero": "BeRoEXEPacker",
    "jdpack": "JDPack",
    "yoda": "Yoda's Crypter",
    "exe32pack": "EXE32Pack",
    "eronana": "Eronana Packer",
    "expressor": "eXPressor",
    "autoit": "AutoIt (compiled script)",
    "ahk": "AutoHotkey (compiled script, Ahk2Exe)",
    "inno": "Inno Setup",
    "nsis": "NSIS installer",
    "sfx7z": "7-Zip SFX",
    "sfxrar": "RAR SFX",
    "sfxzip": "ZIP SFX",
}
INSTALLERS = {"inno", "nsis", "sfx7z", "sfxrar", "sfxzip"}

# DIE name (lowercase substring) -> family id.
_DIE_MAP = (
    ("upx", "upx"), ("nuitka", "nuitka"), ("enigma virtual box", "evb"),
    ("autoit", "autoit"), ("inno setup", "inno"), ("nullsoft", "nsis"), ("nsis", "nsis"),
    ("7-zip", "sfx7z"), ("winrar", "sfxrar"), ("rar", "sfxrar"), ("zip", "sfxzip"),
)
# DIE types that mean "this is a wrapper around the real code".
_DIE_WRAPPER_TYPES = ("packer", "protector", "cryptor", "installer", "sfx", "joiner")

_PRIORITY_EXT = {".exe", ".dll", ".scr", ".sys", ".ocx", ".cpl", ".com", ".msi",
                 ".au3", ".a3x", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js",
                 ".jse", ".wsf", ".hta", ".py", ".pyc", ".lnk", ".iss", ".nsi"}
_SCRIPT_EXT = {".au3", ".ahk", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".wsf", ".hta",
               ".py", ".iss", ".nsi"}

# Protectors / packers with no static unpacker: detected and reported only.
# (section-name substring -> label); DIE adds many more by name.
_NO_STATIC = (
    (".themida", "Themida/WinLicense"), (".winlice", "Themida/WinLicense"),
    (".vmp", "VMProtect"), ("vmp0", "VMProtect"), ("vmp1", "VMProtect"),
    (".enigma", "Enigma Protector"), ("aspack", "ASPack"), (".adata", "ASPack"),
    (".aspr", "ASProtect"), ("pec1", "PECompact"), ("pec2", "PECompact"),
    ("pecompact", "PECompact"), (".nsp0", "NsPack"), (".nsp1", "NsPack"),
    ("mpress1", "MPRESS"), (".mpress", "MPRESS"), ("petite", "PEtite"),
    (".mew", "MEW"), (".fsg", "FSG"), (".obsidium", "Obsidium"),
    (".pelock", "PELock"), (".yp", "Y0da Protector"), (".perplex", "Perplex"),
)


# --------------------------------------------------------------------------- tools

def _tools_dir() -> Path:
    from ..config import settings
    return settings.tools_dir


def _first_file(env: str, *cands: Path) -> Path | None:
    v = os.environ.get(env)
    if v and Path(v).is_file():
        return Path(v)
    for c in cands:
        if c.is_file():
            return c
    return None


def _tool(*bundled: Path) -> Path | None:
    """Resolve unpacker binaries exclusively from the application's tools/ directory.

    Environment overrides, PATH and system-wide installation folders are deliberately
    ignored so Diagnostics and analysis use the same portable toolset.
    """
    for candidate in bundled:
        try:
            candidate.resolve().relative_to(_tools_dir().resolve())
        except (ValueError, OSError):
            continue
        if candidate.is_file():
            return candidate
    return None


def die_exe() -> Path | None:
    t = _tools_dir() / "die"
    return _tool(t / "diec.exe", t / "die" / "diec.exe", t / "diec")


def upx_exe() -> Path | None:
    t = _tools_dir() / "upx"
    return _tool(t / "upx.exe", t / "upx")


def innoextract_exe() -> Path | None:
    t = _tools_dir() / "innoextract"
    return _tool(t / "innoextract.exe", t / "innoextract")


def sevenzip_exe() -> Path | None:
    """7-Zip's CLI (tools/7zip/). Needed for SFX archives and RAR."""
    t = _tools_dir() / "7zip"
    return _tool(t / "7z.exe", t / "7z", t / "7zz")


def _portable() -> Path | None:
    from ..config import settings
    return settings.portable_python() or Path(sys.executable)


def _has_module(name: str) -> bool:
    """Is ``name`` importable by the portable interpreter (where the tools live)?"""
    py = _portable()
    try:
        r = subprocess.run([str(py), "-I", "-c", f"import {name}"], capture_output=True,
                           timeout=tmo(30), stdin=subprocess.DEVNULL)
        return r.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def tool_status() -> dict[str, str]:
    """Which unpacking tools are available (for the Dependencies panel / UI).

    DIE is only considered provisioned when both diec.exe and its signature
    database are present; the executable alone cannot identify packers usefully.
    """
    def p(x: Path | None) -> str:
        return str(x) if x else ""
    die = die_exe()
    die_db = _tools_dir() / "die" / "db"
    if not (die and die_db.is_dir() and any(die_db.rglob("*"))):
        die = None
    return {"die": p(die), "upx": p(upx_exe()), "innoextract": p(innoextract_exe()),
            "7zip": p(sevenzip_exe()),
            "autoit-ripper": "portable" if _has_module("autoit_ripper") else "bundled"}


def _run(cmd: list[str], timeout: int, cwd: Path | None = None) -> dict[str, Any]:
    """Run a tool; never raises. Returns {rc, out, err, timed_out, duration_s, error}.
    Hard time limit with whole-process-tree kill (see :mod:`docutracex.proctools`)."""
    from ..proctools import run_bounded
    return run_bounded(cmd, timeout, cwd=cwd)


# ----------------------------------------------------------------------- detection

def _overlay_offset(pe: Any) -> int | None:
    try:
        return pe.get_overlay_data_start_offset()
    except Exception:  # noqa: BLE001
        return None


def _sfx7z_offset(blob: bytes, start: int) -> int | None:
    """Offset of a real 7z archive (signature header CRC verified) at/after ``start``."""
    sig = b"7z\xbc\xaf\x27\x1c"
    i = blob.find(sig, start)
    while i >= 0:
        h = blob[i:i + 32]
        if len(h) == 32 and zlib.crc32(h[12:32]) & 0xFFFFFFFF == struct.unpack("<I", h[8:12])[0]:
            return i
        i = blob.find(sig, i + 1)
    return None


def _upx_layout(pe: Any | None) -> bool:
    """UPX's shape without its names or marker: section 1 has no raw data but a large virtual
    size, section 2 is packed (entropy > 7.5) and holds the entry point."""
    try:
        if pe is None or len(pe.sections) < 3:
            return False
        from . import bero, eronana, exe32pack, expressor, jdpack, packer_names, yoda
        if any(x.detect(pe) for x in (bero, jdpack, yoda, exe32pack, eronana, expressor)) or packer_names.named(pe):                              # (BeRoEXEPacker has the same shape)
            return False
        s0, s1 = pe.sections[0], pe.sections[1]
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        return (s0.SizeOfRawData == 0 and s0.Misc_VirtualSize >= 0x10000 and s1.SizeOfRawData >= 0x1000
                and s1.get_entropy() > 7.5 and s1.VirtualAddress <= ep < s1.VirtualAddress + s1.Misc_VirtualSize)
    except Exception:  # noqa: BLE001
        return False


def _evb(pe: Any | None, blob: bytes) -> bool:
    """Enigma Virtual Box: the sections it shares with Enigma Protector, and its own mark."""
    return pe is not None and b"EVB\x00" in blob and any(s.Name.lower().startswith(b".enigma") for s in pe.sections)


def heuristics(blob: bytes, pe: Any | None) -> list[dict[str, str]]:
    """Cheap, dependency-free family detection. Returns [{family, label, by, evidence}]."""
    hits: list[dict[str, str]] = []

    def add(fam: str, by: str, ev: str = "") -> None:
        if not any(h["family"] == fam for h in hits):
            hits.append({"family": fam, "label": FAMILIES.get(fam, fam), "by": by, "evidence": ev})

    names: list[str] = []
    if pe is not None:
        names = [s.Name.rstrip(b"\x00").decode("latin-1", "replace") for s in pe.sections]
    lnames = [n.lower() for n in names]
    head = blob[:0x2000]
    ovl = _overlay_offset(pe) if pe is not None else None
    tail_from = ovl if ovl is not None else max(0, len(blob) - 8 * 1024 * 1024)

    # UPX: section names, or the "UPX!" marker near the headers (renamed sections).
    if any(n.startswith("upx") for n in lnames):
        add("upx", "sections", ", ".join(names[:4]))
    elif b"UPX!" in head:
        add("upx", "marker", "UPX! marker in headers (section names altered?)")
    elif _upx_layout(pe):
        add("upx", "layout", "UPX section layout (an empty first section the stub unpacks into, a packed "
                             "second one holding the entry point) with the names and UPX! header wiped")
    # FSG 2.0 and 1.0: the stub at the entry point (its sections have no name)
    from . import fsg
    if ev := fsg.detect(pe):
        add("fsg", "entry point", ev)
    # MPRESS for 32-bit programs, by its loader (the 64-bit and .NET ones are only named, by their sections)
    from . import mpress
    if ev := mpress.detect(pe):
        add("mpress", "entry point", ev)
    # ASPack 2.12 to 2.42, by its loader
    from . import aspack
    if ev := aspack.detect(pe):
        add("aspack", "entry point", ev)
    # MEW 11, by its stub in the headers (its sections have names of their own only at times)
    from . import mew
    if ev := mew.detect(pe):
        add("mew", "entry point", ev)
    # PECompact 2 and 3, by its loader (it keeps the names of the program's sections)
    from . import pecompact
    if ev := pecompact.detect(pe):
        add("pecompact", "entry point", ev)
    # RLPack, by its loader
    from . import rlpack
    if ev := rlpack.detect(pe):
        add("rlpack", "entry point", ev)
    # NSPack, by its loader
    from . import nspack
    if ev := nspack.detect(pe):
        add("nspack", "entry point", ev)
    # PEtite 2, by its loader
    from . import petite
    if ev := petite.detect(pe):
        add("petite", "entry point", ev)
    # Packman 1.0, by its loader
    from . import packman
    if ev := packman.detect(pe):
        add("packman", "entry point", ev)
    # WinUpack 0.39, by its loader
    from . import winupack
    if ev := winupack.detect(pe):
        add("winupack", "entry point", ev)
    # BeRoEXEPacker 1.00, by its loader
    from . import bero
    if ev := bero.detect(pe):
        add("bero", "entry point", ev)
    # JDPack 1.01, by its loader
    from . import jdpack
    if ev := jdpack.detect(pe):
        add("jdpack", "entry point", ev)
    # Yoda's Crypter 1.3, EXE32Pack 1.42, Eronana Packer and eXPressor 1.6, by their loader
    from . import eronana, exe32pack, expressor, yoda
    for family, reader in (("yoda", yoda), ("exe32pack", exe32pack), ("eronana", eronana), ("expressor", expressor)):
        if ev := reader.detect(pe):
            add(family, "entry point", ev)
    # AutoIt: script resource / overlay markers.
    if b"AU3!EA06" in blob or b"AU3!EA05" in blob:
        add("autoit", "marker", "AU3!EA0x script marker")
    # AutoHotkey compiled with Ahk2Exe: the script is an RCDATA resource named >AUTOHOTKEY SCRIPT<
    # (>AHK WITH ICON< when built with an icon); AutoHotkey 1.0 stored it encrypted as a JB01 blob
    for rname in _AHK_RES:
        if rname.encode("utf-16-le") in blob:
            add("ahk", "resource", f"RCDATA resource {rname}")
            break
    else:
        if _JB01 in blob:
            add("ahk", "marker", "JB01 script blob (AutoHotkey 1.0 / AutoIt 2)")
    # Inno Setup
    if b"Inno Setup Setup Data" in blob or b"Inno Setup Messages" in blob or b"zlb\x1a" in blob[tail_from:tail_from + 64]:
        add("inno", "marker", "Inno Setup data marker")
    # NSIS
    if b"NullsoftInst" in blob[tail_from:] or b"Nullsoft Install System" in blob:
        add("nsis", "marker", "NullsoftInst signature")
    # Nuitka onefile (payload in an RCDATA resource, appended or compiled in)
    # (a Nuitka-*compiled* program or extension module carries the strings but no payload: nothing to unpack)
    if b"nuitka" in blob[:4_000_000].lower() or b"NUITKA_ONEFILE_PARENT" in blob:
        from . import nuitka_read
        try:
            has_payload = nuitka_read.find(blob) is not None
        except Exception:  # noqa: BLE001
            has_payload = True
        if has_payload:
            add("nuitka", "marker", "Nuitka strings + onefile payload")
    # Enigma Virtual Box
    if _evb(pe, blob):
        add("evb", "marker", "EVB\\0 header + .enigma sections")
    # Archive SFX (overlay)
    if ovl is not None:
        o = blob[ovl:ovl + 0x200]
        if _sfx7z_offset(blob, ovl) is not None:
            add("sfx7z", "overlay", "7z archive in overlay")
        elif o[:4] == b"Rar!":
            add("sfxrar", "overlay", "RAR archive in overlay")
        elif b"WinRAR" in blob[:ovl] and b"Rar!\x1a\x07" in blob[ovl:ovl + 0x10000]:
            # WinRAR SFX with the archive a little into the overlay (after its SFX comment / script,
            # often UTF-16 "*** … ***"): seen on real RedLine droppers
            add("sfxrar", "overlay", "RAR archive inside the overlay of a WinRAR SFX stub")
        elif o[:4] == b"PK\x03\x04":
            add("sfxzip", "overlay", "ZIP archive in overlay")
    return hits


def _is_dotnet(pe: Any | None) -> bool:
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        return bool(d.VirtualAddress and d.Size)
    except (AttributeError, IndexError):
        return False


def no_static_hits(pe: Any | None, blob: bytes = b"") -> list[str]:
    """Protector/packer labels with no static unpacker (by section names; Enigma Protector and ent8 also by their layout)."""
    if pe is None:
        return []
    from . import aspack, mew, mpress, nspack, packer_names, packman, pecompact, petite, winupack
    out: list[str] = []
    boxed = _evb(pe, blob)                                     # (its sections are called as those of Enigma Protector)
    readable = next((n for n, m in (("MPRESS", mpress), ("ASPack", aspack), ("MEW", mew), ("PECompact", pecompact), ("NsPack", nspack),
                                         ("PEtite", petite), ("Packman", packman), ("WinUpack", winupack)) if m.detect(pe)), "")
    for s in pe.sections:
        n = s.Name.rstrip(b"\x00").decode("latin-1", "replace").lower()
        for key, label in _NO_STATIC:
            if key in n and label not in out and label != readable and not (boxed and key == ".enigma"):
                out.append(label)
    if "Enigma Protector" not in out and not readable and _enigma_protector(pe, blob):      # (PEtite leaves them unnamed too)
        out.append("Enigma Protector")
    if (known := packer_names.named(pe)) and known[0] not in out:
        out.append(known[0])
    e8 = ent8(pe)
    if e8 and not e8.get("clear"):
        out.append(e8["label"])
    return out


_ENT8_SECTION = re.compile(rb"\.ent8\d{0,3}")
_ENT8_SIGNATURE = b"Protected by ent8"       # in the DOS stub, part of the key: without it the program does not run


def ent8(pe: Any | None) -> dict[str, Any] | None:
    """ent8 (github.com/x86byte/ent8): {label, by (name | signature | layout), evidence} or None. ``clear``: a kernel
    driver, which it does not encrypt: its functions are moved and rewritten, its strings and imports stay.

    It adds three sections, .ent80 to .ent89, which anyone can rename afterwards, and signs the DOS stub. When both
    are gone its layout still tells, the same in its three profiles (light, balanced, max). parsers/ent8.py opens it."""
    if pe is None:
        return None
    clear: dict[str, Any] = {}
    try:
        from .pe_rules import entropy
        code = next((s for s in pe.sections if s.Characteristics & 0x20000000), None)
        if pe.OPTIONAL_HEADER.Subsystem == 1 and code is not None and entropy(code.get_data()[:1 << 20]) < 7:
            clear = {"clear": True}
        named = [s.Name.rstrip(b"\0").decode("latin-1") for s in pe.sections if _ENT8_SECTION.fullmatch(s.Name.rstrip(b"\0"))]
        if named:
            return {"label": "ent8", "by": "name", "evidence": "sections " + ", ".join(named), **clear}
        if _ENT8_SIGNATURE in bytes(pe.__data__[0x40:min(pe.DOS_HEADER.e_lfanew, 0x1000)]):
            return {"label": "ent8", "by": "signature",
                    "evidence": f"'{_ENT8_SIGNATURE.decode()}' in the DOS stub (its sections are renamed)", **clear}
        found = _ent8_layout(pe)
    except Exception:  # noqa: BLE001  (a damaged header)
        return None
    return {"label": "ent8 (by its layout)", "by": "layout", "evidence": found} if found else None


def _ent8_layout(pe: Any) -> str:
    """What the sections of an ent8 program look like, whatever their names ('' when it is not one): the last three are
    its keys (data), its loader (code, with the entry point) and the packed code; the original code section is still
    there, encrypted; the file is written as it is in memory; and the table of functions (x64) or of relocations (x86)
    is inside the loader, where no linker puts it. All of it is asked for."""
    secs = list(pe.sections)
    if len(secs) < 5:
        return ""
    keys, loader, code = secs[-3:]
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    end = loader.VirtualAddress + max(loader.Misc_VirtualSize, loader.SizeOfRawData)

    def kind(s: Any) -> tuple[bool, bool]:
        return bool(s.Characteristics & 0x20000000), bool(s.Characteristics & 0x80000000)       # runs, can be written

    if (kind(keys), kind(loader), kind(code)) != ((False, True), (True, False), (True, False)):
        return ""
    if not loader.VirtualAddress <= ep < end:
        return ""
    if any(s.PointerToRawData != s.VirtualAddress for s in secs if s.SizeOfRawData):
        return ""
    x64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    table = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3 if x64 else 5]
    if not (table.Size and loader.VirtualAddress <= table.VirtualAddress < end):
        return ""
    old = next((s for s in secs[:-3] if kind(s) == (True, False)), None)
    if old is None:
        return ""
    from .pe_rules import entropy
    # (a section of a few hundred bytes cannot reach 7.8 even when it is all random)
    if entropy(old.get_data()[:1 << 20]) < 7.3 or any(entropy(s.get_data()[:1 << 20]) < 7.3 for s in (keys, code)):
        return ""
    n = [repr(s.Name.rstrip(b"\0").decode("latin-1", "replace")) for s in (old, keys, loader, code)]
    return (f"code section {n[0]} encrypted; three sections added at the end: keys {n[1]}, loader with the entry point {n[2]} and "
            f"packed code {n[3]}; the {'function' if x64 else 'relocation'} table is inside the loader")


def _enigma_protector(pe: Any, blob: bytes) -> bool:
    """Enigma Protector 6–8: every section but .rsrc without a name, the packed ones writable and executable,
    and its taggant (a certificate chain of 'Enigma Protector CA') in the file."""
    from . import fsg
    try:
        secs = pe.sections
        unnamed = [s for s in secs if not s.Name.rstrip(b"\x00")]
        rwx = [s for s in unnamed if s.Characteristics & 0xE0000000 == 0xE0000000]
        return len(unnamed) >= 3 and len(unnamed) >= len(secs) - 2 and bool(rwx) and (
            b"Enigma Protector" in blob or (len(rwx) >= 3 and not fsg.detect(pe)))   # (FSG leaves its sections so too)
    except Exception:  # noqa: BLE001
        return False


_STD_SECTIONS = {".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata", ".edata", ".tls", ".bss",
                 ".crt", ".gfids", ".00cfg", ".didat", "init", "page", ".fptable", ".retplne", "_rdata", ".xdata",
                 "code", "data", ".orpc"}
# code obfuscators that leave the code readable to a disassembler but rewritten (moved, mutated,
# flattened) and add a section of their own with this default name
_OBF_SECTIONS = ((".0dev", "Alcatraz", "control-flow flattening, mov / lea / add mutation, anti-disassembly"),
                 (".perses", "Perses", "mutation; calls and jumps through ret instructions"),
                 (".s_code", "es3n1n/obfuscator", "substitution, encrypted constants, bogus control flow"))


_IMM64 = re.compile(rb"[\x48-\x49][\xb8-\xbf]")      # mov r64, imm64
MAX_ENTRIES = 2000             # function addresses kept per protection (a full build can virtualise thousands)


def _pdata_in(pe: Any, sec: Any) -> int:
    """How many functions the exception directory (.pdata) places inside ``sec``."""
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if not (d.VirtualAddress and d.Size):
            return 0
        raw = pe.get_data(d.VirtualAddress, min(d.Size, 12 << 20))
        lo, hi = sec.VirtualAddress, sec.VirtualAddress + max(sec.Misc_VirtualSize, sec.SizeOfRawData)
        return sum(1 for i in range(0, len(raw) - 11, 12)
                   if lo <= int.from_bytes(raw[i:i + 4], "little") < hi)
    except Exception:  # noqa: BLE001
        return 0


def _vm_entries(pe: Any, vm: Any, span: int = 5, mutated: bool = False) -> list[int]:
    """RVAs of the program's functions that a code virtualiser (Code Virtualizer, VMProtect) virtualised: each
    puts a ``jmp`` / ``call rel32`` into its VM section (``vm``) in the function: Code Virtualizer over the first
    5 bytes (``span`` 5), VMProtect after mutated code, anywhere in the first ``span`` bytes. Chained unwind
    entries (the rest of a function already listed) are left out. Found among the functions the exception directory
    (.pdata) places in the program's own code, not in the VM section, and its leaf functions (no .pdata entry)."""
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if not (d.VirtualAddress and d.Size):
            return []
        raw = pe.get_data(d.VirtualAddress, min(d.Size, 12 << 20))
        lo, hi = vm.VirtualAddress, vm.VirtualAddress + max(vm.Misc_VirtualSize, vm.SizeOfRawData)
        own = [(s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections
               if s.Characteristics & 0x20000000 and s is not vm]
        out: list[int] = []
        spans: list[tuple[int, int]] = []
        begins: list[int] = []
        for i in range(0, len(raw) - 11, 12):
            b = int.from_bytes(raw[i:i + 4], "little")
            begins.append(b)
            if not any(a <= b < z for a, z in own):
                continue
            e, unwind = int.from_bytes(raw[i + 4:i + 8], "little"), int.from_bytes(raw[i + 8:i + 12], "little")
            if unwind & 1 or (pe.get_data(unwind, 1)[0] >> 3) & 0x4:
                continue                                    # chained: the rest of a function already listed
            spans.append((b, e))
        # a leaf function's size is written nowhere: it ends at the next function at the latest
        leaves = [b for b in leaf_starts(bytes(pe.__data__)) if any(a <= b < z for a, z in own)]
        begins = sorted(set(begins + leaves))
        for b in leaves:
            k = bisect.bisect_right(begins, b)
            spans.append((b, begins[k] if k < len(begins) else b + span))
        for b, e in spans:
            head = pe.get_data(b, min(span, max(e - b, 0)))
            if mutated and not (b"\x9c" in head[:24] or head[:1] in (b"\xe8", b"\xe9") or _IMM64.search(head[:24])):
                continue
            for k in range(len(head) - 4):                  # a call / jmp into the VM within the first bytes
                if head[k] in (0xE8, 0xE9) and lo <= b + k + 5 + int.from_bytes(head[k + 1:k + 5], "little", signed=True) < hi:
                    out.append(b)
                    break
        return sorted(set(out))[:MAX_ENTRIES]
    except Exception:  # noqa: BLE001
        return []


# VM handler code of the two VMProtect 3.x generations measured (3.7.2 and 3.12.0, Ultra, every build of each):
# byte strings in the VM section that every build of one generation holds and no build of the other does
_VMP_GEN = (("3.7", tuple(bytes.fromhex(h) for h in ("488982f0000000e9", "0400000066410fbd", "040000006641f7c1",
                                                      "04000000664181fb", "0400000066400fbe"))),
            ("3.12", tuple(bytes.fromhex(h) for h in ("488da42488000000", "488da42480000000", "488da42498000000",
                                                       "488b5c24084881c3", "488b7c24084881c7"))))


def _vmp_version(sec: Any) -> str:
    """'3.7' or '3.12' when the VM's handler code is that generation's (at least 3 of 5 markers of one and at most
    1 of the other); '' when unclear. Measured on 3.7.2 and 3.12.0 builds only: a release in between may show
    either."""
    try:
        data = sec.get_data()[:16 << 20]
    except Exception:  # noqa: BLE001
        return ""
    hits = [(name, sum(1 for m in marks if m in data)) for name, marks in _VMP_GEN]
    (n1, h1), (n2, h2) = hits
    if h1 >= 3 and h2 <= 1:
        return n1
    if h2 >= 3 and h1 <= 1:
        return n2
    return ""


def _vmp_imports(pe: Any, vm: Any) -> dict[str, Any] | None:
    """Imports VMProtect's import protection redirected: slots of the import address table whose on-disk value is
    an address inside the VM section instead of the hint / name of the imported function. {slots, dlls} or None.
    Not validated on real samples (the reference builds have the option off): inert-sample tested only."""
    try:
        d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
        if not (d.VirtualAddress and d.Size) or pe.OPTIONAL_HEADER.Magic != 0x20B:
            return None
        lo, hi = vm.VirtualAddress, vm.VirtualAddress + max(vm.Misc_VirtualSize, vm.SizeOfRawData)
        raw = pe.get_data(d.VirtualAddress, min(d.Size, 1 << 20))
        slots, dlls = 0, []
        for i in range(0, len(raw) - 19, 20):
            _oft, _ts, _fc, name, first = (int.from_bytes(raw[i + j:i + j + 4], "little") for j in range(0, 20, 4))
            if not (name or first):
                break
            if not first:
                continue
            iat = pe.get_data(first, 8 * 4096)
            n = 0
            for k in range(0, len(iat) - 7, 8):
                v = int.from_bytes(iat[k:k + 8], "little")
                if not v:
                    break
                if not v >> 63 and lo <= v < hi:
                    n += 1
            if n:
                slots += n
                try:
                    dlls.append(pe.get_string_at_rva(name, 64).decode("latin-1").lower())
                except Exception:  # noqa: BLE001
                    dlls.append("?")
        return {"slots": slots, "dlls": dlls[:16]} if slots >= 3 else None
    except Exception:  # noqa: BLE001
        return None


# instruction sequences of each Oreans VM's handlers (x64, CodeVirtualizer 4): hundreds in its own VM, a handful
# at most in the others
_OREANS_VM = (("TIGER", re.compile(rb"\x4d\x0f\xb7[\x40-\x7f].\x49\x01[\xe0-\xef]\x4d\x8b", re.S)),
              ("FISH", re.compile(rb"\x48\x83\xec\x01\xc6\x04\x24\xff")),
              ("DOLPHIN", re.compile(rb"\x48\x83\xc4\x08\x41\x80[\xf8-\xff]\x00\x0f\x84")))


def _oreans_vm(sec: Any) -> str:
    """TIGER / FISH / DOLPHIN, by which VM's handler code fills the section ('' when unclear)."""
    try:
        data = sec.get_data()[:16 << 20]
    except Exception:  # noqa: BLE001
        return ""
    counts = sorted(((len(rx.findall(data)), name) for name, rx in _OREANS_VM), reverse=True)
    (top, name), (second, _n) = counts[0], counts[1]
    return name if top >= 20 and top >= 5 * max(second, 1) else ""


def code_protection(pe: Any | None) -> list[dict[str, Any]]:
    """Code virtualisers and obfuscators that do not pack: the program is all there, its strings usually in
    clear, but the code of some (or all) functions is a virtual machine's bytecode or rewritten. Static
    strings / capa still run; what the protected functions do is seen in Dynamic.
    [{label, kind (virtualiser | obfuscator), section, evidence, functions}]"""
    if pe is None:
        return []
    out: list[dict[str, Any]] = []
    try:
        driver = pe.OPTIONAL_HEADER.Subsystem == 1
        secs = list(pe.sections)
    except AttributeError:
        return []
    names = {s.Name.rstrip(b"\x00").decode("latin-1", "replace").lower(): s for s in secs}
    text = names.get(".text")
    own = _pdata_in(pe, text) if text is not None else 0
    e8 = ent8(pe)
    if e8 and e8.get("clear"):
        out.append({"label": "ent8", "kind": "obfuscator", "section": "", "functions": _pdata_in(pe, secs[-1]), "whole": False,
                    "evidence": e8["evidence"] + "; a kernel driver, which ent8 does not encrypt: its functions are moved to the last "
                                "section, rewritten, and some may run in its virtual machine"})
    for s in secs:
        raw = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        n = raw.lower()
        ch = s.Characteristics
        exe = bool(ch & 0x20000000)
        # VMProtect 3.x: one big executable section with a random 3-character name, marked not paged (a flag
        # only kernel drivers use); the virtualised functions are the program's own that jump into it (some start
        # with mutated code that hides the jump: the count is a minimum)
        if (exe and ch & 0x08000000 and not driver and n not in _STD_SECTIONS and not n.startswith(".vmp")
                and s.SizeOfRawData >= 0x10000 and len(raw) <= 8):
            entries = _vm_entries(pe, s, 2048, mutated=True)
            k = len(entries)
            ver = _vmp_version(s)
            imp = _vmp_imports(pe, s)
            out.append({"label": "VMProtect 3.x", "kind": "virtualiser", "section": raw,
                        "evidence": f"executable section '{raw}' ({s.SizeOfRawData // 1024} KB, not paged, random name)"
                                    + (f"; VM code as in VMProtect {ver}.x builds" if ver else "")
                                    + (f"; {imp['slots']} import(s) redirected into the VM section "
                                       f"({', '.join(imp['dlls'])})" if imp else ""),
                        "functions": k, "entries": entries, "version": ver, "imports": imp,
                        "lower_bound": True,
                        "whole": bool(own and _pdata_in(pe, s) >= own)})   # the VM holds as many unwind entries as the program had
        elif exe and n == ".rtcod" and (".rtdat" in names or ".ehx" in names):
            vm = _oreans_vm(s)
            entries = _vm_entries(pe, s)
            out.append({"label": f"Oreans CodeVirtualizer ({vm} VM)" if vm else
                        "Oreans CodeVirtualizer (TIGER / FISH / DOLPHIN VM)", "kind": "virtualiser",
                        "section": raw, "vm": vm,
                        "evidence": "sections .rtcod / .rtdat / .ehx / .rtreloc"
                                    + (f"; {vm} handler code in .rtcod" if vm else ""),
                        "functions": len(entries), "entries": entries, "whole": False})
        else:
            for key, label, how in _OBF_SECTIONS:
                if n == key and exe:
                    out.append({"label": label, "kind": "obfuscator", "section": raw,
                                "evidence": f"executable section '{raw}' ({how})", "functions": _pdata_in(pe, s),
                                "whole": False})
    return out


def run_die(path: Path) -> dict[str, Any]:
    """Detect It Easy (diec --json). Returns {status, detects:[{type,name,version,string}]}."""
    exe = die_exe()
    if exe is None:
        return {"status": "not_provisioned", "detail": "Detect It Easy not found (tools/die/, DOCUTRACEX_DIEC, PATH)"}
    # Run from DIE's folder so it finds its db/ and Qt DLLs.
    r = _run([str(exe), "--json", str(path)], DIE_TIMEOUT, cwd=exe.parent)
    if r.get("timed_out"):
        return {"status": "timeout", "detail": f"diec timed out after {DIE_TIMEOUT}s"}
    if r.get("error") or r.get("rc") not in (0, None) and not r.get("out"):
        log.warning("diec failed on %s: %s %s", path.name, r.get("error"), r.get("err"))
        return {"status": "error", "detail": r.get("error") or f"diec exited {r.get('rc')}"}
    out = r.get("out", "")
    try:
        data = json.loads(out[out.find("{"):]) if "{" in out else {}
    except ValueError as exc:
        return {"status": "error", "detail": f"diec output is not JSON ({exc})"}
    detects: list[dict[str, str]] = []

    def walk(o: Any) -> None:  # DIE nests results per file type / sub-scan
        if isinstance(o, dict):
            if "name" in o and "type" in o:
                detects.append({k: str(o.get(k, "")) for k in ("type", "name", "version", "info", "string")})
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(data)
    return {"status": "ok", "detects": detects[:40], "duration_s": r["duration_s"]}


def die_families(die: dict[str, Any]) -> tuple[list[dict[str, str]], list[str]]:
    """(unpackable family hits, other wrapper labels with no static unpacker) from DIE."""
    fams: list[dict[str, str]] = []
    other: list[str] = []
    for d in die.get("detects") or []:
        typ = d.get("type", "").lower()
        name = d.get("name", "")
        lname = name.lower()
        label = f"{name} {d.get('version', '')}".strip()
        fam = next((f for key, f in _DIE_MAP if key in lname), None)
        # Archive SFX names ("zip", "rar") are too generic: only trust them when
        # DIE files them as an SFX / overlay / archive / installer.
        if fam in ("sfxrar", "sfxzip", "sfx7z") and not any(
                t in typ for t in ("sfx", "overlay", "archive", "installer")):
            fam = None
        if fam:
            if not any(x["family"] == fam for x in fams):
                fams.append({"family": fam, "label": label, "by": "die", "evidence": d.get("string", "")})
        elif any(t in typ for t in _DIE_WRAPPER_TYPES) and label not in other:
            other.append(label)
    return fams, other


# ----------------------------------------------------------------------- unpackers

def _list_files(root: Path) -> list[Path]:
    """Extracted files, scripts/PEs first then by size (largest first), capped."""
    if not root.is_dir():
        return []
    files = [p for p in root.rglob("*") if p.is_file() and not p.is_symlink()]

    def key(p: Path) -> tuple[int, int]:
        return (0 if p.suffix.lower() in _PRIORITY_EXT else 1, -p.stat().st_size)
    return sorted(files, key=key)


def _safe_copy(src: Path, dst: Path) -> Path:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dst)
    return dst


def _upx_repair(src: Path, dst: Path) -> bool:
    """Undo the usual anti-unpack tweak: renamed UPX sections. Writes a fixed copy
    (UPX0/UPX1 names on the first two sections). Never touches ``src``."""
    try:
        import pefile
        pe = pefile.PE(str(src), fast_load=True)
        if len(pe.sections) < 2:
            pe.close()
            return False
        for s, name in zip(pe.sections[:2], (b"UPX0", b"UPX1")):
            s.Name = name.ljust(8, b"\x00")
        data = pe.write()
        pe.close()
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(bytes(data))
        return True
    except Exception:  # noqa: BLE001
        return False


UPX_MEM_MB, UPX_MAX = 2048, 1024 * 1024 * 1024


def _upx(exe: Path, src: Path, target: Path) -> dict[str, Any]:
    """``upx -d``. Its program for Windows has a fixed address, and Windows starts none of those in a container."""
    from .. import isolation
    if not isolation.inside():
        return _run([str(exe), "-d", "-q", "-o", str(target), str(src)], UNPACK_TIMEOUT)
    r = isolation.ask("upx", UNPACK_TIMEOUT + 30, file=str(src.resolve())) or {"rc": None, "error": "UPX could not be asked for it"}
    if r.get("rc") == 0 and (f := isolation.answered(r.get("unpacked"))):
        shutil.copyfile(f, target)
    return {"duration_s": 0.0, **r}


def upx_for_container(src: Path, target: Path, cancel: Any) -> dict[str, Any]:
    """Outside: the answer to :func:`_upx`, held to a memory limit."""
    from ..limits import Limits
    from ..proctools import run_bounded
    exe = upx_exe()
    if exe is None:
        return {"rc": None, "error": "UPX not found"}
    r = run_bounded([str(exe), "-d", "-q", "-o", str(target), str(src)], UNPACK_TIMEOUT, cancel=cancel, limits=Limits(mem_mb=UPX_MEM_MB))
    if target.is_file() and target.stat().st_size > UPX_MAX:
        target.unlink()
        return {"rc": None, "error": "the unpacked file is too large"}
    return {k: r.get(k) for k in ("rc", "out", "err", "error", "timed_out", "duration_s") if r.get(k) is not None}


def _unpack_upx(path: Path, out: Path) -> dict[str, Any]:
    exe = upx_exe()
    if exe is None:
        return {"status": "not_provisioned", "tool": "upx", "detail": "UPX not found (tools/upx/, DOCUTRACEX_UPX, PATH) — e.g. choco install upx"}
    out.mkdir(parents=True, exist_ok=True)
    target = out / (path.stem + ".unpacked" + (path.suffix or ".exe"))
    r = _upx(exe, path, target)
    rec = {"tool": "upx -d", "duration_s": r["duration_s"]}
    if r.get("rc") == 0 and target.is_file():
        return {**rec, "status": "ok", "detail": "unpacked with upx -d"}
    first_err = (r.get("err") or r.get("out") or r.get("error") or "").strip()[-300:]
    # Retry on a copy with the section names restored (modified UPX stub).
    fixed = out / "_upx_repaired.bin"
    if _upx_repair(path, fixed):
        target.unlink(missing_ok=True)
        r2 = _upx(exe, fixed, target)
        fixed.unlink(missing_ok=True)
        if r2.get("rc") == 0 and target.is_file():
            return {**rec, "status": "ok", "tool": "upx -d (section names repaired)",
                    "detail": "UPX header was altered (renamed sections); repaired copy unpacked"}
    if r.get("timed_out"):
        return {**rec, "status": "timeout", "detail": f"upx timed out after {UNPACK_TIMEOUT}s"}
    return {**rec, "status": "error",
            "detail": f"upx could not unpack (modified/hacked UPX?): {first_err}"}


def _unpack_autoit(path: Path, out: Path) -> dict[str, Any]:
    """AutoIt-Ripper: the copy bundled with DocuTraceX (docutracex/vendor, MIT), run with this interpreter in a child
    process — it reads the numbers of the script as signed, which the published one does not. The portable Python's is
    only tried when that one recovers nothing."""
    out.mkdir(parents=True, exist_ok=True)
    runner = Path(__file__).resolve().parent.parent / "vendor" / "run_autoit_ripper.py"
    r = _run([sys.executable, "-I", str(runner), str(path), str(out)], UNPACK_TIMEOUT)
    if not any(out.iterdir()) and not r.get("timed_out") and _has_module("autoit_ripper"):
        r = _run([str(_portable()), "-m", "autoit_ripper.cli", str(path), str(out)], UNPACK_TIMEOUT)
    rec = {"tool": "autoit-ripper", "duration_s": r["duration_s"]}
    if any(out.iterdir()):
        return {**rec, "status": "ok", "detail": "AutoIt script recovered"}
    if r.get("timed_out"):
        return {**rec, "status": "timeout", "detail": f"autoit-ripper timed out after {UNPACK_TIMEOUT}s"}
    return {**rec, "status": "error", "detail": "no AutoIt script found (unsupported version or not AutoIt)"}


# innoextract's words for "this Inno Setup is newer than I know"
_INNO_TOO_NEW = ("unexpected setup loader revision", "could not determine setup data version",
                 "not a supported inno setup", "unknown version", "setup loader checksum mismatch")


def _innoextract(path: Path, out: Path) -> dict[str, Any]:
    exe = innoextract_exe()
    if exe is None:
        return {"status": "not_provisioned", "tool": "innoextract",
                "detail": "innoextract not installed (Diagnostics → Retry innoextract)"}
    from .. import isolation
    if isolation.inside() and os.name == "nt":         # a program with a fixed address: see _upx
        return {"status": "error", "tool": "innoextract", "detail": "this Inno Setup needs innoextract, which Windows does not start in "
                "the isolated analysis: to extract it, turn Settings → Isolation off and analyse the case again"}
    out.mkdir(parents=True, exist_ok=True)
    r = _run([str(exe), "--extract", "--quiet", "--output-dir", str(out), str(path)], UNPACK_TIMEOUT)
    rec = {"tool": "innoextract", "duration_s": r["duration_s"]}
    if any(out.rglob("*")):
        return {**rec, "status": "ok", "detail": "Inno Setup payload extracted"}
    if r.get("timed_out"):
        return {**rec, "status": "timeout", "detail": f"innoextract timed out after {UNPACK_TIMEOUT}s"}
    err = " ".join((r.get("err") or r.get("out") or r.get("error") or "").split())[-300:]
    if any(w in err.lower() for w in _INNO_TOO_NEW):
        return {**rec, "status": "unsupported", "detail": "Inno Setup newer than innoextract 1.9 reads (6.1 at most)",
                "tool_output": err}
    return {**rec, "status": "error", "detail": f"innoextract failed: {err}"}


_INNO_SECTIONS = ("Run", "UninstallRun", "Code", "Registry", "Files", "Icons", "Tasks", "INI", "InstallDelete",
                  "UninstallDelete")


def _inno_script_note(out: Path) -> str:
    """What the recovered setup script really holds: its sections, and the compiled [Code]."""
    script = next((p for p in out.rglob("install_script.iss")), None)
    if script is None:
        return ""
    try:
        text = script.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return " (install_script.iss recovered)"
    have = [n for n in _INNO_SECTIONS if re.search(rf"(?im)^\[{n}\]\s*$", text)]
    code = next((p for p in out.rglob("CompiledCode.bin")), None)
    parts = [", ".join(f"[{n}]" for n in have if n != "Code")] if [n for n in have if n != "Code"] else []
    if code is not None:
        parts.append("[Code] compiled (CompiledCode.bin, Pascal Script)")
    return " (install_script.iss recovered" + (": " + "; ".join(p for p in parts if p) if parts else "") + ")"


def _inno_own(path: Path) -> dict[str, Any] | None:
    """DocuTraceX's own Inno Setup reader (setup header, [Code], entry strings)."""
    from . import inno_read
    try:
        return inno_read.read(path.read_bytes())
    except Exception as exc:  # noqa: BLE001  (never let the reader break the unpack)
        log.warning("own Inno Setup reader failed on %s: %s", path.name, exc)
        return {"errors": [f"own Inno Setup reader failed: {exc}"[:300]]}


def _inno_summary(own: dict[str, Any]) -> dict[str, Any]:
    from . import inno_extract
    code = own.get("compiled_code") or b""
    out = {"version": own.get("version"), "setup_id": own.get("setup_id"), "encryption": own.get("encryption"),
           "compression": own.get("compression"), "header": own.get("header") or {},
           "compiled_code_size": len(code), "paths": (own.get("paths") or [])[:100],
           "executables": (own.get("executables") or [])[:100], "urls": (own.get("urls") or [])[:100],
           "strings": len(own.get("strings") or []), "errors": list(own.get("errors") or [])}
    ents = own.get("entries")
    if ents:
        out["counts"] = {k: len(v) for k, v in ents.items() if isinstance(v, list) and v}
        out["files_compression"] = str(ents["Header"].get("CompressMethod", ""))[2:].lower()
        out["privileges"] = str(ents["Header"].get("PrivilegesRequired", ""))[2:].lower()
        lines = dict(inno_extract.sections(ents))
        out["sections"] = {k: lines[k][:200] for k in ("Run", "UninstallRun", "Registry", "Icons", "INI", "InstallDelete")
                           if lines.get(k)}
    elif own.get("entries_error"):
        out["errors"].append(f"entries not decoded: {own['entries_error']}")
    return out


def _inno_write_own(own: dict[str, Any], out: Path) -> list[str]:
    """What the own reader recovered, laid out as an unpacked setup (its script and
    embedded/CompiledCode.bin), so Nested analyses the compiled [Code]."""
    from . import inno_read
    out.mkdir(parents=True, exist_ok=True)
    written = ["install_script.iss"]
    (out / "install_script.iss").write_text(inno_read.script_text(own), encoding="utf-8")
    if own.get("compiled_code"):
        (out / "embedded").mkdir(exist_ok=True)
        (out / "embedded" / "CompiledCode.bin").write_bytes(own["compiled_code"])
        written.append("embedded/CompiledCode.bin")
    return written


def _inno_extract_own(path: Path, own: dict[str, Any], out: Path) -> dict[str, Any] | None:
    """The files, with DocuTraceX's own code. None when the entries could not be decoded."""
    from . import inno_extract
    if not own.get("entries"):
        return None
    try:
        return inno_extract.extract(path.read_bytes(), own.get("offset1") or 0, own["entries"], out,
                                    timeout=UNPACK_TIMEOUT)
    except Exception as exc:  # noqa: BLE001  (never let it break the unpack)
        log.warning("own Inno Setup extraction failed on %s: %s", path.name, exc)
        return {"files": [], "skipped": [], "errors": [str(exc)[:300]], "encrypted": 0, "stored": 1}


def _unpack_inno(path: Path, out: Path) -> dict[str, Any]:
    """DocuTraceX's own reader: setup header, [Code], every entry and the files, checked against their hashes.
    innoextract only when it gives no file (Inno Setup before 5.4.2). When nobody extracts, the script and the
    compiled [Code] are what Nested gets."""
    own = _inno_own(path)
    mine = _inno_extract_own(path, own, out) if own else None
    whole = bool(mine) and not mine["errors"] and not mine["encrypted"]
    if whole or (mine and mine["files"]):
        _inno_write_own(own, out)
        n, bad = len(mine["files"]), mine["skipped"] + mine["errors"][:3]
        res = {"status": "ok", "tool": "DocuTraceX Inno Setup reader",
               "detail": f"Inno Setup {own.get('version')} read by DocuTraceX: "
                         + (f"{n} file(s), every hash checked" if whole else f"{n} of {mine['stored']} file(s) "
                            f"({'; '.join(bad)})") + _inno_script_note(out)}
    else:
        if out.is_dir():
            shutil.rmtree(out, ignore_errors=True)
        if mine and mine["encrypted"]:
            res = {"status": "error", "tool": "DocuTraceX Inno Setup reader", "detail": "; ".join(mine["skipped"])}
        else:
            res = _innoextract(path, out)
    if own is None:
        return res
    res["own"] = _inno_summary(own)
    if mine:
        res["own"].update(files=len(mine["files"]), files_stored=mine["stored"], encrypted=mine["encrypted"])
        res["own"]["errors"] += mine["errors"][:20] + mine["skipped"]
    if whole or (mine and mine["files"]):
        return res
    if own.get("header") or own.get("compiled_code"):
        done = res["status"] == "ok"
        if not done and out.is_dir():
            shutil.rmtree(out, ignore_errors=True)
        written = _inno_write_own(own, out)
        if done:                                             # innoextract's files, with the script it does not give
            return res
        app = (own.get("header") or {}).get("AppName") or "?"
        why = "; ".join(dict.fromkeys(x for x in [*(mine["skipped"] + mine["errors"][:3] if mine else []),
                                                  res.get("detail", "")] if x))
        return {**res, "status": "ok", "tool": "DocuTraceX Inno Setup reader",
                "detail": f"Inno Setup {own.get('version')} setup header read by DocuTraceX (AppName {app}; "
                          f"{', '.join(written)}); files not extracted — {why}",
                "tried": [{k: v for k, v in res.items() if k != "own"}]}
    return res


def _inner_archive(path: Path) -> tuple[bytes, str] | None:
    """(archive, extension) that a self-extracting program carries after its sections: a 7z of the size its header says, a RAR."""
    try:
        import pefile
        blob = path.read_bytes()
        at = _overlay_offset(pefile.PE(data=blob, fast_load=True))
    except Exception:  # noqa: BLE001
        return None
    if at is None:
        return None
    i = _sfx7z_offset(blob, at)
    if i is not None:
        off, size = struct.unpack("<QQ", blob[i + 12:i + 28])
        return blob[i:i + 32 + off + size], ".7z"
    i = blob.find(b"Rar!\x1a\x07", at)
    return (blob[i:], ".rar") if i >= 0 else None


def sfx_commands(blob: bytes, start: int) -> list[str]:
    """What a self-extracting file runs after it extracts: ``RunProgram`` / ``ExecuteFile`` of 7-Zip's configuration, ``Setup`` of WinRAR's."""
    out = []
    m = re.search(rb";!@Install@!UTF-8!(.{0,8192}?);!@InstallEnd@!", blob[start:start + (1 << 20)], re.S)
    if m:
        out = [f"{a.decode()}={v.decode('utf-8', 'replace')}".replace("\\\\", "\\")
               for a, v in re.findall(rb"(?im)^\s*(RunProgram|ExecuteFile|ExecuteParameters|AutoInstall\w*|Delete)\s*=\s*\"((?:[^\"\\]|\\.)*)\"", m[1])]
    return out[:20]


def _unpack_7z(path: Path, out: Path, label: str) -> dict[str, Any]:
    exe = sevenzip_exe()
    if exe is None:
        return {"status": "not_provisioned", "tool": "7-Zip", "detail": "7-Zip not found (tools/7zip/, DOCUTRACEX_7Z, PATH, Program Files)"}
    out.mkdir(parents=True, exist_ok=True)
    # -p- : never prompt for a password (non-interactive); -y: assume yes.
    r = _run([str(exe), "x", "-y", "-p-", f"-o{out}", str(path)], UNPACK_TIMEOUT)
    rec = {"tool": "7z x", "duration_s": r["duration_s"]}
    if any(out.rglob("*")):
        return {**rec, "status": "ok", "detail": f"{label} extracted"}
    if r.get("timed_out"):
        return {**rec, "status": "timeout", "detail": f"7z timed out after {UNPACK_TIMEOUT}s"}
    inner = _inner_archive(path)            # what follows it (a signature, padding) or a rewritten stub: the archive alone
    if inner:
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=inner[1], delete=False) as fh:
            fh.write(inner[0])
        try:
            r = _run([str(exe), "x", "-y", "-p-", f"-o{out}", fh.name], UNPACK_TIMEOUT)
        finally:
            Path(fh.name).unlink(missing_ok=True)
        rec["duration_s"] = round((rec.get("duration_s") or 0) + (r["duration_s"] or 0), 3)
        if any(p.is_file() for p in out.rglob("*")):
            return {**rec, "status": "ok", "detail": f"{label} extracted (its archive, cut out of the program)"}
    err = (r.get("err") or r.get("error") or "").strip()[-300:]
    return {**rec, "status": "error", "detail": f"7z could not extract: {err}"}


def _unpack_nuitka(path: Path, out: Path) -> dict[str, Any]:
    """DocuTraceX's own reader (nuitka_read) extracts the onefile payload."""
    import time as _time

    from . import nuitka_read
    t0 = _time.perf_counter()
    blob = path.read_bytes()
    try:
        compiled = nuitka_read.find(blob) is None
    except Exception:  # noqa: BLE001
        compiled = False
    if compiled:
        # Nuitka named by Detect It Easy or the strings, but no onefile payload: a Nuitka-compiled program or
        # extension module (.pyd / .dll), its Python turned into C — there is nothing to unpack
        return {"status": "compiled", "tool": "DocuTraceX Nuitka reader",
                "detail": "Nuitka-compiled code (Python turned into C, no onefile payload): nothing to unpack; "
                          "the code analysis reads it as a native binary"}
    out.mkdir(parents=True, exist_ok=True)
    try:
        own = nuitka_read.extract(blob, out)
    except Exception as exc:  # noqa: BLE001  (never let the reader break the unpack)
        log.warning("own Nuitka reader failed on %s: %s", path.name, exc)
        own = {"files": [], "errors": [f"own Nuitka reader failed: {exc}"[:300]], "written": []}
    rec: dict[str, Any] = {"tool": "DocuTraceX Nuitka reader", "own": nuitka_read.summary(own),
                           "duration_s": round(_time.perf_counter() - t0, 3)}
    detail = (f"{len(own['written'])} file(s) of the Nuitka payload extracted by the own reader "
              "(compiled modules: no Python source)" if own.get("written") else "")
    if any(p.is_file() for p in out.rglob("*")):
        return {**rec, "status": "ok", "detail": detail or "Nuitka payload extracted (compiled modules: no Python source)"}
    errs = "; ".join(own.get("errors") or [])[:300]
    return {**rec, "status": "error", "detail": f"no file extracted from the Nuitka payload: {errs or 'unreadable payload'}"}


def _unpack_evb(path: Path, out: Path) -> dict[str, Any]:
    """DocuTraceX's own reader (evb_read) extracts the virtual files (current and legacy layouts) and restores the packed
    program without its .enigma sections."""
    import time as _time

    from . import evb_read
    t0 = _time.perf_counter()
    out.mkdir(parents=True, exist_ok=True)
    try:
        own = evb_read.extract(path.read_bytes(), out, restored_name=path.name)
    except Exception as exc:  # noqa: BLE001  (never let the reader break the unpack)
        log.warning("own EVB reader failed on %s: %s", path.name, exc)
        own = {"files": [], "errors": [f"own EVB reader failed: {exc}"[:300]], "written": []}
    rec: dict[str, Any] = {"tool": "DocuTraceX EVB reader", "own": evb_read.summary(own),
                           "duration_s": round(_time.perf_counter() - t0, 3)}
    detail = (f"{len(own['written'])} virtual file(s) extracted by the own reader"
              if own.get("written") else "")
    if own.get("restored"):
        detail = (detail + "; " if detail else "") + f"packed program restored ({own['restored']['name']})"
    if any(p.is_file() for p in out.rglob("*")):
        return {**rec, "status": "ok", "detail": detail or "Enigma Virtual Box files extracted"}
    errs = "; ".join(own.get("errors") or [])[:300]
    return {**rec, "status": "error", "detail": f"no virtual file extracted: {errs or 'unreadable package'}"}


_AHK_RES = (">AUTOHOTKEY SCRIPT<", ">AHK WITH ICON<")
_JB01 = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d") + b"JB01"


def ahk_script(blob: bytes) -> tuple[str, bytes] | None:
    """(resource name, script bytes) of an Ahk2Exe-compiled EXE: plain text in an RCDATA
    resource (UTF-8, with or without BOM). None when there is none."""
    try:
        import pefile
        pe = pefile.PE(data=blob, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:  # noqa: BLE001
        return None
    for t in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", []) or []:
        if t.id != 10:                                   # RT_RCDATA
            continue
        for n in t.directory.entries:
            name = str(n.name) if n.name is not None else ""
            if name.upper() not in _AHK_RES:
                continue
            for lang in n.directory.entries:
                d = lang.data.struct
                return name, pe.get_data(d.OffsetToData, d.Size)
    return None


def _unpack_ahk(path: Path, out: Path) -> dict[str, Any]:
    """The script of an AutoHotkey EXE: the RCDATA resource as is (Ahk2Exe 1.1+ / v2), or the
    JB01 blob of AutoHotkey 1.0 through AutoIt-Ripper (which decrypts that format too)."""
    rec = {"tool": "resource", "duration_s": 0}
    try:
        blob = path.read_bytes()
    except OSError as exc:
        return {**rec, "status": "error", "detail": str(exc)}
    got = ahk_script(blob)
    if got:
        name, raw = got
        out.mkdir(parents=True, exist_ok=True)
        (out / "script.ahk").write_bytes(raw)
        return {**rec, "status": "ok", "detail": f"AutoHotkey script recovered from the {name} resource"}
    if _JB01 in blob:
        r = _unpack_autoit(path, out)
        if r.get("status") == "ok":
            for p in out.iterdir():                      # AutoIt-Ripper names it after the resource subtype
                if p.is_file() and p.suffix.lower() not in (".ahk", ".au3"):
                    p.rename(p.with_suffix(".ahk"))
        return r
    return {**rec, "status": "error", "detail": "no AutoHotkey script resource found"}


def _unpack_enigma(path: Path, out: Path) -> dict[str, Any]:
    """Enigma Protector (x64): the loader is emulated in speakeasy until the program's first instruction and the image
    is written back as a PE (vendor/run_enigma_unpack.py), always in a child process of the portable interpreter
    (the one with speakeasy)."""
    if not _has_module("speakeasy"):
        return {"tool": "speakeasy", "status": "not_provisioned",
                "detail": "emulating the Enigma Protector loader needs speakeasy in the portable Python"}
    out.mkdir(parents=True, exist_ok=True)
    runner = Path(__file__).resolve().parent.parent / "vendor" / "run_enigma_unpack.py"
    dst = out / f"{path.stem}.unpacked.exe"
    r = _run([str(_portable()), "-I", str(runner), str(path), str(dst)], UNPACK_TIMEOUT)
    rec = {"tool": "speakeasy", "duration_s": r["duration_s"]}
    try:
        info = json.loads((r.get("out") or "").strip().splitlines()[-1])
    except (ValueError, IndexError):
        info = {}
    if info.get("status") == "ok" and dst.exists():
        return {**rec, "status": "ok", "emulated": info,
                "detail": f"loader emulated in {info.get('seconds')}s: program image written with its entry point at "
                          f"{info.get('oep'):#x} and {info.get('imports')} import(s) rebuilt"}
    if r.get("timed_out"):
        return {**rec, "status": "timeout", "detail": f"emulation timed out after {UNPACK_TIMEOUT}s"}
    return {**rec, "status": "error", "detail": info.get("detail") or "the emulation produced no result"}


def _unpack_own(path: Path, sub: Path, family: str) -> dict[str, Any]:
    """FSG, MPRESS, ASPack, MEW, PECompact, RLPack, NSPack, PEtite, Packman, WinUpack, BeRoEXEPacker, JDPack, Yoda's Crypter, EXE32Pack, Eronana Packer and eXPressor,
    with the reader of each in parsers/."""
    import pefile

    from . import aspack, bero, eronana, exe32pack, expressor, fsg, jdpack, mew, mpress, nspack, packman, pecompact, petite, rlpack, winupack, yoda
    reader = {"fsg": fsg, "mpress": mpress, "aspack": aspack, "mew": mew, "pecompact": pecompact, "rlpack": rlpack, "nspack": nspack, "petite": petite,
              "packman": packman, "winupack": winupack, "bero": bero, "jdpack": jdpack, "yoda": yoda, "exe32pack": exe32pack, "eronana": eronana,
              "expressor": expressor}[family]
    t0 = time.perf_counter()
    res: dict[str, Any] = {"tool": f"DocuTraceX {FAMILIES[family]} reader"}
    blob = path.read_bytes()
    try:
        pe = pefile.PE(data=blob, fast_load=True)
        got = reader.unpack(blob, pe)
    except (fsg.Unreadable, pefile.PEFormatError, struct.error) as exc:
        return {**res, "status": "error", "detail": f"its reader could not open it: {exc}", "duration_s": round(time.perf_counter() - t0, 3)}
    # what was after the program (the files of an installer, a script…) goes with it; its signature, no longer good, does not
    # (told by its own header, as the packer may take it out of the directory: length · 0200h · 2, PKCS #7)
    end, dirs = _overlay_offset(pe), pe.OPTIONAL_HEADER.DATA_DIRECTORY
    rest = blob[end:] if end else b""
    for at in {0, (dirs[4].VirtualAddress if len(dirs) > 4 else 0) - (end or 0)}:
        if 0 <= at <= len(rest) - 8 and rest[at + 4:at + 8] == b"\0\2\2\0" and 8 < (size := int.from_bytes(rest[at:at + 4], "little")) <= len(rest) - at:
            rest = rest[:at] + rest[at + size:]
            break
    if len(rest.strip(b"\0")) < 16:
        rest = b""
    sub.mkdir(parents=True, exist_ok=True)
    (sub / (path.stem + ".unpacked" + (path.suffix or ".exe"))).write_bytes(got["data"] + rest)
    after = f", and the {len(rest):,} bytes after it" if rest else ""
    unnamed = f" ({n} of unknown name)" if (n := got.get("unnamed")) else ""
    return {**res, "status": "ok", "duration_s": round(time.perf_counter() - t0, 3),
            "detail": f"{got['version']}: {got['size']:,} bytes unpacked, {len(got['imports'])}{unnamed} import(s) put back, original entry point {got['entry']:#x}{after}"}


_UNPACKERS = {
    "upx": _unpack_upx,
    "fsg": lambda p, o: _unpack_own(p, o, "fsg"),
    "mpress": lambda p, o: _unpack_own(p, o, "mpress"),
    "aspack": lambda p, o: _unpack_own(p, o, "aspack"),
    "mew": lambda p, o: _unpack_own(p, o, "mew"),
    "pecompact": lambda p, o: _unpack_own(p, o, "pecompact"),
    "rlpack": lambda p, o: _unpack_own(p, o, "rlpack"),
    "nspack": lambda p, o: _unpack_own(p, o, "nspack"),
    "petite": lambda p, o: _unpack_own(p, o, "petite"),
    "packman": lambda p, o: _unpack_own(p, o, "packman"),
    "winupack": lambda p, o: _unpack_own(p, o, "winupack"),
    "bero": lambda p, o: _unpack_own(p, o, "bero"),
    "jdpack": lambda p, o: _unpack_own(p, o, "jdpack"),
    "yoda": lambda p, o: _unpack_own(p, o, "yoda"),
    "exe32pack": lambda p, o: _unpack_own(p, o, "exe32pack"),
    "eronana": lambda p, o: _unpack_own(p, o, "eronana"),
    "expressor": lambda p, o: _unpack_own(p, o, "expressor"),
    "nuitka": _unpack_nuitka,
    "evb": _unpack_evb,
    "autoit": _unpack_autoit,
    "ahk": _unpack_ahk,
    "inno": _unpack_inno,
    "nsis": lambda p, o: _unpack_7z(p, o, "NSIS installer"),
    "sfx7z": lambda p, o: _unpack_7z(p, o, "7-Zip SFX"),
    "sfxrar": lambda p, o: _unpack_7z(p, o, "RAR SFX"),
    "sfxzip": lambda p, o: _unpack_7z(p, o, "ZIP SFX"),
}

# AutoHotkey commands / functions worth flagging in a recovered script.
_AHK_RISKY = ("Run", "RunWait", "DllCall", "URLDownloadToFile", "ComObjCreate", "RegWrite", "FileInstall",
              "Download", "WinHttp", "FileAppend", "Send", "ClipboardAll", "#NoTrayIcon")

# AutoIt functions worth flagging in a recovered script.
_AU3_RISKY = ("Run", "RunWait", "ShellExecute", "ShellExecuteWait", "InetGet", "InetRead",
              "DllCall", "DllStructCreate", "RegWrite", "FileInstall", "BinaryToString",
              "_WinAPI_", "ProcessClose", "TCPConnect", "HttpSetProxy", "Execute")


# ------------------------------------------------------------------------- driver

def _emulate_enigma(path: Path, pe: Any, out_dir: Path, rec: dict[str, Any]) -> None:
    """Enigma Protector has no static unpacker; its 64-bit loader can be run in an emulator. The result joins the
    record as an unpacked file (analysed as a nested child); a failure only adds a note: the file stays no_static."""
    if pe is None or getattr(pe.OPTIONAL_HEADER, "Magic", 0) != 0x20B:
        return
    res = _unpack_enigma(path, out_dir / "enigma")
    res["family"] = "enigma"
    rec["attempts"] = [res]
    if res.get("status") != "ok":
        if res.get("status") != "not_provisioned":
            rec["detail"] += f" · emulating the loader failed: {res.get('detail', '')}"
        return
    sub = out_dir / "enigma"
    files = _list_files(sub)
    rec.update(status="unpacked", family="enigma", tool="speakeasy", emulated=res["emulated"],
               detail=f"Enigma Protector: {res['detail']}", duration_s=res.get("duration_s"),
               detected=[{"family": "enigma", "label": "Enigma Protector", "by": "layout",
                          "evidence": "unnamed RWX sections + the protector's taggant"}])
    rec["files"] = [{"name": p.relative_to(sub).as_posix(), "size": p.stat().st_size} for p in files[:_MAX_LISTED]]
    rec["files_total"] = len(files)
    rec["_files"] = [(str(p), p.name) for p in files]
    rec["findings"] = [f for f in rec["findings"] if f["rule"] != "pe_protector"]
    _add_findings(rec)


def _open_ent8(path: Path, blob: bytes, pe: Any, out_dir: Path, rec: dict[str, Any], found: dict[str, Any]) -> None:
    """ent8, opened by reading (parsers/ent8.py): the program with its code, strings and imports in clear joins the
    record as an unpacked file, analysed in Nested. When it cannot be opened the file stays no_static, with the reason."""
    from . import ent8 as e8
    t0 = time.perf_counter()
    res: dict[str, Any] = {"tool": "DocuTraceX ent8 reader", "family": "ent8"}
    rec["attempts"] = [res]
    try:
        got = e8.unpack(blob, pe)
    except Exception as exc:  # noqa: BLE001  (never let the reader break the analysis)
        if not isinstance(exc, e8.Unreadable):
            log.warning("ent8 reader failed on %s: %s", path.name, exc)
        res.update(status="error", detail=str(exc)[:300], duration_s=round(time.perf_counter() - t0, 3))
        why = f" · its reader could not open it: {res['detail']}"
        rec["detail"] += why
        next(x for x in rec["findings"] if x["rule"] == "pe_protector")["detail"] += why
        return
    sub = out_dir / "ent8"
    sub.mkdir(parents=True, exist_ok=True)
    name = path.stem + ".unpacked" + (path.suffix or ".exe")
    (sub / name).write_bytes(got["data"])
    texts = [t for _, t in got["strings"]]
    bits = [f"{len(texts)} string(s) decrypted", f"{len(got['imports'])} hidden import(s) named", f"{got['functions']} rewritten function(s) found"]
    if got["hidden"] > len(got["imports"]):
        bits.append(f"{got['hidden'] - len(got['imports'])} import(s) without a name")
    if got["missing"]:
        bits.append(f"{got['missing']} table row(s) left closed")
    detail = f"code decrypted, {', '.join(bits)}"
    res.update(status="ok", detail=detail, duration_s=round(time.perf_counter() - t0, 3))

    def shown(b: bytes) -> str:
        wide = len(b) > 3 and not any(b[1::2])
        return b.decode("utf-16-le" if wide else "latin-1", "replace").rstrip("\0")
    rec["ent8"] = {"strings": [shown(t)[:300] for t in texts[:500]], "strings_total": len(texts), "imports": got["imports"],
                   "functions": got["functions"], "entry": got["entry"], "bits": got["bits"]}
    rec.update(status="unpacked", family="ent8", tool=res["tool"], detail=f"{found['label']}: {detail}", duration_s=res["duration_s"],
               detected=[{"family": "ent8", "label": found["label"], "by": found["by"], "evidence": found["evidence"]}], no_static=[])
    rec["files"] = [{"name": name, "size": len(got["data"])}]
    rec["files_total"], rec["_files"] = 1, [(str(sub / name), name)]
    f = next(x for x in rec["findings"] if x["rule"] == "pe_protector")
    f["detail"] = ("protected with ent8, which encrypts the whole program, its strings and its sensitive imports: opened without running "
                   f"it ({detail}); the functions it runs in its own virtual machine stay closed, and are seen in Dynamic. The result is "
                   "to be read, it does not run, and still has ent8's loader: anti-debugging tricks found in it can be the protector's · T1027.002")
    if got["imports"]:
        f["evidence"] += "\nhidden imports: " + ", ".join(x["name"] for x in got["imports"][:60])
    _add_findings(rec)


def process(path: Path, blob: bytes, pe: Any | None, out_dir: Path | None,
            use_die: bool = True) -> dict[str, Any]:
    """Detect the packer/installer of a PE and, with ``out_dir``, unpack it.

    Returns a JSON-able record:
      detected      [{family, label, by, evidence}]   (unpackable families)
      die           DIE status + raw detections (when run)
      no_static     labels of protectors with no static unpacker
      status        none | unpacked | compiled (Nuitka without payload) | failed | not_provisioned | no_static | detected | obfuscated (.NET)
      tool, detail, duration_s, files [{name, size}], scripts [{file, text}]
      _files        [(abs_path, display_name)]  — popped by the caller
      findings      [...] (pe-style dicts, tool "unpack")
    """
    rec: dict[str, Any] = {"detected": heuristics(blob, pe), "no_static": no_static_hits(pe, blob),
                           "status": "none", "files": [], "scripts": [], "findings": []}
    prot = code_protection(pe)
    if not prot and pe is not None:
        # no protector by its sections: compiler-level obfuscation by the shape of the code itself
        from . import codeobf
        for t in codeobf.scan(blob)["techniques"]:
            prot.append({"label": t["label"], "kind": "virtualiser" if t["id"] == "interpreter" else "obfuscator",
                         "section": "", "evidence": t["detail"], "functions": t["functions"], "whole": False,
                         "technique": t["id"], "entries": t.get("entries", [])})
    if prot:
        rec["code_protection"] = prot
        for x in prot:
            what = ("its code is a virtual machine's bytecode: the protected functions cannot be read or "
                    "decompiled statically; what they do is seen in Dynamic") if x["kind"] == "virtualiser" else (
                    "its code is rewritten (moved, mutated or flattened): readable to a disassembler but hard "
                    "to follow; strings and imports are usually intact")
            fn = (" — the whole program, entry point and C runtime included" if x.get("whole") else
                  f" — {'at least ' if x.get('lower_bound') else ''}{x['functions']} function(s) inside it"
                  if x.get("functions") else "")
            if x.get("version"):
                fn += f", VM code of the {x['version']}.x generation"
            if x.get("imports"):
                fn += f", {x['imports']['slots']} import(s) redirected into the VM section"
            if x.get("entries") and not x.get("whole"):
                fn += " (at " + ", ".join(f"{a:#x}" for a in x["entries"][:5]) + (", …" if len(x["entries"]) > 5 else "") + ")"
            rec["findings"].append({
                "tool": "unpack", "rule": "pe_code_virtualised" if x["kind"] == "virtualiser" else "pe_code_obfuscated",
                "severity": "medium",
                "detail": f"{x['label']}{fn}: {what} · T1027.002",
                "location": "unpack", "evidence": x["evidence"]})
    if use_die:
        die = run_die(path)
        rec["die"] = die
        if die.get("status") == "ok":
            fams, other = die_families(die)
            for h in fams:
                if not any(x["family"] == h["family"] for x in rec["detected"]):
                    rec["detected"].append(h)
                else:   # keep DIE's richer label (with version)
                    for x in rec["detected"]:
                        if x["family"] == h["family"]:
                            x["label"] = h["label"] or x["label"]
                            x["by"] = x["by"] + "+die"
            for o in other:
                # the same protector named twice ("Enigma 5.X" by DIE, "Enigma Protector" here; "BeRo(1.00)", "BeRoEXEPacker"): once
                short = re.split(r"[\s(\[]", o.lower())[0]
                if not any(o.lower().startswith(f.lower().split()[0]) or len(short) >= 4 and f.lower().startswith(short) for f in
                           [x["label"] for x in rec["detected"]] + rec["no_static"]
                           + [x["label"] for x in rec.get("code_protection") or []]):
                    rec["no_static"].append(o)
    # Order by unpacking priority (outer layer first).
    order = list(FAMILIES)
    rec["detected"].sort(key=lambda h: order.index(h["family"]) if h["family"] in order else 99)
    # an installer can carry a compiled AutoIt script as it is (not compressed): it is one of its files, so the installer goes first
    if any(h["family"] in ("inno", "nsis", "evb", "nuitka", "pyinstaller") for h in rec["detected"]):
        rec["detected"].sort(key=lambda h: h["family"] == "autoit")
    labels = ", ".join(h["label"] for h in rec["detected"])

    if not rec["detected"]:
        if rec["no_static"] and _is_dotnet(pe):
            # a .NET obfuscator (ConfuserEx, .NET Reactor…) renames and encrypts inside the
            # assembly: there is no stub hiding it, the metadata and CIL are all there
            rec["status"] = "obfuscated"
            rec["detail"] = (f".NET assembly obfuscated with {', '.join(rec['no_static'])} — the assembly is intact "
                             f"(see the .NET tab); FLOSS / capa still run")
            return rec
        if rec["no_static"]:
            rec["status"] = "no_static"
            rec["detail"] = (f"packed/protected with {', '.join(rec['no_static'])} — "
                             "DocuTraceX has no static unpacker for it")
            e8 = ent8(pe)
            e8 = e8 if e8 and not e8.get("clear") else None
            how = ("; the code of the whole program and most of its strings are encrypted, and part of its functions run in "
                   "ent8's virtual machine: what it does is seen in Dynamic") if e8 else ""
            rec["findings"].append({
                "tool": "unpack", "rule": "pe_protector", "severity": "high" if e8 else "medium",
                "detail": rec["detail"] + how + " (FLOSS/capa skipped: they would only see the stub)"
                          " · T1027.002",
                "location": "unpack", "evidence": e8["evidence"] if e8 else ", ".join(rec["no_static"])})
            if e8 and out_dir is not None:
                _open_ent8(path, blob, pe, out_dir, rec, e8)
            elif out_dir is not None and "Enigma Protector" in rec["no_static"]:
                _emulate_enigma(path, pe, out_dir, rec)
        return rec
    rec["status"] = "detected"
    rec["detail"] = f"detected: {labels}"
    if out_dir is None:
        return rec

    attempts: list[dict[str, Any]] = []
    for h in rec["detected"]:
        fn = _UNPACKERS.get(h["family"])
        if fn is None:
            continue
        sub = out_dir / h["family"]
        try:
            res = fn(path, sub)
        except Exception as exc:  # noqa: BLE001
            log.warning("unpack %s failed on %s: %s", h["family"], path.name, exc)
            res = {"status": "error", "tool": h["family"], "detail": str(exc)}
        res["family"] = h["family"]
        if res.get("own"):                       # the own reader's view (Inno Setup, EVB), whatever the tools did
            key = "inno" if h["family"] == "inno" else h["family"]
            rec[key] = res.pop("own")
            if res.get("compare"):
                rec[f"{key}_compare"] = res.pop("compare")
        attempts.append(res)
        if res.get("status") == "ok":
            files = _list_files(sub)
            rec.update(status="unpacked", family=h["family"], tool=res.get("tool"),
                       detail=f"{h['label']}: {res.get('detail', '')}",
                       duration_s=res.get("duration_s"))
            rec["files"] = [{"name": p.relative_to(sub).as_posix(), "size": p.stat().st_size}
                            for p in files[:_MAX_LISTED]]
            rec["files_total"] = len(files)
            rec["_files"] = [(str(p), p.name) for p in files]
            for p in files:
                if p.suffix.lower() in _SCRIPT_EXT and len(rec["scripts"]) < 10:
                    try:
                        txt = p.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        continue
                    rec["scripts"].append({"file": p.relative_to(sub).as_posix(),
                                           "lines": txt.count("\n") + 1,
                                           "text": txt[:_MAX_SCRIPT],
                                           "truncated": len(txt) > _MAX_SCRIPT})
            break
        log.warning("unpack %s on %s: %s — %s", h["family"], path.name,
                    res.get("status"), res.get("detail"))
    rec["attempts"] = [{k: v for k, v in a.items()} for a in attempts]
    if any(h["family"] == "sfx7z" for h in rec["detected"]):
        rec["runs"] = sfx_commands(blob, _overlay_offset(pe) or 0)
    if rec["status"] != "unpacked" and attempts:
        st = {a.get("status") for a in attempts}
        rec["status"] = ("not_provisioned" if st == {"not_provisioned"} else
                         "compiled" if st == {"compiled"} else "failed")
        rec["detail"] = f"{labels}: " + " | ".join(a.get("detail", "") for a in attempts)
    _add_findings(rec)
    return rec


def _add_findings(rec: dict[str, Any]) -> None:
    f = rec["findings"]
    labels = ", ".join(h["label"] for h in rec["detected"])

    def add(rule: str, sev: str, detail: str, ev: str = "", attack: str = "") -> None:
        f.append({"tool": "unpack", "rule": rule, "severity": sev,
                  "detail": detail + (f" · {attack}" if attack else ""),
                  "location": "unpack", "evidence": ev[:2000]})

    if rec.get("runs"):
        add("sfx_runs", "low", "self-extracting file: once extracted it runs " + "; ".join(rec["runs"])[:300], "\n".join(rec["runs"]), "T1204.002")
    installer_only = all(h["family"] in INSTALLERS for h in rec["detected"])
    if rec["status"] == "unpacked":
        n = rec.get("files_total", len(rec["files"]))
        add("pe_unpacked", "info" if installer_only else "medium",
            f"{labels}: unpacked {'by emulation' if rec.get('emulated') else 'statically'} with {rec.get('tool')} → {n} file(s) "
            f"(analysed in the Nested tab)", ", ".join(x["name"] for x in rec["files"][:20]),
            "" if installer_only else "T1027.002")
        for s in rec["scripts"]:
            if s["file"].lower().endswith(".au3"):
                hits = sorted({fn for fn in _AU3_RISKY if fn.lower() in s["text"].lower()})
                add("autoit_script", "medium" if hits else "low",
                    f"AutoIt script recovered ({s['lines']} lines)"
                    + (f"; uses {', '.join(hits[:10])}" if hits else ""),
                    s["text"][:1500], "T1059.010")
            elif s["file"].lower().endswith(".ahk"):
                hits = sorted({fn for fn in _AHK_RISKY if fn.lower() in s["text"].lower()})
                add("ahk_script", "medium" if hits else "low",
                    f"AutoHotkey script recovered from the compiled EXE ({s['lines']} lines)"
                    + (f"; uses {', '.join(hits[:10])}" if hits else "") + " — analysed in Nested",
                    s["text"][:1500], "T1059")
    elif rec["status"] == "compiled":
        add("pe_compiled_python", "info", f"{labels}: {rec.get('detail', '')}")
    elif rec["status"] in ("failed", "not_provisioned"):
        add("pe_unpack_failed", "low" if installer_only else "medium",
            f"{labels}: could not unpack statically — {rec.get('detail', '')}", "",
            "" if installer_only else "T1027.002")
