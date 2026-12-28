"""Names for the files of a set (an EXE run with its DLLs / data files).

A program finds its DLLs and files by name, and the names a sample arrives with are often not those: a
dropper's output saved as ``decrypted_…exe``, a hash prefix, a DLL with the wrong extension. This puts back
the names the program will ask for, from what the files themselves say:

* a DLL keeps its original name in its export directory (``libfoo.dll``), whatever it is called now;
* the main EXE lists the DLLs it imports, so a DLL it needs can be matched to its import;
* the command line names the files passed as arguments (a script for an interpreter).

It never renames a file whose name already fits (a side-loaded DLL can differ from its internal name on
purpose), and reports the imports nothing in the set provides.
"""
from __future__ import annotations

import re
import shlex

from .. import aside

_HASH_PREFIX = re.compile(r"^[0-9a-f]{8}_(.+)$", re.IGNORECASE)
_SAFE = re.compile(r"[^A-Za-z0-9._ -]+")
# Visual C++ runtimes: not part of Windows and only partly emulated, so the real one is better in the set.
RUNTIME = re.compile(r"^(msvcp|msvcr\d|vcruntime|ucrtbase|concrt|vcomp|mfc\d|atl\d)", re.IGNORECASE)
# Windows' own DLLs: speakeasy provides them (decoys or stubs).
_SYSTEM = re.compile(
    r"^(api-ms-win-.*|ext-ms-win-.*|"
    r"(kernel32|kernelbase|ntdll|user32|gdi32|gdiplus|advapi32|shell32|shlwapi|ole32|oleaut32|olepro32|comctl32|"
    r"comdlg32|ws2_32|wsock32|wininet|winhttp|urlmon|crypt32|cryptbase|bcrypt|ncrypt|secur32|sspicli|rpcrt4|"
    r"netapi32|iphlpapi|dnsapi|psapi|userenv|wtsapi32|setupapi|winmm|mpr|imm32|mscoree|msvcrt|version|"
    r"winspool|winspool\.drv|uxtheme|dwmapi|shcore|powrprof|wintrust|imagehlp|dbghelp|cabinet|msi|"
    r"oleacc|propsys|mswsock|normaliz|wldap32|samlib|activeds|taskschd|wbemuuid|fltlib|ntdsapi|"
    r"authz|credui|cfgmgr32|devobj|hid|winusb|winscard|avicap32|msacm32|msimg32|opengl32|glu32|"
    r"d3d9|d3d11|dxgi|ddraw|dsound|xinput1_3|xinput1_4|winmmbase|sxs|apphelp|clbcatq|"
    r"vssapi|resutils|esent|webio|winnsi|nsi|dhcpcsvc|rasapi32|sensapi|netutils|srvcli|wkscli|"
    r"amsi|wer|faultrep|riched20|riched32|msftedit|usp10|lpk|msctf|comsvcs|"
    r"cryptsp|rsaenh|dpapi|mscms|icm32|winsta|wevtapi|pdh|tdh|ktmw32|clusapi)\.(dll|drv))$", re.IGNORECASE)


def _pe(data: bytes):
    if data[:2] != b"MZ":
        return None
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        return pe
    except Exception:  # noqa: BLE001
        return None


def _is_dll(pe) -> bool:
    return bool(pe.FILE_HEADER.Characteristics & 0x2000)


def internal_name(data: bytes) -> str:
    """The DLL's own name, from its export directory ('' when it has none or it is not a usable file name)."""
    pe = _pe(data)
    exp = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None) if pe and _is_dll(pe) else None
    raw = getattr(exp, "name", None)
    if not raw:
        return ""
    name = raw.decode("ascii", "replace").strip()
    name = name.rsplit("\\", 1)[-1].rsplit("/", 1)[-1]
    if not re.fullmatch(r"[A-Za-z0-9._ -]{1,100}", name) or not name.lower().endswith(".dll"):
        return ""
    return name


def imports(data: bytes) -> list[str]:
    """The DLLs a PE imports (statically), as written in it."""
    pe = _pe(data)
    out = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []:
        n = (entry.dll or b"").decode("ascii", "replace").strip()
        if n and n.lower() not in (o.lower() for o in out):
            out.append(n)
    return out


def _arg_names(arguments: str) -> list[str]:
    try:
        parts = shlex.split(arguments or "", posix=False)
    except ValueError:
        parts = (arguments or "").split()
    return [p.strip('"').replace("/", "\\").rsplit("\\", 1)[-1] for p in parts if p.strip('"')]


@aside.apart(timeout=300)
def _own_names(main: bytes, others: list[bytes]) -> tuple[list[str], list[str]]:
    return imports(main), [internal_name(b) for b in others]


def fix(main: bytes, companions: list[tuple[str, bytes]], arguments: str = "") -> tuple[list[tuple[str, bytes]], list[str], list[str]]:
    """Returns (companions with the names the program needs, notes on each rename, imports nothing provides:
    neither the set nor Windows; Visual C++ runtimes included, see ``RUNTIME``)."""
    folders = [n.rpartition("/")[0] for n, _b in companions]       # a container's file keeps its sub-folder
    names = [n.rpartition("/")[2] for n, _b in companions]
    taken = {n.lower() for n in names}
    notes = []

    def rename(i: int, new: str, why: str) -> None:
        new = _SAFE.sub("_", new).strip(" .")[:100]
        if not new or new.lower() in taken:
            return
        taken.discard(names[i].lower())
        taken.add(new.lower())
        notes.append(f"{names[i]} → {new} ({why})")
        names[i] = new

    wanted, inner = _own_names(main, [b for _n, b in companions])
    # 1. a DLL that is not even called .dll: its own name
    for i, n in enumerate(names):
        if inner[i] and not n.lower().endswith(".dll"):
            rename(i, inner[i], "its internal name; it is a DLL")
    # 2. an import of the main EXE that no file has: the DLL that says it is that one, or that only carries a hash prefix
    for imp in wanted:
        if imp.lower() in taken:
            continue
        for i, n in enumerate(names):
            m = _HASH_PREFIX.match(n)
            if inner[i].lower() == imp.lower() or (m and m.group(1).lower() == imp.lower()):
                rename(i, imp, "imported by the main file")
                break
    # 3. a file named on the command line, kept with a hash prefix
    for a in _arg_names(arguments):
        if a.lower() in taken:
            continue
        for i, n in enumerate(names):
            m = _HASH_PREFIX.match(n)
            if m and m.group(1).lower() == a.lower():
                rename(i, a, "named on the command line")
                break
    missing = [imp for imp in wanted if imp.lower() not in taken and not _SYSTEM.match(imp)]
    return [(f"{folders[i]}/{names[i]}" if folders[i] else names[i], b) for i, (_n, b) in enumerate(companions)], notes, missing
