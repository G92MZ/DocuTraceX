"""What a Windows program can do by the functions it imports, how it is built, what it is called and the commands it carries.

- **Imports** say what a program *can* do, not that it does: nearly every program opens sockets, starts others and writes the
  registry. One by one they are *low*; a finding goes up when the functions that a technique needs are together (open a process,
  write its memory **and** start it there). Names are compared without the A / W of their two versions, and the functions imported
  by number (``ws2_32``, ``oleaut32``) or on demand (delay-loaded) count too.
- **Structure**: sections that only exist in memory, names that no compiler gives, an import table left with next to nothing,
  encrypted resources.
- **Name**: ``factura.pdf.exe``, letters that turn the text around, an extension pushed out of sight with spaces.
- **Commands**: the text inside the program that is a command line (``vssadmin delete shadows``, ``schtasks /create``…), with the
  same rules as scripts (:mod:`command_rules`)."""

from __future__ import annotations

import math
import re
from collections.abc import Callable
from typing import Any

Finding = dict[str, Any]

# (rule, severity, ATT&CK, label, [groups]): one name of every group has to be imported
_IMPORTS: list[tuple[str, str, str, str, list[tuple[str, ...]]]] = [
    ("pe_inject_imports", "high", "T1055", "can write into another process and run there (injection / hollowing)",
     [("openprocess", "createprocess", "ntopenprocess", "zwopenprocess", "ntcreateuserprocess", "createprocessinternal"),
      ("writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory", "ntmapviewofsection", "zwmapviewofsection", "mapviewoffile2"),
      ("createremotethread", "createremotethreadex", "ntcreatethreadex", "zwcreatethreadex", "rtlcreateuserthread", "queueuserapc", "ntqueueapcthread",
       "setthreadcontext", "wow64setthreadcontext", "ntsetcontextthread", "ntresumethread", "zwresumethread")]),
    ("pe_download_run", "high", "T1105", "downloads a file and runs programs",
     [("urldownloadtofile", "urldownloadtocachefile"), ("shellexecute", "shellexecuteex", "winexec", "createprocess", "system")]),
    ("pe_cred_imports", "high", "T1003", "reads the secrets Windows keeps (LSA, SAM, the vault)",
     [("lsaretrieveprivatedata", "samiconnect", "samconnect", "samenumerateusersindomain", "vaultenumerateitems", "vaultgetitem",
       "lsaenumeratelogonsessions", "credbackupcredentials")]),
    ("pe_driver_load", "high", "T1543.003", "loads kernel drivers directly",
     [("ntloaddriver", "zwloaddriver")]),
    ("pe_crash_system", "high", "T1529", "can bring the system down on purpose",
     [("ntraiseharderror", "zwraiseharderror", "rtlsetprocessiscritical", "ntsetinformationprocess"),
      ("rtladjustprivilege", "ntraiseharderror", "zwraiseharderror", "rtlsetprocessiscritical")]),
    ("pe_dpapi_imports", "medium", "T1555", "decrypts data protected for the user (how browsers keep passwords)",
     [("cryptunprotectdata", "credenumerate", "ncryptunprotectsecret")]),
    ("pe_dump_imports", "medium", "T1003.001", "can dump the memory of other processes",
     [("minidumpwritedump",), ("openprocess", "ntopenprocess"), ("createtoolhelp32snapshot", "enumprocesses", "ntquerysysteminformation")]),
    ("pe_token_imports", "medium", "T1134", "takes the identity of other users or processes (tokens)",
     [("openprocesstoken", "openthreadtoken", "logonuser"),
      ("impersonateloggedonuser", "createprocesswithtoken", "createprocessasuser", "setthreadtoken", "createprocesswithlogon")]),
    ("pe_service_imports", "medium", "T1543.003", "creates services", [("createservice",), ("openscmanager",)]),
    ("pe_antidebug_imports", "medium", "T1622", "looks for a debugger",
     [("checkremotedebuggerpresent", "ntqueryinformationprocess", "zwqueryinformationprocess", "ntsetinformationthread",
       "zwsetinformationthread", "debugactiveprocess")]),
    ("pe_encrypt_files_imports", "medium", "T1486", "walks every drive, encrypts and renames or deletes",
     [("cryptencrypt", "bcryptencrypt", "cryptgenkey", "cryptimportkey", "cryptgenrandom", "bcryptgenrandom", "systemfunction036"),
      ("findfirstfile", "findfirstfileex"), ("movefile", "movefileex", "deletefile"), ("getlogicaldrives", "getlogicaldrivestrings"),
      ("wnetenumresource", "netshareenum", "getdrivetype")]),
    ("pe_spy_imports", "medium", "T1056.001", "records the keyboard and the window in use",
     [("getasynckeystate", "setwindowshookex", "getkeyboardstate", "registerrawinputdevices"), ("getforegroundwindow",),
      ("getwindowtext", "getwindowthreadprocessid"), ("mapvirtualkey", "mapvirtualkeyex", "tounicode", "tounicodeex", "getkeynametext"),
      ("send", "internetopen", "winhttpopen", "httpsendrequest", "writefile")]),
    # context
    ("pe_net_imports", "low", "T1071", "network functions",
     [("internetopen", "internetreadfile", "internetconnect", "winhttpopen", "winhttpsendrequest", "httpsendrequest", "wsastartup", "connect",
       "getaddrinfo", "urldownloadtofile", "dnsquery", "wsaconnect")]),
    ("pe_exec_imports", "low", "T1106", "starts programs or commands",
     [("winexec", "createprocess", "shellexecute", "shellexecuteex", "ntcreateprocess", "ntcreateuserprocess", "system", "_wsystem", "_popen", "_wpopen")]),
    ("pe_memory_imports", "low", "T1106", "asks for memory where code can run",
     [("virtualalloc", "virtualallocex", "virtualprotect", "virtualprotectex", "ntallocatevirtualmemory", "zwallocatevirtualmemory",
       "ntprotectvirtualmemory", "rtlcreateheap")]),
    ("pe_dynamic_resolve", "low", "T1106", "finds functions at run time",
     [("loadlibrary", "loadlibraryex", "ldrloaddll", "ldrgetprocedureaddress"), ("getprocaddress", "ldrgetprocedureaddress")]),
    ("pe_crypto_imports", "low", "T1027", "encryption functions",
     [("cryptencrypt", "cryptdecrypt", "cryptacquirecontext", "bcryptencrypt", "bcryptdecrypt", "cryptgenkey", "cryptderivekey")]),
    ("pe_persist_imports", "low", "T1112", "writes the registry",
     [("regsetvalue", "regsetvalueex", "regcreatekey", "regcreatekeyex", "regsetkeyvalue", "ntsetvaluekey")]),
    ("pe_screen_imports", "low", "T1113", "can copy the screen",
     [("bitblt", "stretchblt", "printwindow"), ("getdc", "getwindowdc", "createdc"), ("createcompatiblebitmap", "createdibsection")]),
    ("pe_process_imports", "low", "T1057", "lists the running processes",
     [("createtoolhelp32snapshot", "enumprocesses", "wtsenumerateprocesses", "ntquerysysteminformation")]),
]
# a window toolkit or a runtime imports hundreds of functions: having those of a spy says nothing there
_CROWD = 260
_CROWD_RULES = {"pe_spy_imports", "pe_encrypt_files_imports", "pe_token_imports"}


def import_names(pe: Any) -> set[str]:
    """The imported functions, in lower case and without the A / W of their two versions; the delay-loaded ones and the ones
    imported by number (when the library is known) too."""
    out: set[str] = set()
    for entry in [*(getattr(pe, "DIRECTORY_ENTRY_IMPORT", None) or []), *(getattr(pe, "DIRECTORY_ENTRY_DELAY_IMPORT", None) or [])]:
        for imp in entry.imports:
            name = imp.name
            if not name and imp.ordinal is not None:
                try:
                    from pefile import ordlookup
                    name = ordlookup.ordLookup((entry.dll or b"").lower(), imp.ordinal, make_name=False)
                except Exception:  # noqa: BLE001
                    name = None
            if not name:
                continue
            text = name.decode("latin-1", "replace")
            out.add(text.lower())
            if len(text) > 4 and text[-1] in "AW" and (text[-2].islower() or text[-2].isdigit()):
                out.add(text[:-1].lower())
    return out


def by_imports(names: set[str]) -> list[tuple[str, str, str, str, list[str]]]:
    """(rule, severity, ATT&CK, label, functions) of what the imports allow."""
    out = []
    for rule, severity, attack, label, groups in _IMPORTS:
        hit = [sorted(set(g) & names) for g in groups]
        if all(hit) and not (rule in _CROWD_RULES and len(names) > _CROWD):
            out.append((rule, severity, attack, label, list(dict.fromkeys(x for h in hit for x in h))))
    return out


# --- structure ------------------------------------------------------------------------------------------------------------
_PACKERS = {"upx": "UPX", ".aspack": "ASPack", ".adata": "ASPack", "aspack": "ASPack", "petite": "Petite", ".petite": "Petite", ".packman": "Packman", ".upack": "WinUpack", ".jdpack": "JDPack", "yc": "Yoda's Crypter", ".ex_cod": "eXPressor", "packerby": "BeRoEXEPacker", "bero^fr ": "BeRoEXEPacker", "bero^fr": "BeRoEXEPacker",
            "nsp0": "NsPack", "nsp1": "NsPack", ".nsp": "NsPack", "nspack": "NsPack", "mpress": "MPRESS", ".mpress": "MPRESS",
            ".themida": "Themida", "themida": "Themida", ".winlice": "WinLicense", ".vmp": "VMProtect", "vmp": "VMProtect",
            ".enigma": "Enigma Protector", ".pebundle": "PEBundle", "pebundle": "PEBundle", "pec1": "PECompact", "pec2": "PECompact",
            "pecompact": "PECompact", ".mew": "MEW", "mew": "MEW", ".fsg": "FSG", "fsg!": "FSG", "molebox": "MoleBox", ".packed": "RLPack",
            ".rlpack": "RLPack", ".yp": "Y0da Protector", ".y0da": "Y0da Protector", ".perplex": "Perplex", ".svkp": "SVKP",
            ".wwpack": "WWPack", "wwp32": "WWPack", ".neolit": "NeoLite", ".boom": "The Boomerang", ".ccg": "CCG", "kkrunchy": "kkrunchy",
            ".sforce": "StarForce", ".spack": "Simple Pack", ".taz": "PESpin", ".tsuarch": "TSULoader", ".charmve": "PIN tool",
            ".obsidium": "Obsidium", ".arch": "Alienyze", ".alien": "Alienyze", ".dyamar": "DYAMAR", ".netshrink": ".netshrink",
            ".ent8": "ent8"}


def packer_of(section: str) -> str | None:
    """The packer that names its sections like this. The whole name counts (or its start plus a number): ``.mewstuff`` is nobody's."""
    low = section.lower()
    for sig, name in _PACKERS.items():
        if low == sig or (low.startswith(sig) and low[len(sig):].isdigit()):
            return name
    return None


def structure(pe: Any, names: set[str], size: int, *, dotnet: bool, signed: bool) -> list[tuple[str, str, str, str, str]]:
    """(rule, severity, ATT&CK, detail, evidence) of how the program is built."""
    out: list[tuple[str, str, str, str, str]] = []
    secs = [(s.Name.rstrip(b"\0").decode("latin-1", "replace"), s) for s in pe.sections]
    hollow = [n for n, s in secs if s.SizeOfRawData == 0 and s.Misc_VirtualSize >= 0x1000 and s.Characteristics & 0x20000000]
    if hollow:
        out.append(("pe_memory_only_code", "medium", "T1027.002",
                    f"section '{hollow[0] or '(no name)'}' is executable and empty in the file: its code is unpacked there when it runs", ", ".join(hollow)))
    odd = [n for n, _s in secs if n and not re.fullmatch(r"[\w.$@!?/+\-~]{1,8}", n)]
    same = sorted({n for n, _s in secs if n and [x for x, _y in secs].count(n) > 1})
    if odd or len(same) > 1 or sum(not n for n, _s in secs) > 1:
        out.append(("pe_odd_sections", "medium", "T1027",
                    "section names that no compiler gives (unreadable, blank or repeated): a packer or a protector changed them",
                    ", ".join(repr(n) for n in (odd or same or [""]))[:200]))
    if not dotnet and not pe.FILE_HEADER.Characteristics & 0x2000 and 0 < len(names) <= 14 and size > 24 * 1024 and "getprocaddress" in names:
        out.append(("pe_few_imports", "medium", "T1027.002",
                    f"only {len(names)} imported functions, GetProcAddress among them: the real ones are found when it runs (packed or hidden)",
                    ", ".join(sorted(names))))
    junk = sum(_nonsense(s.get_data()[:8 << 20]) for _n, s in secs if not s.Characteristics & 0x20000000)
    if junk >= 64 * 1024:
        out.append(("pe_nonsense_text", "high", "T1027.001",
                    f"{junk // 1024} KB of text without words fill the program: padding that lowers its entropy and hides what it carries", ""))
    for label, raw in _big_resources(pe):
        if not signed and entropy(raw) >= 7.85 and not _compressed(raw):
            out.append(("pe_encrypted_resource", "medium", "T1027.009",
                        f"resource {label} ({len(raw) // 1024} KB) looks encrypted (entropy {entropy(raw)}): possibly a hidden payload", label))
            break
    return out


def _nonsense(data: bytes, step: int = 4096) -> int:
    """Bytes of text put together at random (``B.3 h_X q.W s_U}``): printable, of many different characters and with
    hardly two letters together. Tables of numbers, base64 and hexadecimal are none of that."""
    total = 0
    for i in range(0, len(data) - step + 1, step):
        w = data[i:i + step]
        text = re.sub(rb"[^\x20-\x7e]", b"", w)
        if len(text) < step * 0.75 or len(set(text)) < 60:       # (text of two bytes a letter is half zeros)
            continue
        words = re.findall(rb"[A-Za-z0-9]+", text)
        if len(words) >= step // 8 and sum(len(x) <= 2 for x in words) >= 0.85 * len(words) \
                and sum(x.isalpha() for x in words) >= 0.6 * len(words):
            total += step
    return total


def entropy(raw: bytes) -> float:
    from collections import Counter
    n = len(raw)
    return round(-sum(c / n * math.log2(c / n) for c in Counter(raw).values()), 2) if n else 0.0


def _compressed(raw: bytes) -> bool:
    return raw[:4] in (b"\x89PNG", b"PK\3\4", b"MSCF", b"7z\xbc\xaf", b"Rar!", b"RIFF", b"OggS", b"ID3\3", b"GIF8", b"wOF2") \
        or raw[:3] in (b"\x1f\x8b\x08", b"\xff\xd8\xff", b"BZh", b"\xfd7z") or raw[:2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01") \
        or raw[4:8] == b"ftyp" or raw[:5] == b"%PDF-"


def _big_resources(pe: Any, limit: int = 40) -> list[tuple[str, bytes]]:
    out = []
    for t in getattr(getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None), "entries", None) or []:
        if t.id in (1, 2, 3, 4, 5, 6, 9, 11, 12, 14, 16, 24):        # cursors, pictures, menus, strings, version…
            continue
        for n in getattr(t, "directory", None) and t.directory.entries or []:
            for lang in getattr(n, "directory", None) and n.directory.entries or []:
                d = getattr(lang, "data", None)
                if d is not None and 16 * 1024 <= d.struct.Size <= 32 * 1024 * 1024 and len(out) < limit:
                    try:
                        out.append((f"{t.name or t.id}/{n.name or n.id}", pe.get_data(d.struct.OffsetToData, min(d.struct.Size, 1 << 20))))
                    except Exception:  # noqa: BLE001  (a damaged entry)
                        continue
    return out


# --- identity --------------------------------------------------------------------------------------------------------------
_TURN = "\u202e\u202d\u202a\u202b\u2066\u2067\u2068"
_DOCS = r"pdf|docx?|xlsx?|pptx?|rtf|txt|csv|jpe?g|png|gif|bmp|mp[34]|avi|mov|zip|rar|html?|eml|msg|odt"
_PROGRAMS = r"exe|scr|com|pif|cpl|dll|msi|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|lnk"


def disguised_name(name: str) -> tuple[str, str] | None:
    """(what it does, ATT&CK) when the name of a program is made to look like a document."""
    turned = next((c for c in _TURN if c in name), "")
    if turned:
        return "its name has a character that turns the text around: Explorer shows another extension", "T1036.002"
    if re.search(rf"\s{{6,}}\.(?:{_PROGRAMS})$", name, re.I):
        return "its extension is pushed out of sight with spaces", "T1036.007"
    if re.search(rf"\.(?:{_DOCS})[\s_-]{{0,5}}\.(?:{_PROGRAMS})$", name, re.I):
        return "double extension: it looks like a document and is a program", "T1036.007"
    return None


_PDB = re.compile(r"(?i)(?:^|[\\/_\-. ])(stealer|keylog\w*|inject(?:or|ion)?|crypter|ransom\w*|backdoor|shellcode|payload|dropper|"
                  r"exploit|rootkit|hollow\w*|uac.?bypass|amsi.?bypass|botnet|malware|trojan|grabber|reflective\w*|(?:shellcode|pe).?loader|"
                  r"cobalt\w*|beacon|meterpreter|c2.?(?:client|agent)|rat[_-]?client)(?=$|[\\/_\-. \d])")


def pdb_words(path: str) -> str | None:
    """The word of the project path that says what the program is for."""
    m = _PDB.search(path)
    return m[1] if m else None


# --- the commands inside -----------------------------------------------------------------------------------------------------
_ASCII = re.compile(rb"[\x20-\x7e\t]{8,4000}")
_WIDE = re.compile(rb"(?:[\x20-\x7e\t]\0){8,4000}")
MAX_TEXT = 8 * 1024 * 1024


def texts(blob: bytes) -> str:
    """The readable text of a binary, one string per line (8-bit and 16-bit)."""
    parts = [m[0].decode("latin-1") for m in _ASCII.finditer(blob)]
    parts += [m[0][::2].decode("latin-1") for m in _WIDE.finditer(blob)]
    return "\n".join(parts)[:MAX_TEXT]


def commands(blob: bytes, add: Callable[[str, str, str, str], None], unix: bool = False) -> int:
    """The command lines kept in a binary, by the rules of scripts: ``add(rule, severity, detail, evidence)`` for each. How many."""
    from . import script_rules
    found: dict[str, list[dict[str, Any]]] = {}
    for h in script_rules.scan_text(texts(blob), unix=unix):
        found.setdefault(h["rule"], []).append(h)
    for rule, hs in found.items():
        add(rule, hs[0]["severity"], f"carries a command: {hs[0]['label']}", "\n".join(dict.fromkeys(h["line"][:240] for h in hs[:5])))
    return len(found)
