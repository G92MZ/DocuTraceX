"""VBA project builder (MS-OVBA), for realistic samples and test fixtures.

Produces the storages/streams of a VBA project from plain module source:
``PROJECT``, ``PROJECTwm``, ``VBA/_VBA_PROJECT``, ``VBA/dir`` and one compressed
stream per module — what Office writes, minus the compiled p-code (the
_VBA_PROJECT version is 0xFFFF, which tells Office to recompile from source).
olevba, mraptor, oledump and ViperMonkey read it like any real project.

    vba_project_bin(modules)          -> vbaProject.bin bytes (OOXML .docm/.xlsm/...)
    vba_storage(modules)              -> dict tree to place under Macros/ (.doc)
                                         or _VBA_PROJECT_CUR/ (.xls)

``hidden=True`` on a module omits it from the PROJECT stream, which hides it
from the VBA editor while it still runs — the EvilClippy trick. ``locked=True``
adds a DPB (password-protected project) line.

``pcode`` on a module adds compiled code (:class:`Compiled`), so a sample can carry
one thing in the source and another in the p-code (VBA stomping), as Office 2016
(32-bit) would leave it. Office of any other version compiles the source again.
"""

from __future__ import annotations

import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from cfb import build_cfb


@dataclass
class Module:
    name: str
    code: str
    document: bool = False   # document/class module (ThisDocument, ThisWorkbook...)
    hidden: bool = False     # EvilClippy: not listed in PROJECT (hidden from the VBE)
    pcode: "Compiled | None" = None


# --- compiled code (p-code) --------------------------------------------------------

class Compiled:
    """The p-code of one module, line by line: ``line(4, ("LitStr", "x"), ("St", "u"))`` is ``    u = "x"``.

    An instruction is its name, a flag (an int after the name, when it has one) and its operands: names as text,
    counts as numbers. ``proc``, ``var`` and ``const`` give the records that FuncDefn and VarDefn point at."""

    VERSION = 0xB2                                            # Office 2016, 32-bit

    def __init__(self) -> None:
        root = str(Path(__file__).resolve().parents[1])
        if root not in sys.path:
            sys.path.insert(0, root)
        from docutracex.parsers import vba_pcode
        self.words = vba_pcode._WORDS
        ops = [op for op in vba_pcode._OPS if op[0] not in vba_pcode._LACKS[7]]
        self.ops = {name: (i, kinds) for i, (name, kinds) in enumerate(ops)}
        self.names: list[str] = []
        self.records = bytearray(8)                           # (no record at 0: there it would mean none)
        self.lines: list[tuple[int, bytes]] = []

    def name(self, text: str) -> int:
        """The number of a name: the language's own, or the project's in the order they come."""
        if text in self.words:
            n = self.words.index(text)
            return (n + 1 if n >= 0xC3 else n) << 1
        if text not in self.names:
            self.names.append(text)
        return (self.names.index(text) + 0x104) << 1

    def _record(self, data: bytes) -> int:
        at = len(self.records)
        self.records += data + bytes(-len(data) % 8)
        return at

    def var(self, name: str, kind: int = 8, *, shown: bool = True, new: bool = False) -> int:
        """A variable of a built-in type (8 String, 9 Object, 2 Integer…)."""
        return self._record(struct.pack("<BBHIIHHI", 0x60 if shown else 0x40, 0xA4 if new else 0x84, self.name(name),
                                        0xFFFFFFFF, 0xFFFFFFFF, kind, 0xFFFF, 0))

    def const(self, name: str, kind: int = 8) -> int:
        return self.var(name, kind | 0x40)

    def proc(self, name: str, args: list[tuple[str, int, int]] | None = None, *, function: int = 0, public: bool = True) -> int:
        """A Sub, or a Function that returns ``function`` (a type); ``args``: name, type, options (4 ByVal, 1 none)."""
        first = 0xFFFFFFFF
        for arg, kind, options in reversed(args or []):
            first = self._record(struct.pack("<BBHIIHHIIHH", 0x69, 0x83, self.name(arg), 0xFFFFFFFF, 0xFFFFFFFF, kind, 0xFFFF,
                                             0, first, 0x80 | options, 0))
        head = struct.pack("<BBH", 0x2B if function else 0x0B, 0x12, self.name(name)).ljust(40, b"\xff")
        tail = struct.pack("<IHHHH6xBBBBH", first, function or 0xFFFF, 0xFFFF, 0xFFFF, 0, 0x84, len(args or []), 0,
                           3 if public else 1, 0)
        return self._record(head + tail)

    def line(self, indent: int = 0, *ops: tuple) -> None:
        out = bytearray()
        for op in ops:
            number, kinds = self.ops[op[0]]
            rest = list(op[1:])
            flags = rest.pop(0) if len(rest) > len(kinds) else 0
            out += struct.pack("<H", number | flags << 10)
            for kind, a in zip(kinds, rest, strict=True):
                if kind == "n":
                    out += struct.pack("<H", self.name(a) if isinstance(a, str) else a)
                elif kind in "wo":
                    out += struct.pack("<H", a)
                elif kind == "s":
                    raw = a.encode("cp1252") if isinstance(a, str) else a
                    out += struct.pack("<H", len(raw)) + raw + bytes(len(raw) & 1)
                else:
                    out += struct.pack("<I", a)
        self.lines.append((indent, bytes(out)))

    def stream(self) -> bytes:
        """What goes before the compressed source in the module's stream."""
        out = bytearray(b"\x01\x16\x03\x00").ljust(0x90, b"\0")
        struct.pack_into("<I", out, 0x11, len(out) - 10)
        out += struct.pack("<I", len(self.records)) + self.records
        struct.pack_into("<I", out, 5, len(out) - 0x8A)
        out += struct.pack("<I", 0) + b"\xff\xff\x01\x01" + struct.pack("<I", 0)
        struct.pack_into("<I", out, 0x19, len(out) - 0x3C)
        table, code = bytearray(), bytearray()
        for indent, data in self.lines:
            table += struct.pack("<IHHI", 0x8000 | 8 << 16 | indent << 24, len(data), 0, len(code) if data else 0xFFFFFFFF)
            code += data + bytes(-len(data) % 8)
        out += struct.pack("<HHH", 0xCAFE, 1, len(self.lines)) + table
        return bytes(out + b"\xff\xff\xff\xff\x01\x01" + struct.pack("<I", len(code)) + code)

    @staticmethod
    def project(names: list[str]) -> bytes:
        """The _VBA_PROJECT stream: its version and the names (no references, no module descriptions)."""
        out = bytearray(struct.pack("<HHBHH", 0x61CC, Compiled.VERSION, 0, 0xFF, 0x0409)).ljust(0x1E, b"\0")
        out += struct.pack("<HH", 0, 0) + struct.pack("<HHH", 0, 0, 0) + b"\xff\xff" * 3 + bytes(0x64)
        out += struct.pack("<H", 0) + bytes(6) + struct.pack("<I", 0) + bytes(6)
        out += struct.pack("<HHH", len(names), len(names), 0) + bytes(4)
        for n in names:
            raw = n.encode("cp1252")
            out += struct.pack("<BB", len(raw), 0) + raw + bytes(4)
        return bytes(out)


# --- MS-OVBA compression (2.4.1) ---------------------------------------------------

def _copy_token_params(difference: int) -> tuple[int, int]:
    bit_count = max((difference - 1).bit_length(), 4)
    length_mask = 0xFFFF >> bit_count
    return bit_count, length_mask


def _compress_chunk(data: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(data)
    while pos < n:
        flag_index = len(out)
        out.append(0)
        flags = 0
        for bit in range(8):
            if pos >= n:
                break
            difference = pos
            # gmzpt
            best_len, best_off = 0, 0
            if difference > 0:
                bit_count, length_mask = _copy_token_params(difference)
                max_len = min(length_mask + 3, n - pos)
                start = max(0, pos - (1 << bit_count))
                for cand in range(pos - 1, start - 1, -1):
                    length = 0
                    while length < max_len and data[cand + length] == data[pos + length]:
                        length += 1
                    if length > best_len:
                        best_len, best_off = length, pos - cand
                        if length == max_len:
                            break
            if best_len >= 3:
                bit_count, _ = _copy_token_params(difference)
                token = ((best_off - 1) << (16 - bit_count)) | (best_len - 3)
                out += struct.pack("<H", token)
                flags |= 1 << bit
                pos += best_len
            else:
                out.append(data[pos])
                pos += 1
        out[flag_index] = flags
    return bytes(out)


def compress(data: bytes) -> bytes:
    """Compress with the MS-OVBA algorithm (signature 0x01 + 4096-byte chunks)."""
    out = bytearray(b"\x01")
    if not data:
        return bytes(out)
    for i in range(0, len(data), 4096):
        chunk = data[i:i + 4096]
        comp = _compress_chunk(chunk)
        if len(comp) <= 4096:
            header = 0xB000 | (len(comp) + 2 - 3)        # flag=1, signature 0b011
            out += struct.pack("<H", header) + comp
        else:                                             # raw chunk: exactly 4096 bytes
            header = 0x3000 | (4096 + 2 - 3)
            out += struct.pack("<H", header) + chunk.ljust(4096, b"\x00")
    return bytes(out)


# --- dir stream (2.3.4.2) -----------------------------------------------------------

def _rec(rid: int, payload: bytes) -> bytes:
    return struct.pack("<HI", rid, len(payload)) + payload


def _dir_stream(project: str, modules: list[Module], codepage: int = 1252) -> bytes:
    enc = f"cp{codepage}"
    d = bytearray()
    compiled = [m.pcode.stream() if m.pcode else b"" for m in modules]
    d += _rec(0x0001, struct.pack("<I", 1 if any(compiled) else 3))      # PROJECTSYSKIND: 32 / 64-bit Windows
    d += _rec(0x0002, struct.pack("<I", 0x0409))          # PROJECTLCID
    d += _rec(0x0014, struct.pack("<I", 0x0409))          # PROJECTLCIDINVOKE
    d += _rec(0x0003, struct.pack("<H", codepage))        # PROJECTCODEPAGE
    d += _rec(0x0004, project.encode(enc))                # PROJECTNAME
    d += _rec(0x0005, b"") + _rec(0x0040, b"")            # PROJECTDOCSTRING (+unicode)
    d += _rec(0x0006, b"") + _rec(0x003D, b"")            # PROJECTHELPFILEPATH (x2)
    d += _rec(0x0007, struct.pack("<I", 0))               # PROJECTHELPCONTEXT
    d += _rec(0x0008, struct.pack("<I", 0))               # PROJECTLIBFLAGS
    d += struct.pack("<HIIH", 0x0009, 4, 1, 0)            # PROJECTVERSION (major 1, minor 0)
    d += _rec(0x000C, b"") + _rec(0x003C, b"")            # PROJECTCONSTANTS (+unicode)
    # REFERENCES: stdole (OLE Automation), as Office always writes.
    libid = b"*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\System32\\stdole2.tlb#OLE Automation"
    d += _rec(0x0016, b"stdole") + _rec(0x003E, "stdole".encode("utf-16-le"))
    d += struct.pack("<HII", 0x000D, 4 + len(libid) + 6, len(libid)) + libid + struct.pack("<IH", 0, 0)
    d += _rec(0x000F, struct.pack("<H", len(modules)))   # PROJECTMODULES
    d += _rec(0x0013, struct.pack("<H", 0xFFFF))         # PROJECTCOOKIE
    for m, before in zip(modules, compiled):
        d += _rec(0x0019, m.name.encode(enc))             # MODULENAME
        d += _rec(0x0047, m.name.encode("utf-16-le"))     # MODULENAMEUNICODE
        d += _rec(0x001A, m.name.encode(enc))             # MODULESTREAMNAME
        d += _rec(0x0032, m.name.encode("utf-16-le"))
        d += _rec(0x001C, b"") + _rec(0x0048, b"")        # MODULEDOCSTRING (+unicode)
        d += _rec(0x0031, struct.pack("<I", len(before)))   # MODULEOFFSET: after the p-code, when there is any
        d += _rec(0x001E, struct.pack("<I", 0))           # MODULEHELPCONTEXT
        d += _rec(0x002C, struct.pack("<H", 0xFFFF))      # MODULECOOKIE
        d += _rec(0x0022 if m.document else 0x0021, b"")  # MODULETYPE
        d += _rec(0x002B, b"")                            # module terminator
    # k: gmzpt
    d += _rec(0x0010, b"")                                # dir terminator
    return compress(bytes(d))


def _module_source(m: Module) -> bytes:
    if m.document:
        attrs = [f'Attribute VB_Name = "{m.name}"', 'Attribute VB_Base = "1Normal.ThisDocument"',
                 "Attribute VB_GlobalNameSpace = False", "Attribute VB_Creatable = False",
                 "Attribute VB_PredeclaredId = True", "Attribute VB_Exposed = True",
                 "Attribute VB_TemplateDerived = True", "Attribute VB_Customizable = True"]
    else:
        attrs = [f'Attribute VB_Name = "{m.name}"']
    text = "\r\n".join(attrs) + "\r\n" + m.code.replace("\r\n", "\n").replace("\n", "\r\n")
    return text.encode("cp1252", "replace")


def _project_stream(project: str, modules: list[Module], locked: bool,
                    host: str = "ThisDocument") -> bytes:
    lines = ['ID="{5B3F6A1D-8C2E-4D7A-9B41-2E6F0C9A7D13}"']
    for m in modules:
        if m.hidden:
            continue
        lines.append(f"Document={m.name}/&H00000000" if m.document else f"Module={m.name}")
    lines += [f'Name="{project}"', 'HelpContextID="0"', 'VersionCompatible32="393222000"',
              'CMG="C2C04BAFD0B4D4B4D4B4D4B4D4"']
    # A password-protected project stores a long encrypted DPB; an open one a short one.
    lines.append('DPB="0E0CD1ECDFE3E0E3E01F20E2C8C7A2B8E7B97C9F8D2B8C7D4E1B0C2D3E4F5A6B7C8D9E"'
                 if locked else 'DPB="1517E7AAEBAAEBAA"')
    lines += ['GC="3E3CDE9FDF9FDF60"', "", "[Host Extender Info]",
              "&H00000001={3832D640-CF90-11CF-8E43-00A0C911005A};VBE;&H00000000", "",
              "[Workspace]"]
    lines += [f"{m.name}=26, 26, 1062, 609, " for m in modules if not m.hidden]
    return ("\r\n".join(lines) + "\r\n").encode("cp1252")


def _projectwm(modules: list[Module]) -> bytes:
    out = bytearray()
    for m in modules:
        out += m.name.encode("cp1252") + b"\x00" + m.name.encode("utf-16-le") + b"\x00\x00"
    return bytes(out) + b"\x00\x00"


def vba_storage(modules: list[Module], project: str = "Project", locked: bool = False) -> dict:
    """The VBA project as a CFB tree: {PROJECT, PROJECTwm, VBA: {...}}."""
    coded = [m.pcode for m in modules if m.pcode]
    if len(coded) > 1:                                        # one table of names for the whole project
        raise ValueError("only one module with p-code")
    vba: dict = {
        "_VBA_PROJECT": Compiled.project(coded[0].names) if coded else struct.pack("<HHBH", 0x61CC, 0xFFFF, 0x00, 0x0000),
        "dir": _dir_stream(project, modules),
    }
    for m in modules:
        vba[m.name] = (m.pcode.stream() if m.pcode else b"") + compress(_module_source(m))
    return {"PROJECT": _project_stream(project, modules, locked),
            "PROJECTwm": _projectwm(modules), "VBA": vba}


def vba_project_bin(modules: list[Module], project: str = "Project", locked: bool = False) -> bytes:
    """A complete vbaProject.bin (as stored inside OOXML macro-enabled files)."""
    return build_cfb(vba_storage(modules, project, locked))
