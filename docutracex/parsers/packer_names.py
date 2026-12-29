"""Packers and crypters that DocuTraceX only names: told by the start of their loader, not by section names, which anyone
can change. Amber's loader starts as any MinGW program does, so it is told by how its file is built. Nothing is run."""

from __future__ import annotations

import re
from typing import Any

from .fsg import _entry

# (32-bit) name, how the loader begins; a dot is a byte that changes from one program to another
_STARTS: tuple[tuple[str, re.Pattern[bytes]], ...] = tuple((name, re.compile(rx, re.S)) for name, rx in (
    # pushal · three pushes · call · cld · mov esi · mov ecx · the calls and jumps put back
    ("BeRoEXEPacker", rb"\x60\x68....\x68....\x68....\xe8....\xfc\xbe....\xb9....\x2b\xce\x81\xfe....\x77\x1e\xac\x04\x18\x2c\x02\x72"),
    # the modules of the process through fs:[30h], with the locals where its compiler leaves them
    ("Alienyze", rb"\x55\x8b\xec\x81\xec\x60\x01\0\0\x53\x56\x64\xa1\x30\0\0\0\x89\x85\x70\xff\xff\xff\x8b\x8d\x70\xff\xff\xff\x8b\x51\x0c"
                 rb"\x89\x55\xac\x8b\x45\xac\x8b\x48\x0c\x8b\x51\x28"),
    ("Eronana Packer", rb"\x60\x68....\xe8\x17\xfc\xff\xff\x89\x45\xfc\x61\xff\x65\xfc"),
    # comparisons of a register with itself and jumps into the middle of an instruction
    ("EXE32Pack", rb"\x3b\xc0\x74\x02\x81\x83\x55\x3b\xc0\x74\x02\x81\x83\x53\x3b\xc9\x74\x01\xbc\x56\x3b\xd2\x74\x02\x81\x85\x57\xe8\0\0\0\0"),
    ("EXPressor", rb"\x55\x8b\xec\x81\xec..\0\0\x53\x56\x57.{0,12}\xeb\x0ceXPr-v\."),
    ("JDPack", rb"\x60\xe8\0\0\0\0\x5d\x8b\xd5\x81\xed....\x2b\x95....\x81\xea\x06\0\0\0\x89\x95....\x83\xbd....\0\x0f\x85"),
    ("MoleBox", rb"\xe8\0\0\0\0\x60\xe8\x4f\0\0\0"),
    ("NeoLite", rb"\xe9.\0\0\0.{15,30}NeoLite Executable File Compressor"),
    # a jump back and, after it, the import table of the loader itself
    ("tElock", rb"\xe9..\xff\xff\0\0\0....\x1e...\0{8}\x3e...\x2e...\x26...\0"),
    ("Yoda's Crypter", rb"\x55\x8b\xec\x53\x56\x57\x60\xe8\0\0\0\0\x5d\x81\xed....\xb9....\x81\xe9....\x8b\xd5\x81\xc2....\x8d\x3a\x8b\xf7\x33\xc0"),
    ("Y0da Protector", rb"\xe8\x03\0\0\0\xeb\x01.\xbb\x55\0\0\0\xe8\x03\0\0\0\xeb\x01.\xe8.\0\0\0\xe8\x03\0\0\0\xeb\x01"),
))
_MINGW = (b".text", b".data", b".rdata", b".bss", b".idata", b".CRT", b".tls", b".rsrc")


def _amber(pe: Any) -> str:
    """The name of the section with the payload: after those of a MinGW program, seven letters or figures at random, and
    neither code nor data by its flags."""
    names = [s.Name.rstrip(b"\0") for s in pe.sections]
    if len(names) == 9 and tuple(names[:8]) == _MINGW and re.fullmatch(rb"\.[A-Za-z0-9]{7}", names[8]) \
            and pe.sections[8].Characteristics == 0xC0000000 and pe.sections[8].SizeOfRawData:
        return names[8].decode()
    return ""


def named(pe: Any | None) -> tuple[str, str] | None:
    """(packer, evidence), or None."""
    if pe is None or pe.OPTIONAL_HEADER.Magic != 0x10B:
        return None
    start = _entry(pe, 80)
    for name, rx in _STARTS:
        if rx.match(start):
            return name, f"the loader of {name} at the entry point"
    if section := _amber(pe):
        return "Amber", f"a MinGW loader with its payload in a last section of random name ({section})"
    return None
