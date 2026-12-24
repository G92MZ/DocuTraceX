"""The program that an AutoIt loader carries: long hexadecimal text put together line by line, encrypted with RC4 under one of
the strings of the script and usually compressed with LZNT1 (``RtlDecompressBuffer`` / ``RtlDecompressFragment``).

The script decrypts it with a few bytes of machine code that it writes in memory, which cannot be followed here. It does not
matter how: the text and the key are both in the script, so each string is tried on the first bytes, and only one that opens a
program is a result. Nothing runs.
"""

from __future__ import annotations

import re
import time

from . import transforms as T

MIN_HEX = 8192                  # characters: a 4 KB program
MAX_KEYS = 20_000
MAX_SECONDS = 20.0
_PART = re.compile(r"""(?im)^[ \t]*(?:(?:Global|Local|Dim|Const|Static)[ \t]+)*\$(\w+)[ \t]*(&?=)[ \t]*(?:\$(\w+)[ \t]*&[ \t]*)?["'](0x)?([0-9A-Fa-f]{16,})["'][ \t\r]*$""")
_TEXT = re.compile(r'"((?:[^"\r\n]|""){3,64})"')


def texts(code: str) -> dict[str, bytes]:
    """{variable: bytes} of the long hexadecimal texts of a script, their parts joined in order."""
    parts: dict[str, list[str]] = {}
    for m in _PART.finditer(code):
        name = m[1].lower()
        if m[2] == "=" and (m[3] or "").lower() != name:
            parts[name] = []
        parts.setdefault(name, []).append(m[5])
    out = {}
    for name, got in parts.items():
        text = "".join(got)
        if len(text) >= MIN_HEX:
            out[name] = bytes.fromhex(text[:len(text) // 2 * 2])
    return out


def _opens(head: bytes) -> str:
    """What the first decrypted bytes are: a program, a compressed one, or nothing ('')."""
    if head[:2] == b"MZ" and (head[3:4] == b"\0" or head[2:4] == b"\x90\0"):
        return "program"
    # LZNT1: the size of the block with its signature (0b011) and that it is compressed, eight flags, and the text as it is
    size = int.from_bytes(head[:2], "little")
    return "LZNT1" if size & 0xF000 == 0xB000 and not head[2] & 3 and head[3:5] == b"MZ" else ""


def open_all(code: str) -> list[tuple[bytes, tuple[str, ...]]]:
    """[(program, recipe)] of the encrypted texts of a script that one of its own strings opens."""
    blobs = texts(code)
    if not blobs:
        return []
    keys = list(dict.fromkeys(m.replace('""', '"') for m in _TEXT.findall(code)))[:MAX_KEYS]
    t0 = time.monotonic()
    out = []
    for name, data in blobs.items():
        where = f"hexadecimal text of ${name} ({len(data)} bytes)"
        kind, plain, how = _opens(data[:8]), data, ()
        if not kind:
            for k in keys:
                if time.monotonic() - t0 > MAX_SECONDS:
                    break
                head = T.rc4(data[:8], k.encode("latin-1", "replace"))
                kind = _opens(head)
                if kind:
                    plain, how = T.rc4(data, k.encode("latin-1", "replace")), (f"RC4 (key \"{k[:40]}\", a string of the script)",)
                    break
        if kind == "LZNT1":
            try:
                plain, how = T.lznt1(plain), (*how, "LZNT1")
            except T.TransformError:
                continue
        if kind and plain[:2] == b"MZ" and b"PE\0\0" in plain[:4096]:
            out.append((plain, (where, *how)))
    return out
