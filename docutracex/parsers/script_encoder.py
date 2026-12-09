"""Own decoder for Microsoft Script Encoder output (``.vbe`` / ``.jse`` / ``VBScript.Encode``).

DocuTraceX's replacement for Didier Stevens' ``decode-vbe.py``. An encoded block is

    #@~^LLLLLL==<encoded text>CCCCCC==^#~@

``LLLLLL`` and ``CCCCCC`` are 32-bit little-endian integers in base64 (6 characters,
the ``==`` after them is the padding): the length of the encoded text and a
checksum (the sum of the decoded characters). Inside, every printable ASCII
character (and TAB) except ``<``, ``>`` and ``@`` is substituted through one of
three fixed tables, chosen by a 64-step cycle that advances once per ASCII
character; ``@&`` ``@#`` ``@*`` ``@!`` ``@$`` stand for LF, CR, ``>``, ``<`` and ``@``.
Characters above 0x7F are copied as they are and do not advance the cycle.

Every block in the text is decoded (an HTML page can hold several), and the
encoder is provided too, for the samples and the tests. Nothing is executed.
"""

from __future__ import annotations

import base64
import re
import struct
from typing import Any

# The characters the encoder substitutes (TAB and 0x20-0x7F except < > @), and what each
# one decodes to in each of the three tables.
_VALID = "\t" + "".join(chr(b) for b in range(32, 128) if b not in (60, 62, 64))
_TABLES = (
    'W.GzVBj/&IA42[vrC89pEhqO\tbD#u~^wJa]"KoN;LPg*}tT+-,0nkf5%!dMRc?{x)(sY3\x7fmUS|:_eFX1ilZH\'\\=$y7`Q 6',
    'n-uR`q^I\\b})6 |z\x7fkc3+hQfv1dTC:~E,*t\'7DyY/o&rj9{?8wgSG4x]0#Z[lHUpi.L!$NP\tVs5aKX;W"mM%(FJ2A=_OBe',
    '{20!)[83=X:5e9\\VsfNEkbYx^}Jmq`SB\'Hru17MR"TjGd- \x7f.L]~loytC&v%$+(#A4\t*D?w;UiacPgQIOFh|6pnz/_KZ,W',
)
# Which table decodes the n-th ASCII character (n mod 64).
_CYCLE = "0120121221210212021200122102122100212120200120210212001220012021"

_DECODE = [dict(zip(_VALID, t, strict=True)) for t in _TABLES]
_ENCODE = [dict(zip(t, _VALID, strict=True)) for t in _TABLES]
_UNESCAPE = {"@&": "\n", "@#": "\r", "@*": ">", "@!": "<", "@$": "@"}
_ESCAPE = {v: k for k, v in _UNESCAPE.items()}
BLOCK = re.compile(r"#@~\^([A-Za-z0-9+/]{6})==(.*?)([A-Za-z0-9+/]{6})==\^#~@", re.DOTALL)
MARKER = "#@~^"


def _int32(six: str) -> int | None:
    try:
        return struct.unpack("<I", base64.b64decode(six + "=="))[0]
    except (ValueError, struct.error):
        return None


def _b64_int32(n: int) -> str:
    return base64.b64encode(struct.pack("<I", n & 0xFFFFFFFF)).decode()[:6]


def decode_text(enc: str) -> str:
    """The encoded characters of one block (between the length and the checksum) → plain text."""
    out = []
    i = n = 0
    while i < len(enc):
        ch = enc[i]
        if ch == "@" and i + 1 < len(enc) and enc[i:i + 2] in _UNESCAPE:
            ch = _UNESCAPE[enc[i:i + 2]]
            i += 2
        else:
            i += 1
        if ord(ch) < 128:
            table = _DECODE[int(_CYCLE[n % 64])]
            n += 1
            ch = table.get(ch, ch)
        out.append(ch)
    return "".join(out)


def encode_text(plain: str) -> str:
    out = []
    n = 0
    for ch in plain:
        if ord(ch) >= 128:
            out.append(ch)
            continue
        table = _ENCODE[int(_CYCLE[n % 64])]
        n += 1
        out.append(_ESCAPE[ch] if ch in _ESCAPE else table.get(ch, ch))
    return "".join(out)


def checksum(plain: str) -> int:
    return sum(ord(c) for c in plain) & 0xFFFFFFFF


def encode(plain: str) -> str:
    """A whole encoded block, as screnc.exe writes it."""
    body = encode_text(plain)
    return f"#@~^{_b64_int32(len(body))}=={body}{_b64_int32(checksum(plain))}==^#~@"


def decode_blocks(text: str) -> list[dict[str, Any]]:
    """Every encoded block in ``text`` → decoded code, offset, declared length and checksum check."""
    blocks = []
    for m in BLOCK.finditer(text):
        plain = decode_text(m.group(2))
        length, csum = _int32(m.group(1)), _int32(m.group(3))
        blocks.append({"offset": m.start(), "code": plain, "length": length, "length_ok": length == len(m.group(2)),
                       "checksum": csum, "checksum_ok": csum == checksum(plain)})
    return blocks


def decode(text: str) -> str:
    """All the blocks' code, one after the other ("" when there is none)."""
    return "\n".join(b["code"] for b in decode_blocks(text))


def compare(theirs: str, ours: str) -> dict[str, list[str]]:
    """decode-vbe's output against the own decoder's, line by line."""
    a = {ln.strip() for ln in theirs.splitlines() if ln.strip()}
    b = {ln.strip() for ln in ours.splitlines() if ln.strip()}
    return {"both": sorted(a & b)[:500], "only_decode-vbe": sorted(a - b)[:500], "only_docutracex": sorted(b - a)[:500]}
