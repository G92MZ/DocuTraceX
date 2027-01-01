"""The container where HijackLoader (also called IDAT Loader) keeps its modules and its final program.

It is written as the data of a PNG: blocks named ``IDAT``, the first one with a mark (``C6 A5 79 EA``) and a 4-byte key after it. The
blocks are joined, the key undone (XOR) and the result expanded (LZNT1). The file can be a real picture or have any other name.

What the public analyses do not say (the sizes that can go between the key and the data) is not guessed: each place is tried, and it
counts only when the data expands whole. Nothing runs."""

from __future__ import annotations

import struct
import zlib
from typing import Any

MAGIC = b"IDAT\xc6\xa5\x79\xea"
MAX_BLOCKS = 20_000
MAX_BOXES = 4
# names of its modules, kept in the container as their CRC-32
MODULES = ("ti", "ti64", "tinystub", "tinyutilitymodule.dll", "tinyutilitymodule64.dll", "modCreateProcess", "modCreateProcess64", "modTask", "modTask64",
           "modUAC", "modUAC64", "modWriteFile", "modWriteFile64", "modWD", "modWD64", "rshell", "rshell64", "ESAL", "ESAL64", "ESLDR", "ESLDR64", "ESWR", "ESWR64",
           "FIXED", "LauncherLdr64", "CUSTOMINJECT", "CUSTOMINJECTPATH", "COPYLIST", "AVDATA", "PERSDATA", "SM", "TinycallProxy", "TinycallProxy64", "X64L", "ANTIVM", "MUTEX")


def _blocks(b: bytes, at: int) -> tuple[bytes, int]:
    """The data of the block whose name is at ``at`` and of the ones that follow it, and where the last one ends."""
    out, i, n = [], at - 4, 0
    while i >= 0 and i + 8 <= len(b) and b[i + 4:i + 8] == b"IDAT" and n < MAX_BLOCKS:
        size = struct.unpack_from(">I", b, i)[0]
        if not 0 < size <= len(b) - i - 8:
            break
        out.append(b[i + 8:i + 8 + size])
        i += 12 + size                                                     # its length, its name and its checksum
        n += 1
    if not out:                                                            # no length that makes sense: up to the end
        return b[at + 4:], len(b)
    return b"".join(out), i


def _expand(data: bytes) -> bytes:
    from .resolve.transforms import TransformError, lznt1
    if len(data) < 16 or data[1] & 0xF0 != 0xB0:                           # the first piece: compressed, with its signature
        return b""
    # whole pieces only: what is left after the last one (padding) is not read
    i = 0
    while i + 2 <= len(data):
        head = struct.unpack_from("<H", data, i)[0]
        if head & 0x7000 != 0x3000 or i + 3 + (head & 0xFFF) > len(data):
            break
        i += 3 + (head & 0xFFF)
    try:
        return lznt1(data[:i])
    except (TransformError, IndexError):
        return b""


def find(b: bytes) -> list[dict[str, Any]]:
    """[{offset, key, data, modules}] of each container in the file; ``data`` is empty when its mark is there but it does not open."""
    from .resolve import padkey
    out: list[dict[str, Any]] = []
    at = b.find(MAGIC)
    while at >= 0 and len(out) < MAX_BOXES:
        joined, stop = _blocks(b, at)
        key, best = joined[4:8], b""
        for skip in (8, 12, 16, 20) if len(key) == 4 else ():
            got = _expand(padkey.xor(joined[skip:], key)) if len(joined) > skip + 16 else b""
            if len(got) > len(best):
                best = got
        out.append({"offset": at, "key": key.hex(" "), "data": best,
                    "modules": [m for m in MODULES if struct.pack("<I", zlib.crc32(m.encode())) in best]})
        at = b.find(MAGIC, max(stop, at + 8))
    return out
