"""Donut: a tool that turns any program into code that loads itself in memory. Half the loaders of today carry one.

The result starts with a ``call`` over its settings, so the size of the settings is written twice in a row: in the ``call`` and
at their beginning. The key and the counter come next, in clear, and everything else is under Chaskey in counter mode. The
settings hold the program (or the address it is downloaded from), how it was compressed, the class, the method and the arguments
it is started with, and what is done against AMSI, WLDP and ETW.

Nothing runs. It counts only when the names that every Donut carries come out of the decryption."""

from __future__ import annotations

import re
import struct
from typing import Any

MAX_SIZE = 64 * 1024 * 1024
MAX_OUT = 128 * 1024 * 1024
MAX_FOUND = 8
_START = re.compile(rb"\xe8(.{4})(?=\1)", re.DOTALL)
_KNOWN = (b"ole32;", b"mscoree", b"wininet", b"oleaut32")
KINDS = {1: (".NET library", "dll"), 2: (".NET program", "exe"), 3: ("library", "dll"), 4: ("program", "exe"),
         5: ("VBScript", "vbs"), 6: ("JScript", "js")}
PACKED = {2: "aPLib", 3: "LZNT1", 4: "Xpress"}
_HEAD = 0x528                 # of the module: kind, thread, compression, five texts of 256, unicode, mark, mac, two sizes


def keystream(key: bytes, counter: bytes, size: int) -> bytes:
    """Chaskey (16 rounds) over a counter that grows from its last byte."""
    import numpy as np
    k = struct.unpack("<4I", key)
    first = int.from_bytes(counter, "big")
    out = []
    for at in range(0, (size + 15) // 16, 1 << 16):
        n = min(1 << 16, (size + 15) // 16 - at)
        now = first + at & (1 << 128) - 1
        low = now & (1 << 64) - 1
        if low + n < 1 << 63 or low >= 1 << 63 and low + n < 1 << 64:
            lo = np.uint64(low) + np.arange(n, dtype=np.uint64)
            hi = np.full(n, now >> 64, dtype=np.uint64)
        else:                                            # the lower half overflows on the way
            both = [now + i & (1 << 128) - 1 for i in range(n)]
            lo = np.array([x & (1 << 64) - 1 for x in both], dtype=np.uint64)
            hi = np.array([x >> 64 for x in both], dtype=np.uint64)
        words = np.stack([hi, lo], axis=1).astype(">u8").view("<u4").reshape(n, 4).astype(np.uint32)
        a, b, c, d = (words[:, i] ^ np.uint32(k[i]) for i in range(4))

        def rol(x: Any, r: int) -> Any:
            return x << np.uint32(r) | x >> np.uint32(32 - r)
        for _ in range(16):
            a = a + b
            b = rol(b, 5) ^ a
            a = rol(a, 16)
            c = c + d
            d = rol(d, 8) ^ c
            a = a + d
            d = rol(d, 13) ^ a
            c = c + b
            b = rol(b, 7) ^ c
            c = rol(c, 16)
        out.append(np.stack([a ^ np.uint32(k[0]), b ^ np.uint32(k[1]), c ^ np.uint32(k[2]), d ^ np.uint32(k[3])], axis=1)
                   .astype("<u4").tobytes())
    return b"".join(out)[:size]


def _xor(a: bytes, b: bytes) -> bytes:
    import numpy as np
    n = min(len(a), len(b))
    return (np.frombuffer(a, np.uint8, n) ^ np.frombuffer(b, np.uint8, n)).tobytes()


def _opened(box: bytes) -> bytes | None:
    """The settings in clear, from the count of names on. Where the encryption starts depends on the version."""
    if any(x in box[0x20:0x500] for x in _KNOWN):          # made without encryption
        return box[0x24:]
    stream = keystream(box[4:20], box[20:36], 0x300)
    for at in range(0x24, 0x260, 4):
        if any(x in _xor(box[at:at + 0x300], stream) for x in _KNOWN):
            return _xor(box[at:], keystream(box[4:20], box[20:36], len(box) - at))
    return None


def _text(raw: bytes) -> str:
    return "".join(c for c in raw.split(b"\0", 1)[0].decode("utf-8", "replace") if c.isprintable())[:256]


def _huffman(data: bytes, size: int) -> bytes:
    from ..msap import _huffman as opened
    return bytes(opened(data, size))[:size]


def xpress(src: bytes, size: int) -> bytes:
    """Xpress without Huffman (MS-XCA 2.4), up to ``size`` bytes: a match of three bytes can ask for gigabytes."""
    out = bytearray()
    p = half = 0
    flags = left = 0
    while len(out) < size and p < len(src):
        if not left:
            flags, left = struct.unpack_from("<I", src, p)[0], 32
            p += 4
        left -= 1
        if not flags >> left & 1:
            out.append(src[p])
            p += 1
            continue
        if p >= len(src):
            break
        pair = src[p] | src[p + 1] << 8
        p += 2
        n, back = pair & 7, (pair >> 3) + 1
        if n == 7:
            if half:
                n, half = src[half] >> 4, 0
            else:
                n, half = src[p] & 15, p
                p += 1
            if n == 15:
                n = src[p]
                p += 1
                if n == 255:
                    n = src[p] | src[p + 1] << 8
                    p += 2
                    if not n:
                        n = struct.unpack_from("<I", src, p)[0]
                        p += 4
                    n -= 22
                n += 15
            n += 7
        n = min(n + 3, size - len(out))
        if back > len(out) or n < 0:
            raise ValueError("a match before the beginning")
        piece = bytes(out[-back:])
        out += (piece * (n // back + 1))[:n]
    return bytes(out)


def _unpacked(kind: int, data: bytes, size: int) -> bytes | None:
    size = min(size, MAX_OUT)
    try:
        if kind == 2:
            from ..parsers.evb_read import aplib_depack
            return aplib_depack(data, size)
        if kind == 3:
            from .transforms import lznt1
            return lznt1(data)[:size]
        for way in (xpress, _huffman):
            try:
                out = way(data, size)
            except Exception:  # noqa: BLE001  (not this one of the two)
                continue
            if len(out) == size:
                return out
    except Exception:  # noqa: BLE001  (damaged)
        return None
    return None


def _module(clear: bytes) -> dict[str, Any] | None:
    """The program inside, with how it is started."""
    for at in range(0x200, min(len(clear) - _HEAD, 0x2400), 4):
        kind, thread, packed = struct.unpack_from("<3I", clear, at)
        if kind not in KINDS or thread > 1 or not 1 <= packed <= 4:
            continue
        zipped, size = struct.unpack_from("<2I", clear, at + _HEAD - 8)
        there = zipped if packed > 1 else size
        if not 0 < there <= len(clear) - at - _HEAD or not 0 < size <= MAX_OUT or len(clear) - at - _HEAD - there > 0x2000:
            continue
        body = clear[at + _HEAD:at + _HEAD + there]
        data = body if packed == 1 else _unpacked(packed, body, size)
        if data is None or kind <= 4 and data[:2] != b"MZ":
            continue
        texts = [_text(clear[at + 12 + 256 * i:at + 268 + 256 * i]) for i in range(5)]
        return {"at": at, "data": data, "kind": KINDS[kind][0], "ext": KINDS[kind][1], "packed": PACKED.get(packed, ""),
                **{k: v for k, v in zip(("runtime", "domain", "class", "method", "arguments"), texts) if v}}
    return None


def read(data: bytes, at: int = 0) -> dict[str, Any] | None:
    """The Donut that starts at ``at``: {size, data, ext, kind, packed, url, against, runtime, domain, class, method, arguments}."""
    size = struct.unpack_from("<I", data, at + 1)[0] if len(data) >= at + 9 else 0
    if not 0x400 <= size <= min(len(data) - at - 5, MAX_SIZE):
        return None
    clear = _opened(data[at + 5:at + 5 + size])
    if clear is None:
        return None
    module = _module(clear)
    head = clear[:module["at"] if module else 0x2400]
    url = re.search(rb"https?://[\x21-\x7e]{3,250}", head)
    out: dict[str, Any] = {"offset": at, "size": size, "url": url.group().decode() if url else "",
                           "against": [n for n, k in (("AMSI", b"AmsiScanBuffer"), ("WLDP", b"WldpQueryDynamicCodeTrust"), ("ETW", b"EtwEventWrite"))
                                       if k in head]}
    if module:
        module.pop("at")
        out.update(module)
    return out


def find(data: bytes) -> list[dict[str, Any]]:
    """Every Donut in some bytes: on its own, or inside a program that starts it."""
    out: list[dict[str, Any]] = []
    end = tried = 0
    for m in _START.finditer(data[:MAX_SIZE]):
        if m.start() < end:
            continue
        size = struct.unpack("<I", m.group(1))[0]
        if not 0x400 <= size <= len(data) - m.start() - 5:
            continue
        tried += 1
        if tried > 200 or len(out) >= MAX_FOUND:
            break
        got = read(data, m.start())
        if got:
            out.append(got)
            end = m.start() + 5 + size
    return out


def settings(got: dict[str, Any]) -> str:
    """What it was made with, as text."""
    rows = [("Carries", got.get("kind", "")), ("Downloads it from", got["url"]), ("Compressed with", got.get("packed", "")),
            (".NET version", got.get("runtime", "")), ("Domain", got.get("domain", "")), ("Class", got.get("class", "")),
            ("Method", got.get("method", "")), ("Arguments", got.get("arguments", "")), ("Turns off", ", ".join(got["against"]))]
    return "".join(f"{k}: {v}\n" for k, v in rows if v)
