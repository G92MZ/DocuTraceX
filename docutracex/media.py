"""What a picture, a sound or a video carries besides what is seen or heard.

A viewer skips everything it does not know, so a loader can leave its next stage

* **after the end** of the file;
* **in the texts and private blocks** of the format: PNG text chunks, comments and EXIF of a JPEG, GIF comments, the ``free`` / ``uuid``
  boxes of an MP4, the extra chunks of a WAV;
* **anywhere, between two marks** its script looks for: Base64 or hexadecimal, sometimes backwards or with a letter changed for a symbol;
* **as a script** that a tolerant program finds and runs (``mshta`` with an ``.mp4``, PHP with a ``.jpg``).

Nothing runs, and only a well-formed file or a script that does something comes out."""

from __future__ import annotations

import base64
import binascii
import itertools
import re
import struct
import zlib
from typing import Any, Iterator

MAX_LOOK = 128 * 1024 * 1024
MAX_PART = 64 * 1024 * 1024
MAX_INFLATED = 32 * 1024 * 1024
MAX_PARTS = 400
MAX_RUNS = 60
MAX_SCRIPT = 2 * 1024 * 1024
MIN_TAIL = 32

_BOXES = {b"ftyp", b"moov", b"mdat", b"moof", b"mfra", b"sidx", b"styp", b"ssix", b"prft", b"meta", b"pdin", b"emsg", b"wide", b"pnot"}


def kind(data: bytes) -> str:
    """``image``, ``sound`` or ``video`` by its signature, or an empty text."""
    from . import stego
    if stego.is_image(data):
        return "image"
    if data[:4] == b"RIFF" and data[8:12] in (b"WAVE", b"AVI "):
        return "sound" if data[8:12] == b"WAVE" else "video"
    if data[4:8] == b"ftyp":
        return "image" if data[8:12] in (b"heic", b"heix", b"avif", b"mif1") else "sound" if data[8:11] == b"M4A" else "video"
    if data[:3] == b"ID3" or data[:4] in (b"OggS", b"fLaC") or data[:2] in (b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"):
        return "sound"
    return "video" if data[:4] == b"\x1a\x45\xdf\xa3" else ""


def _inflate(raw: bytes) -> bytes:
    try:
        return zlib.decompressobj().decompress(raw, MAX_INFLATED)
    except zlib.error:
        return b""


# --- where the file ends, and what its blocks hold -------------------------------------------------------------------------------------

def boxes(b: bytes) -> tuple[list[tuple[bytes, int, int]], int]:
    """(type, start, end) of the outer boxes of an MP4, and where the last whole one ends."""
    out: list[tuple[bytes, int, int]] = []
    i = 0
    while i + 8 <= len(b) and len(out) < 4096:
        n, t = struct.unpack_from(">I4s", b, i)
        head = 8
        if n == 1 and i + 16 <= len(b):
            n, head = struct.unpack_from(">Q", b, i + 8)[0], 16
        elif n == 0:                                                       # up to the end of the file
            n = len(b) - i
        if n < head or i + n > len(b) or not all(32 <= c < 127 or c == 0xA9 for c in t):
            break
        out.append((t, i + head, i + n))
        i += n
    return out, i


def chunks(b: bytes) -> tuple[list[tuple[bytes, int, int]], int]:
    """The same of a RIFF (WAV, AVI, WEBP)."""
    end = min(len(b), 8 + struct.unpack_from("<I", b, 4)[0]) if len(b) >= 12 else len(b)
    out: list[tuple[bytes, int, int]] = []
    i = 12
    while i + 8 <= end and len(out) < 4096:
        t, n = struct.unpack_from("<4sI", b, i)
        out.append((t, i + 8, min(end, i + 8 + n)))
        i += 8 + n + (n & 1)
    return out, end


def end(b: bytes) -> int | None:
    """Where the file itself ends, or None when its format does not say it."""
    try:
        if b[:4] == b"RIFF":
            got = chunks(b)[1]
            return got if got > 12 else None
        if b[4:8] == b"ftyp":
            return boxes(b)[1] or None
        if b[:4] == b"\x00\x00\x01\x00":
            n = struct.unpack_from("<H", b, 4)[0]
            if not 0 < n <= 256:
                return None
            last = max(sum(struct.unpack_from("<II", b, 6 + 16 * k + 8)) for k in range(n))
            return last if last <= len(b) else None
    except struct.error:
        return None
    return None


def _png(b: bytes) -> Iterator[tuple[str, bytes]]:
    known = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"iCCP", b"caBX", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"pHYs", b"tIME", b"bKGD", b"hIST", b"sBIT",
             b"fcTL", b"fdAT", b"acTL", b"cICP"}
    i = 8
    while i + 12 <= len(b):
        n, t = struct.unpack_from(">I4s", b, i)
        body = b[i + 8:i + 8 + n]
        i += 12 + n
        name = t.decode("latin-1")
        if t == b"IEND":
            return
        if t == b"tEXt":
            yield f"the text {body[:79].split(bytes(1))[0].decode('latin-1')!r} (tEXt)", body.split(b"\0", 1)[-1]
        elif t == b"zTXt" and b"\0" in body:
            key, rest = body.split(b"\0", 1)
            yield f"the text {key.decode('latin-1')[:79]!r} (zTXt)", _inflate(rest[1:])
        elif t == b"iTXt" and body.count(b"\0") >= 3:
            key, rest = body.split(b"\0", 1)
            text = rest[2:].split(b"\0", 2)[-1]
            yield f"the text {key.decode('latin-1')[:79]!r} (iTXt)", _inflate(text) if rest[:1] == b"\1" else text
        elif t not in known:
            yield f"the block {name}", body


def _jpeg(b: bytes) -> Iterator[tuple[str, bytes]]:
    i, last, held = 2, 0, bytearray()
    while i + 4 <= len(b) and b[i] == 0xFF:
        m, n = b[i + 1], struct.unpack_from(">H", b, i + 2)[0]
        body = b[i + 4:i + 2 + n]
        if m != last and held:
            yield _segment(last), bytes(held)
            held = bytearray()
        if m == 0xDA or n < 2:
            return
        if m == 0xFE or 0xE1 <= m <= 0xEF and not body.startswith((b"ICC_PROFILE", b"Adobe", b"JP\0")):
            held += body
        last = m
        i += 2 + n


def _segment(m: int) -> str:
    return "the comment" if m == 0xFE else "the EXIF / XMP data" if m == 0xE1 else f"the block APP{m - 0xE0}"


def _gif(b: bytes) -> Iterator[tuple[str, bytes]]:
    i = 13 + (3 * (2 << (b[10] & 7)) if b[10] & 0x80 else 0)
    while i + 2 < len(b) and b[i] in (0x21, 0x2C):
        label = b[i + 1] if b[i] == 0x21 else 0
        i += 2 if b[i] == 0x21 else 10 + (3 * (2 << (b[i + 9] & 7)) if b[i + 9] & 0x80 else 0) + 1
        body = bytearray()
        while i < len(b) and b[i]:
            if label in (0xFE, 0xFF, 0x01):
                body += b[i + 1:i + 1 + b[i]]
            i += 1 + b[i]
        i += 1
        if body:
            yield "the comment" if label == 0xFE else "an extension block", bytes(body)


def parts(b: bytes) -> list[tuple[str, bytes]]:
    """(where, bytes) of the blocks nobody sees. What comes after the end is not here."""
    def walk() -> Iterator[tuple[str, bytes]]:
        if b[:8] == b"\x89PNG\r\n\x1a\n":
            yield from _png(b)
        elif b[:2] == b"\xff\xd8":
            yield from _jpeg(b)
        elif b[:4] == b"GIF8":
            yield from _gif(b)
        elif b[:4] == b"RIFF":
            for t, at, to in chunks(b)[0]:
                if t not in (b"fmt ", b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP", b"idx1", b"fact"):
                    yield "the samples" if t == b"data" else f"the block {t.decode('latin-1').strip()}", b[at:min(to, at + MAX_PART)]
        elif b[4:8] == b"ftyp":
            for t, at, to in boxes(b)[0]:
                if t not in _BOXES or t in (b"mdat", b"meta"):
                    yield f"the box {t.decode('latin-1').strip()}", b[at:min(to, at + MAX_PART)]
        elif b[:3] == b"ID3" and len(b) > 10:
            size = sum((b[6 + k] & 0x7F) << (21 - 7 * k) for k in range(4))
            yield "the ID3 tag", b[10:10 + size]
    out: list[tuple[str, bytes]] = []
    try:
        for where, body in walk():
            if len(body) >= 16:
                out.append((where, body))
            if len(out) >= MAX_PARTS:
                break
    except (struct.error, IndexError):                                     # damaged: what was read stays
        pass
    return out


# --- a script --------------------------------------------------------------------------------------------------------------------------

_PHP = re.compile(r"<\?(?:php|=)", re.I)
_PHP_ACTS = re.compile(r"\b(?:eval|assert|system|shell_exec|passthru|popen|proc_open|exec|file_put_contents|create_function)\s*\(|\$_(?:GET|POST|REQUEST|COOKIE)\b", re.I)
_TAGGED = re.compile(r"<(?:script|hta:application)\b", re.I)
_HOST = re.compile(r"WScript|ActiveXObject|CreateObject|Shell\.Application|hta:application|\bExecute(?:Global)?\b", re.I)
_PAGE = re.compile(r"\beval\s*\(|\batob\s*\(|\bfetch\s*\(|fromCharCode|document\.cookie|location\s*[.=]", re.I)
_PS = re.compile(r"\b(?:iex|Invoke-Expression|DownloadString|DownloadData|DownloadFile|FromBase64String|iwr|irm|Invoke-(?:WebRequest|RestMethod)|Reflection\.Assembly|Start-BitsTransfer)\b", re.I)
_PS_SHAPE = re.compile(r"\$\w+\s*=|New-Object|\[System\.|\[Convert\]|-join|Net\.WebClient|\|\s*iex", re.I)
_PY = re.compile(r"(?m)^[ \t]*(?:import|from)[ \t]+\w+")
_PY_ACTS = re.compile(r"\bexec\s*\(|\bsubprocess\b|os\.(?:system|popen)|\burlopen\s*\(|\bmarshal\.loads")
_JS = re.compile(r"\beval\b|\bnew Function\b|child_process|WScript\.|ActiveXObject", re.I)
_JS_SHAPE = re.compile(r"\bfetch\s*\(|\batob\s*\(|\brequire\s*\(|XMLHttpRequest|fromCharCode|\bvar\s+\w+\s*=|=>", re.I)


def script(text: str) -> str:
    """The extension of a script that does something, or an empty text: an ordinary description is not one."""
    from . import lure
    head = text[:256 * 1024]
    if len(head.strip()) < 24:
        return ""
    if _PHP.search(head) and _PHP_ACTS.search(head):
        return "php"
    if _TAGGED.search(head) and (_HOST.search(head) or _PAGE.search(head)):
        return "hta" if _HOST.search(head) else "html"
    if head.startswith(("#!/bin/", "#!/usr/bin/")):
        return "sh" if "python" not in head[:40] else "py"
    if _PS.search(head) and _PS_SHAPE.search(head):
        return "ps1"
    if _PY.search(head) and _PY_ACTS.search(head):
        return "py"
    if lure.judge(head[:lure.MAX_COMMAND])[0] == "high":
        return lure.extension(head).lstrip(".") or "txt"
    return "js" if _JS.search(head) and _JS_SHAPE.search(head) else ""


def as_script(b: bytes) -> tuple[str, bytes] | None:
    """(extension, text) when the bytes start with the text of a script; what comes after it is left out."""
    if b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = b[:MAX_SCRIPT].decode("utf-16", "ignore")
    elif len(b) >= 48 and all(9 <= c < 127 for c in b[0:48:2]) and not any(b[1:48:2]):
        text = b[:MAX_SCRIPT // 2 * 2].decode("utf-16-le", "ignore")
    elif len(b) >= 24 and all(32 <= c < 127 or c in (9, 10, 13) for c in b[:24]):
        text = b[:MAX_SCRIPT].decode("latin-1")
    else:
        return None
    m = re.match(r"[\t\r\n\x20-\x7e\xa0-\xff]+", text)
    text = m.group(0) if m else ""
    ext = script(text)
    return (ext, text.encode("utf-8")) if ext else None


_TEXT = re.compile(rb"[\t\r\n\x20-\x7e]{24,}")
_WIDE = re.compile(rb"(?:[\t\r\n\x20-\x7e]\x00){24,}")
_OPENS = re.compile(rb"<(?:script|hta:application)\b|<\?php\b", re.I)


def _scripts(where: str, b: bytes, whole: bool) -> Iterator[tuple[str, bytes, str]]:
    """The scripts written in a block; in a ``whole`` file only the ones that open with a mark a program looks for."""
    if not whole:
        for rx in (_TEXT, _WIDE):
            for m in itertools.islice(rx.finditer(b[:MAX_SCRIPT * 4]), MAX_RUNS):
                got = as_script(m.group(0))
                if got:
                    yield where, got[1], got[0]
    m = _OPENS.search(b)
    if m:
        raw = b[m.start():m.start() + MAX_SCRIPT]
        close = raw.find(b"?>") + 2 if raw[:2] == b"<?" else raw.lower().rfind(b"</script>") + 9
        raw = raw[:close] if close > 8 else (_TEXT.match(raw) or m).group(0)
        ext = script(raw.decode("latin-1"))
        if ext:
            yield f"{where}, at {m.start():#x}", raw, ext


# --- text between marks ----------------------------------------------------------------------------------------------------------------

_RUN = re.compile(rb"[\x21-\x7e]{80,}(?:\r?\n[\x21-\x7e]{1,}){0,2000000}")
_HEAD = re.compile(rb"TV[opqrn][A-Za-z0-9+/]|UEsDB|UmFyIR|N3q8rx|H4sI|f0VMR|0M8R4K|JVBERi|IyEv")
_HEX = re.compile(rb"(?:4d5a[0-9a-f]{4}|504b0304|7f454c46|52617221|377abcaf|1f8b08)[0-9a-f]{100}", re.I)
_LETTERS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _decoded(run: bytes) -> tuple[bytes, str] | None:
    """Base64 from its first letter on; up to two symbols that stand for letters missing in it are put back."""
    look = run[:1 << 18]
    count = {c: look.count(bytes([c])) for c in set(look)}
    odd = sorted((c for c, n in count.items() if c not in _LETTERS and c != 0x3D and n >= max(4, len(look) // 400)), key=lambda c: -count[c])[:2]
    gone = [c for c in _LETTERS if c not in count] or [0x41]
    said, best = "", run
    if odd:
        if len(gone) > 12:                                                 # too short to tell which letters are missing
            gone = [0x41]
        ways = list(itertools.permutations(gone, len(odd))) or [(gone[0],)]
        from . import stego
        for way in ways[:200]:
            table = bytes.maketrans(bytes(odd[:len(way)]), bytes(way))
            head = _b64(run[:1 << 12].translate(table))
            if head and stego.identify(head + bytes(0x400)):
                best = run.translate(table)
                said = " with " + " and ".join(f"{chr(a)!r} in place of {chr(z)!r}" for a, z in zip(odd, way))
                break
        else:
            return None
    raw = _b64(best)
    return (raw, said) if raw else None


def _b64(text: bytes) -> bytes:
    m = re.match(rb"[A-Za-z0-9+/]+", text)
    n = len(m.group(0)) if m else 0
    if n < 32:
        return b""
    try:
        return base64.b64decode(text[:n // 4 * 4] + ((text[n // 4 * 4:n] + b"==")[:4] if n % 4 > 1 else b""))
    except (binascii.Error, ValueError):
        return b""


def _readable(text: bytes, at: int) -> int:
    """Where the Base64 of a text starts when its mark is written with the same letters (``FACTJHA9…``): the first place that reads as text."""
    for i in range(at, at + 33):
        raw = _b64(text[i:i + 64])
        if len(raw) >= 24 and (all(32 <= c < 127 or c in (9, 10, 13) for c in raw) or not any(raw[1::2]) and all(9 <= c < 127 for c in raw[::2])):
            return i
    return at


def marked(b: bytes, keys: list[tuple[str, bytes]]) -> Iterator[tuple[str, bytes, str]]:
    """(how, payload, kind) of the files and scripts written as text in it."""
    from . import stego

    def judged(raw: bytes) -> tuple[str, bytes] | None:
        got = stego.identify(raw)
        if got and got[0] != "script":
            return got[0], raw[:got[1]]
        return as_script(raw)

    left = 200                                                             # decodings in all: the file can be all text
    for m in itertools.islice(_RUN.finditer(b), MAX_RUNS):
        run = m.group(0).replace(b"\r", b"").replace(b"\n", b"")
        for way, text in (("", run), (" written backwards", run[::-1])):
            heads = [x.start() for x in itertools.islice(_HEAD.finditer(text), 4)]
            plain = re.search(rb"[A-Za-z0-9+/]{80,}", text)
            first = _readable(text, plain.start()) if plain else 0
            for at in dict.fromkeys([*heads, *([plain.start(), first] if plain else [])]):
                if left <= 0:
                    return
                left -= 1
                got = _decoded(text[at:]) if at in heads else (_b64(text[at:]), "")
                if not got or not got[0]:
                    continue
                raw, said = got
                how = f"Base64{said}{way}, at {m.start():#x}"
                hit = judged(raw)
                if hit:
                    yield how, hit[1], hit[0]
                    continue
                for step, out in stego._decodings(raw, keys):
                    hit = judged(out)
                    if hit:
                        yield f"{how}, then {step}", hit[1], hit[0]
                        break
                else:
                    packed = deflated(raw, keys)
                    if packed:
                        yield f"{how}, then {packed[0]}", packed[1], packed[2]
            x = _HEX.search(text)
            if x:
                digits = re.match(rb"[0-9a-fA-F]+", text[x.start():]).group(0)      # type: ignore[union-attr]
                hit = judged(bytes.fromhex(digits[:len(digits) // 2 * 2].decode()))
                if hit:
                    yield f"hexadecimal{way}, at {m.start():#x}", hit[1], hit[0]


# --- a program compressed without a header -----------------------------------------------------------------------------------------------

_MARK = b"\xff\x89\xad\x4a"                                                # LausivLoader: then a length, and the data
MAX_KEY_BESIDE = 32


def _starts_program(raw: bytes) -> bool:
    try:
        return zlib.decompressobj(-15).decompress(raw[:512], 64)[:2] == b"MZ"
    except zlib.error:
        return False


def deflated(b: bytes, keys: list[tuple[str, bytes]]) -> tuple[str, bytes, str] | None:
    """(how, program, kind) of a program in raw DEFLATE, alone or under XOR: at the start of the block, or after the mark and its length. The
    key is one byte, one the case knows, or what goes right before the data. DEFLATE opens almost anything, so only a whole program counts."""
    from . import stego
    from .resolve import padkey
    at = b.find(_MARK)
    places = [("", b, 0)]
    if at >= 0:
        rest = b[at + 4:]
        places = [(f"after the mark ff 89 ad 4a at {at:#x}, ", rest, 0)]
        for fmt in ("<I", ">I"):
            n = struct.unpack_from(fmt, rest)[0] if len(rest) > 8 else 0
            if 32 <= n <= len(rest) - 4:
                places = [(f"after the mark ff 89 ad 4a at {at:#x} and its length {n}, ", rest[4:], n), *places]
    for said, body, size in places:
        tries: list[tuple[str, bytes, bytes]] = [("", b"", body)]
        tries += [(f"XOR key {name}, then ", key, body) for name, key in keys if key]
        tries += [(f"XOR 0x{k:02x}, then ", bytes([k]), body) for k in range(1, 256)]
        if at >= 0:
            tries += [(f"XOR with the {n} bytes before it ({body[:n].hex(' ')}), then ", body[:n], body[n:]) for n in range(1, MAX_KEY_BESIDE + 1)]
        for step, key, data in tries:
            head = data[:512]
            if len(data) < 64 or not _starts_program(stego._xor(head, key) if key else head):
                continue
            data = data[:size] if size else data
            try:
                out = zlib.decompressobj(-15).decompress(padkey.xor(data, key) if key else data, MAX_INFLATED)
            except zlib.error:
                continue
            got = stego.identify(out)
            if got and got[0] == "exe":
                return f"{said}{step}raw DEFLATE", out[:got[1]], "exe"
    return None


# --- all of it -------------------------------------------------------------------------------------------------------------------------

def _low_bits(b: bytes) -> bytes:
    """The lowest bit of each 16-bit sample of a WAV, packed."""
    import numpy as np
    for t, at, to in chunks(b)[0]:
        if t == b"data":
            a = np.frombuffer(b[at:at + (min(to - at, MAX_PART) // 2 * 2)], dtype="<u2")
            return np.packbits((a & 1).astype(np.uint8)).tobytes()
    return b""


def find(b: bytes, strings: list[Any] | None = None) -> tuple[str, bytes, str] | None:
    """(how, payload, kind) of the first file or script left in it, outside of its pixels, or None."""
    from . import stego
    from .resolve import padkey
    keys = stego._keys(list(strings or []))
    look = b if len(b) <= MAX_LOOK else b[:MAX_LOOK // 2] + b[-(MAX_LOOK // 2):]
    stop = stego.image_end(b) or end(b)
    blocks = parts(b)
    tail = b[stop:stop + MAX_PART] if stop and len(b) - stop >= MIN_TAIL else b""
    if tail:
        blocks.insert(0, (f"after its end (offset {stop:#x})", tail))
    if b[:4] == b"RIFF" and b[8:12] == b"WAVE":
        blocks.append(("the lowest bit of the samples", _low_bits(b)))
    for where, body in blocks:
        start = body.lstrip(b"\0")
        for off in dict.fromkeys((0, len(body) - len(start))):
            for how, out in stego._decodings(body[off:], keys):
                got = stego.identify(out)
                if got and got[0] != "script":
                    return f"{where}: {how}", out[:got[1]], got[0]
        if where not in ("the samples", "the box mdat", "the lowest bit of the samples") and (packed := deflated(body, keys)):
            return f"{where}: {packed[0]}", packed[1], packed[2]
        for spot, payload, ext in _scripts(where, body, whole=len(body) > MAX_SCRIPT * 4 or where in ("the samples", "the box mdat")):
            return spot, payload, ext
        for how, payload, ext in marked(body, keys):
            return f"{where}: {how}", payload, ext
    for at, size in padkey.programs(look, 1):
        return f"in the middle of the file, at {at:#x}", look[at:at + size], "exe"
    for how, payload, ext in marked(look, keys):
        return how, payload, ext
    for spot, payload, ext in _scripts("in the middle of the file", look, whole=True):
        return spot, payload, ext
    if len(tail) >= padkey.MIN_SIZE:
        got_key = padkey.find(tail)
        if got_key:
            key, plain = got_key
            for at, size in padkey.programs(plain, 1):
                return (f"after its end (offset {stop:#x}): XOR with a {len(key)}-byte key that its zero padding gives away ({key.hex(' ', 4)})",
                        plain[at:at + size], "exe")
    return None
