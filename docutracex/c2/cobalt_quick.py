"""Can this object carry a Cobalt Strike configuration at all?

``1768.py`` and dissect.cobaltstrike each run in a process of their own, and the first one up to four times: about
a second for every ordinary program, minutes for an installer with hundreds of them. Everything both look for
leaves a mark that can be checked on the whole file at once, most of it whatever the XOR key is: with the same key
on every byte, two neighbours XOR-ed together give the same value as before the encoding (and with a key of N
bytes, two bytes N apart do).

``possible`` answers False only when none of those marks is there, so skipping the tools loses nothing:

* the header of the configuration, or of the "alternative" one, under any one-byte key;
* the RSA key every beacon carries, under any one-byte key or a repeating one of 4 to 16 bytes (the certificate a
  program is signed with has the same bytes: that part of the file does not count);
* the layers either tool removes first: the XOR chain, the 4-byte key of the ``.data`` section, Artifact Kit, the
  ``transform-obfuscate`` settings of 4.11 and the guardrails of 4.8;
* shellcode at the start of the file.
"""

from __future__ import annotations

import re
import struct
from collections.abc import Iterator

MAX_SIZE = 16 * 1024 * 1024               # larger: not worth it, the tools run as always

_HEADER = b"\x00\x01\x00\x01\x00\x02"
_ALTERNATIVE = b"\x00\x65\x00\x07\x00\x02\x00"
_OID = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"                                    # rsaEncryption
_PUBKEY = (b"\x30\x81\x9f\x30\x0d" + _OID + b"\x05\x00\x03\x81\x8d\x00\x30\x81\x89\x02\x81\x81\x00")
_GUARDS = tuple(bytes(b ^ 0x8A for b in s) for s in (
    b"\x00\x05\x00\x01\x00\x02", b"\x00\x06\x00\x01\x00\x02", b"\x00\x07\x00\x01\x00\x02", b"\x00\x08\x00\x02\x00\x04"))
# three or four 16-bit flags, two sizes, then the kind of obfuscation (0-4) and the length of its key
_EVASION = tuple(re.compile(rb"(?=(?:[\0\1]\0){%d}%s(?!.{4}\0{4}).{8}[\0-\4]\0{3}..\0\0)" % (n, gap), re.S)
                 for n, gap in ((3, b""), (4, b".{4}")))


def lag(b: bytes, n: int) -> bytes:
    """b[i] ^ b[i + n] for every i."""
    m = len(b) - n
    if m <= 0:
        return b""
    return (int.from_bytes(b[:m], "little") ^ int.from_bytes(b[n:], "little")).to_bytes(m, "little")


def _all(hay: bytes, needle: bytes, limit: int = 100000) -> Iterator[int]:
    i = hay.find(needle)
    while i >= 0 and limit:
        yield i
        limit -= 1
        i = hay.find(needle, i + 1)


def _is_pe(b: bytes) -> bool:
    if b[:2] != b"MZ" or len(b) < 0x40:
        return False
    e = struct.unpack_from("<I", b, 0x3C)[0]
    return b[e:e + 2] == b"PE"


def _layout(data: bytes) -> tuple[list[tuple[int, int]], tuple[int, int]]:
    """([(offset, size) of each section], (offset, size) of the certificates) from the PE header."""
    e = struct.unpack_from("<I", data, 0x3C)[0]
    try:
        count, opt = struct.unpack_from("<H", data, e + 6)[0], struct.unpack_from("<H", data, e + 20)[0]
        plus = struct.unpack_from("<H", data, e + 24)[0] == 0x20B
        cert = struct.unpack_from("<II", data, e + 24 + (112 if plus else 96) + 4 * 8)
        secs = [struct.unpack_from("<II", data, e + 24 + opt + 40 * i + 16)[::-1] for i in range(min(count, 96))]
    except struct.error:
        return [], (0, 0)
    return [(o, n) for o, n in secs if n and o < len(data)], cert


def _chain(b: bytes) -> bool:
    """[key][length ^ key][data], each dword XOR-ed with the one before: a program (or a beacon) under it."""
    head = b[:0x1000 + 40]
    a, c = lag(head, 8), lag(head, 4)
    for i in range(1, min(0x1000, len(head) - 24)):
        start = a[i:i + 4] + c[i + 8:i + 20]
        if b"MZ" not in start:
            continue
        if b"MZRE" in start or b"MZAR" in start:
            return True
        if start.lstrip(b"\x90")[:2] == b"MZ":
            n = struct.unpack_from("<I", b, i)[0] ^ struct.unpack_from("<I", b, i + 4)[0]
            body = b[i + 8:i + 8 + n]
            if _is_pe((a[i:i + 4] + lag(body, 4)).lstrip(b"\x90")):
                return True
    return False


def _xor4(b: bytes, key: bytes) -> bytes:
    k = (key * (len(b) // 4 + 1))[:len(b)]
    return (int.from_bytes(b, "little") ^ int.from_bytes(k, "little")).to_bytes(len(b), "little")


def _data_payload(b: bytes) -> bool:
    """[type][size][4-byte key][id][payload ^ key] at the start of a section: a program or a stager under it."""
    for at in (0, 0x20):
        if len(b) < at + 16:
            break
        _kind, size, key, _id = struct.unpack_from("<4I", b, at)
        if not size or size > len(b) - at - 16:
            continue
        dec = _xor4(b[at + 16:at + 16 + min(size, 0x1000)], struct.pack("<I", key))
        if 0 <= dec.find(b"MZ") < 0x20 or b"hwini" in dec or b"hws2_" in dec or (dec[:1] == b"\xfc" and size < 0x1000):
            return True
    return False


def _nonce(data: bytes) -> bool:
    """[nonce][size ^ nonce][encoded] in the first KB, the size being what is left of the file."""
    n = len(data)
    return any(struct.unpack_from("<I", data, i)[0] ^ struct.unpack_from("<I", data, i + 4)[0] == n - i - 8
               for i in range(min(1040, n - 512)))           # (a configuration alone is 4 KB)


def _artifact_kit(data: bytes, depth: int = 0) -> bool:
    """A dword with its own offset + 16, the size of a payload and its 4-byte key. Tables of offsets look like
    that too: the payload has to be one of the other layers (a configuration under a 4-byte key is seen as such)."""
    for w in range((len(data) >> 16) + 1):
        lo, hi = max(0, (w << 16) - 16), (w + 1 << 16) - 16
        pat = bytes((w, 0))
        i = data.find(pat, lo + 2, hi + 4)
        while i >= 0:
            p = i - 2
            size = struct.unpack_from("<I", data, p + 4)[0] if p + 20 < len(data) else 0
            if size and data[p] | data[p + 1] << 8 | w << 16 == p + 16:
                inner = _xor4(data[p + 20:p + 20 + size], data[p + 8:p + 12])
                if _nonce(inner) or _obfuscated(inner) or (depth < 3 and _is_pe(inner) and _artifact_kit(inner, depth + 1)):
                    return True
            i = data.find(pat, i + 1, hi + 4)
    return False


def _obfuscated(data: bytes) -> bool:
    """The settings of ``transform-obfuscate`` (4.11): sizes that add up."""
    for rx, sizes, length in zip(_EVASION, (6, 12), (14, 20)):
        for m in rx.finditer(data):
            i = m.start()
            if i + length + 16 > len(data):
                break
            top, payload = struct.unpack_from("<II", data, i + sizes)
            _kind, key, original, inner = struct.unpack_from("<4I", data, i + length)
            if ((key == 0 or 8 <= key <= 2048) and inner and original and payload - 16 - key == inner
                    and top >= max(original, inner)):
                return True
    return False


def _guardrails(data: bytes, near: bytes) -> bool:
    """The masked guardrail settings, mirrored on the configuration they follow (``near``: lag 1)."""
    for p in _all(near, b"\x8a", limit=1 << 30):
        if p >= 5 and p + 7 <= len(data) and data[p - 2] ^ data[p + 3] == 0x8A:
            if bytes(x ^ y for x, y in zip(data[p - 5:p + 1][::-1], data[p + 1:p + 7])) in _GUARDS:
                return True
    return False


def possible(data: bytes) -> bool:
    if len(data) > MAX_SIZE:
        return True
    if len(data) < 64:
        return False
    pe = _is_pe(data)
    if data[:4] == b"MDMP" or (data[:1] == b"\x90" and data.lstrip(b"\x90")[:2] == b"MZ"):
        return True
    if b"hwini" in data[:0x1000] or b"hws2_" in data[:0x1000] or (data[:1] == b"\xfc" and len(data) < 0x1000):
        return True
    near = lag(data, 1)
    if lag(_HEADER, 1) in near or lag(_ALTERNATIVE, 1) in near:
        return True
    secs, cert = _layout(data) if pe else ([], (0, 0))
    for i in _all(near, lag(_OID, 1)):
        if not (data.startswith(_OID, i) and cert[0] <= i < cert[0] + cert[1]):
            return True
    if _nonce(data) or _guardrails(data, near) or _artifact_kit(data) or _obfuscated(data):
        return True
    if any(_chain(data[o:o + n]) or _data_payload(data[o:o + n]) for o, n in secs) if pe else _chain(data):
        return True
    return any(lag(_PUBKEY, n) in lag(data, n) for n in range(4, 17))
