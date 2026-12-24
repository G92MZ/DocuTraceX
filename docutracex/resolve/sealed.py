"""Programs sealed by a loader next to the key that opens them: everything needed is in the file, and each step proves itself.

- **Half bytes** (a loader in Rust): the data is kept one half byte per byte, so its entropy is that of text. Joined, it is a
  container (magic, version, salt, nonce) under ChaCha20-Poly1305; the key comes from Argon2id over the 32 bytes that go before
  it. The authentication tag tells that the key is the right one.
- **A certificate that is not one**: base64 between BEGIN CERTIFICATE lines, but not an X.509. What it holds is under
  AES-256-CTR; the key follows it, split in two halves.
- **Sections under ChaCha20**: a protector encrypts each section of the program and keeps the keys, split in the same way, in
  the section of its own code. The program comes out with its sections in clear.

Nothing runs. A result counts only when the tag fits or a well-formed program comes out."""

from __future__ import annotations

import base64
import binascii
import re
import struct
import zlib
from typing import Any

MAX_SIZE = 64 * 1024 * 1024
MAX_OUT = 128 * 1024 * 1024
_MAGIC = b"LECE\x01"
_HALVES = bytes(h for b in _MAGIC for h in (b >> 4, b & 15))
_NOT_HALF = re.compile(rb"[\x10-\xff]")
_PEM = re.compile(rb"-----BEGIN CERTIFICATE-----([A-Za-z0-9+/=\s]{4096,})-----END CERTIFICATE-----\r?\n?")


def _inflate(data: bytes) -> bytes:
    """Raw deflate undone, when that is what it is."""
    try:
        d = zlib.decompressobj(-15)
        out = d.decompress(data, MAX_OUT)
        return out if d.eof and len(out) > len(data) // 2 else data
    except zlib.error:
        return data


def half_bytes(data: bytes, limit: int = 8) -> list[dict[str, Any]]:
    """What the containers kept in half bytes hold: ``{"at", "data", "key", "size"}``."""
    out: list[dict[str, Any]] = []
    at = data.find(_HALVES)
    while at >= 0 and len(out) < limit:
        m = _NOT_HALF.search(data, at)
        end = m.start() if m else len(data)
        got = _container(data, at, end) if end - at > 256 else None
        if got:
            out.append({"at": at, **got})
        at = data.find(_HALVES, end)
    return out


def _container(data: bytes, at: int, end: int) -> dict[str, Any] | None:
    from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    except ImportError:                       # cryptography before 44
        return None
    half = data[at:end - (end - at) % 2]
    box = bytes(a << 4 | b for a, b in zip(half[::2], half[1::2]))
    salt, nonce, sealed = box[5:21], box[21:33], box[33:]
    for back in (40, 32):                     # the key has 8 more bytes behind it, or nothing
        secret = data[max(0, at - back):at][:32]
        if len(secret) < 32:
            continue
        try:
            key = Argon2id(salt=salt, length=32, iterations=3, lanes=1, memory_cost=65536).derive(secret)
        except UnsupportedAlgorithm:
            return None
        for cut in range(5):                  # what follows the data can look like more half bytes
            try:
                plain = ChaCha20Poly1305(key).decrypt(nonce, sealed[:len(sealed) - cut], None)
            except InvalidTag:
                continue
            return {"data": _inflate(plain), "key": secret.hex(), "size": len(box) - cut}
    return None


def _joined(a: bytes, b: bytes) -> bytes:
    """A key kept in two halves: the first one turned three bits, less the second one."""
    return bytes((((x >> 3) | (x << 5) & 255) - y) & 255 for x, y in zip(a, b))


def certificate(data: bytes) -> dict[str, Any] | None:
    """The program inside a certificate that is not one."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    from .padkey import pe_size
    for m in _PEM.finditer(data):
        tail = data[m.end():m.end() + 80]
        if len(tail) < 80:
            continue
        try:
            sealed = base64.b64decode(re.sub(rb"\s", b"", m[1]), validate=True)
        except (binascii.Error, ValueError):
            continue
        for key in (_joined(tail[:32], tail[32:64]), tail[:32]):
            c = Cipher(algorithms.AES(key), modes.CTR(tail[64:80])).decryptor()
            if c.update(sealed[:2]) != b"MZ":
                continue
            plain = b"MZ" + c.update(sealed[2:])
            if pe_size(plain):
                return {"at": m.start(), "data": plain, "key": key.hex(), "nonce": tail[64:80].hex()}
    return None


def _sections(data: bytes) -> tuple[int, list[tuple[int, int, int, int, int]]]:
    """(offset of the entry point's section in the list, [(virtual address, virtual size, raw offset, raw size, flags)])."""
    e = struct.unpack_from("<I", data, 0x3C)[0]
    n, opt = struct.unpack_from("<H", data, e + 6)[0], struct.unpack_from("<H", data, e + 20)[0]
    start = struct.unpack_from("<I", data, e + 40)[0]
    out, own = [], -1
    for i in range(min(n, 96)):
        vs, va, rs, raw, *_x, flags = struct.unpack_from("<IIIIIIHHI", data, e + 24 + opt + 40 * i + 8)
        out.append((va, vs, raw, rs, flags))
        if va <= start < va + max(vs, rs):
            own = i
    return own, out


def _chacha(key: bytes, nonce: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    return Cipher(algorithms.ChaCha20(key, b"\0\0\0\0" + nonce), None).decryptor().update(data)


def sections(data: bytes) -> dict[str, Any] | None:
    """The program with its sections in clear, when a protector left the keys split in its own section."""
    if data[:2] != b"MZ" or len(data) > MAX_SIZE:
        return None
    try:
        own, secs = _sections(data)
    except struct.error:
        return None
    others = [i for i, (_va, _vs, raw, rs, _f) in enumerate(secs) if i != own and rs >= 512 and raw + rs <= len(data)]
    if own < 0 or not others:
        return None
    raw, size = secs[own][2], min(secs[own][3], 1 << 16)
    code = data[raw:raw + size]
    # the keys of the data: two halves of 32 bytes and a nonce of 12, whose last byte changes with each section
    zeros = lambda k, n, i: _chacha(k, n, data[secs[i][2]:secs[i][2] + 64]).count(0)  # noqa: E731
    first = next(((o, k) for o in range(0, len(code) - 76, 4)
                  if len(set(code[o:o + 76])) > 48
                  for k in (_joined(code[o:o + 32], code[o + 32:o + 64]),)
                  if any(zeros(k, _turned(code[o + 64:o + 76], t), i) >= 24 for i in others[-3:] for t in range(3))), None)
    if not first:
        return None
    # the code has a key of its own, laid out in the same way just before the one of the data
    pairs = [(_joined(code[o:o + 32], code[o + 32:o + 64]), code[o + 64:o + 76])
             for o in (first[0] - 76, first[0], first[0] + 76) if 0 <= o <= len(code) - 76]
    out, opened = bytearray(data), []
    for i in others:
        _va, _vs, r, rs, _f = secs[i]
        sealed = data[r:r + rs]
        best = max(((_chacha(k, _turned(n, t), sealed), k, t) for k, n in pairs for t in range(4)), key=lambda x: x[0].count(0))
        if best[0].count(0) > max(sealed.count(0), rs // 256) + rs // 64:
            out[r:r + rs] = best[0]
            opened.append({"section": i, "key": best[1].hex(), "size": rs})
    return {"data": bytes(out), "sections": opened} if opened else None


def _turned(nonce: bytes, t: int) -> bytes:
    return nonce[:11] + bytes([nonce[11] ^ t])
