"""A .NET crypter of 2025-26, opened to the program it carries: the one that brings Formbook, DarkCloud, Agent Tesla or Remcos in an
"invoice" of a megabyte.

What it does, layer by layer:

1. The program is a WPF or Windows Forms application with code of its own that does nothing. A resource that says to be a ``.json`` or a
   ``.png`` holds a DLL under AES, with a key made from a *number* (``strdec._derived``).
2. That DLL is behind .NET Reactor, with its methods taken out (``reactor``, ``necrobit``). Among what Reactor hides there is a sealed
   resource: PBKDF2 of a text of the program, AES and an HMAC-SHA256 that says when the password is the right one (:func:`unseal`). It
   is the injector.
3. What it injects is not in the DLL but in the first program: cut in pieces, inside a series of pictures with a number at the end of
   their names (:func:`gather`), under AES-ECB with a key kept in the DLL (:func:`open_pictures`).
4. Together they are a list of names and values (:func:`settings`): the program in ``%MainFile%`` and how the crypter was set up:
   where it installs itself, whether it looks for a virtual machine, how long it waits.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import struct
import zlib
from typing import Any

MAX_ROUNDS = 90_000_000                      # of SHA-1, for all the passwords tried on a file
MAX_PLAIN = 96 * 1024 * 1024
WORDS = {"%Installation%": "installs itself", "%InstallationReg%": "Run key", "%InstallationKey%": "Run value",
         "%InstallationFolder%": "folder", "%InstallationFileName%": "file name", "%StartupFolder%": "copies itself to the Startup folder",
         "%Hidden%": "hides its files", "%StartupPersist%": "puts its autorun back if it is removed",
         "%InjectionPersist%": "injects again if the process is closed", "%Melt%": "deletes the first file",
         "%Message%": "shows a message", "%MessageTitle%": "title of the message", "%MessageBody%": "text of the message",
         "%VM%": "stops in a virtual machine", "%SB%": "stops in a sandbox", "%Compress%": "compressed", "%Delay%": "waits (seconds)",
         "%FilesNum%": "more files inside", "%WatchDogName%": "watchdog"}


# --- the sealed resource -------------------------------------------------------------------------------------
def _aes(key: bytes, mode: Any, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    return Cipher(algorithms.AES(key), mode).decryptor().update(data)


def _unpad(b: bytes) -> bytes:
    n = b[-1] if b else 0
    return b[:-n] if 1 <= n <= 16 and b.endswith(bytes([n]) * n) else b


def _gunzip(b: bytes) -> bytes | None:
    """The text of a GZip that is whole and no larger than ``MAX_PLAIN``: a few kilobytes can open into gigabytes."""
    z = zlib.decompressobj(31)
    try:
        out = z.decompress(b, MAX_PLAIN)
    except zlib.error:
        return None
    return out if z.eof else None


def _sealed_once(d: bytes, dk: bytes) -> bytes | None:
    """``[4][salt 16][nonce 8][AES-CTR, GZip …][HMAC 32]``, the HMAC over all that comes before it."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if not hmac.compare_digest(hmac.new(dk[32:], d[:-32], "sha256").digest(), d[-32:]):
        return None
    out = Cipher(algorithms.AES(dk[:32]), modes.CTR(d[20:28] + bytes(8))).decryptor().update(d[28:-32])
    return _gunzip(out) if out[:2] == b"\x1f\x8b" else out


def _sealed_twice(d: bytes, dk: bytes) -> bytes | None:
    """``[4]`` and two boxes ``[salt or nothing][IV 16][AES-CBC …][HMAC 32]``: the first one (80 bytes) holds the keys of the second."""
    from cryptography.hazmat.primitives.ciphers import modes
    if len(d) < 212 or not hmac.compare_digest(hmac.new(dk[32:], d[4:116], "sha256").digest(), d[116:148]):
        return None
    keys = _unpad(_aes(dk[:32], modes.CBC(d[20:36]), d[36:116]))
    body = d[148:]
    if len(keys) < 64 or len(body[16:-32]) % 16 or not hmac.compare_digest(hmac.new(keys[32:64], body[:-32], "sha256").digest(), body[-32:]):
        return None
    out = _unpad(_aes(keys[:32], modes.CBC(body[:16]), body[16:-32]))
    return _gunzip(out) if out[:2] == b"\x1f\x8b" else out


def rounds_of(methods: list[dict[str, Any]]) -> list[int]:
    """The rounds of PBKDF2 the program may use: the numbers of the class that calls it and of those who call that class."""
    kinds = {str(m["method"]).split("::")[0] for m in methods if any("Rfc2898DeriveBytes" in c for c in m["calls"])}
    near = [m for m in methods if str(m["method"]).split("::")[0] in kinds or any(c.split("::")[0] in kinds for c in m["calls"])]
    return sorted({n for m in near for n in m.get("_ints") or [] if 1000 <= n <= 2_000_000}, reverse=True)[:12]


def unseal(blob: bytes, passwords: list[str], rounds: list[int]) -> tuple[bytes, str] | None:
    """(what a sealed resource holds, how) with the right one of the program's strings: its own HMAC tells."""
    if len(blob) < 100 or not rounds:
        return None
    left = MAX_ROUNDS
    words = sorted(dict.fromkeys(p for p in passwords if 1 <= len(p) <= 64), key=lambda p: (not p.isdigit(), len(p) < 6))
    for d in (blob, blob[4:]) if struct.unpack_from("<I", blob)[0] == len(blob) - 4 else (blob,):
        for word in words:
            for n in rounds:
                left -= 4 * n
                if left < 0:
                    return None
                dk = hashlib.pbkdf2_hmac("sha1", word.encode(), d[4:20], n, 64)
                for form, how in ((_sealed_once, "AES-256 CTR"), (_sealed_twice, "AES-256 CBC")):
                    if out := form(d, dk):
                        return out, f'{how}, key PBKDF2("{word[:24]}", {n} rounds), its HMAC-SHA256 checked'
    return None


# --- a resource against its next byte --------------------------------------------------------------------------
def chained(d: bytes, words: list[str]) -> tuple[bytes, str] | None:
    """``b[i] = (b[i] ^ key[i]) - b[i + 1]``, in place and one step too many (the first byte twice), with a text of the program as the
    key: the loop of the crypters that keep the payload in a ``byte[]`` resource, one byte longer than the program."""
    n = len(d)
    if n < 1024:
        return None
    for word in dict.fromkeys(words):
        k = word.encode("utf-8", "replace")
        if not 4 <= len(k) <= 64:
            continue
        one = ((d[1] ^ k[1 % len(k)]) - d[2]) & 255
        first = (((((d[0] ^ k[0]) - d[1]) & 255) ^ k[n % len(k)]) - one) & 255
        if bytes((first, one)) not in (b"MZ", b"\x1f\x8b"):
            continue
        key = (k * (n // len(k) + 1))[:n]
        out = bytearray(((a ^ b) - c) & 255 for a, b, c in zip(d, key, d[1:] + bytes([((d[0] ^ k[0]) - d[1]) & 255])))
        out[0] = first
        plain = bytes(out[:-1])
        lfanew = int.from_bytes(plain[0x3C:0x40], "little")
        if first == 0x1F:
            if (opened := _gunzip(plain)) is None:
                continue
            return opened, f'XOR and the next byte, key "{word[:24]}", GZip'
        if plain[lfanew:lfanew + 4] == b"PE\0\0":
            return plain, f'XOR and the next byte, key "{word[:24]}"'
    return None


# --- the pictures ---------------------------------------------------------------------------------------------
def _pixels(b: bytes) -> bytes | None:
    """The pixels of a 24-bit picture as the program reads them (``LockBits``: rows from the top, blue first)."""
    if b[:2] != b"BM" or len(b) < 54:
        try:
            import io

            from PIL import Image
            img = Image.open(io.BytesIO(b))
            if img.width * img.height > 1 << 22:
                return None
            pad = bytes(-3 * img.width % 4)
            raw = img.convert("RGB").tobytes("raw", "BGR")
            return b"".join(raw[i:i + 3 * img.width] + pad for i in range(0, len(raw), 3 * img.width))
        except Exception:  # noqa: BLE001  (not a picture Pillow knows)
            return None
    off, = struct.unpack_from("<I", b, 10)
    w, h, _planes, bits = struct.unpack_from("<iiHH", b, 18)
    row = (3 * w + 3) & ~3
    if bits != 24 or not 0 < w <= 4096 or not 0 < abs(h) <= 4096 or off + row * abs(h) > len(b):
        return None
    lines = [b[off + row * y:off + row * (y + 1)] for y in range(abs(h))]
    return b"".join(reversed(lines) if h > 0 else lines)


def gather(pictures: list[tuple[str, bytes]]) -> list[tuple[str, int, bytes]]:
    """``(name, how many, bytes)`` of each series of pictures that holds a file in pieces: names that end in 0, 1, 2…, the length of
    the piece in the first pixel and the piece from the third one on."""
    series: dict[str, dict[int, bytes]] = {}
    for name, b in pictures:
        # "foto1980": is it 0, 80 or 980? as many series as ways to read it; only the one with no gaps holds
        for i in range(1, 5):
            if len(name) > i and name[-i:].isdigit() and (i == 1 or name[-i] != "0"):
                series.setdefault(name[:-i], {})[int(name[-i:])] = b
    out: list[tuple[str, int, bytes]] = []
    for name, items in sorted(series.items(), key=lambda s: (-len(s[1]), len(s[0]))):
        if any(name.startswith(whole) for whole, _n, _d in out):              # "foto198" + "1" is a part of "foto19" + "81"
            continue
        if len(items) < 3 or sorted(items) != list(range(min(items), min(items) + len(items))) or min(items) > 1:
            continue
        pieces = []
        for i in sorted(items):
            px = _pixels(items[i])
            n = struct.unpack_from("<I", px)[0] if px and len(px) > 24 else 0
            if not px or not 16 <= n <= len(px) - 6:
                break
            pieces.append((n, px[6:6 + n + 15]))
        else:
            sizes = [n for n, _p in pieces]
            if len(set(sizes[:-1])) == 1 and sizes[-1] <= sizes[0]:
                out.append((name, len(items), b"".join(p for _n, p in pieces)))
    return out


def open_pictures(data: bytes, keys: list[bytes]) -> tuple[bytes, bytes] | None:
    """(the list of the crypter, its key) with one of the 16, 24 or 32-byte arrays of the case."""
    from cryptography.hazmat.primitives.ciphers import modes
    data = data[:len(data) & ~15]
    for key in dict.fromkeys(bytes(k) for k in keys if len(k) in (16, 24, 32)):
        if len(data) >= 32 and re.match(rb"[\x02-\xfe]\x0c[\x03-\x40]%[A-Z]", _aes(key, modes.ECB(), data[:16])):
            return _aes(key, modes.ECB(), data), key
    return None


def settings(d: bytes) -> dict[str, Any]:
    """The names and values: ``[twice how many]`` and, for each one, a text and a value with its type before it."""
    out: dict[str, Any] = {}

    def text(at: int) -> tuple[str, int]:
        size = shift = 0
        while True:
            b = d[at]
            at += 1
            size |= (b & 127) << shift
            shift += 7
            if not b & 128 or shift > 28:
                break
        return d[at:at + size].decode("utf-8", "replace"), at + size

    at = 1
    try:
        for _ in range(d[0] // 2):
            if d[at] != 0x0C:
                break
            name, at = text(at + 1)
            kind, at = d[at], at + 1
            if kind == 0x0C:
                out[name], at = text(at)
            elif kind == 0x02:
                n = struct.unpack_from("<I", d, at)[0]
                if n > len(d) - at - 4:
                    break
                out[name], at = d[at + 4:at + 4 + n], at + 4 + n
            elif kind == 0x00:
                out[name], at = bool(d[at]), at + 1
            elif kind == 0x07:
                out[name], at = struct.unpack_from("<i", d, at)[0], at + 4
            else:                                   # a type not seen yet: what follows cannot be placed
                break
    except (IndexError, struct.error):
        pass
    return out


def told(s: dict[str, Any]) -> list[str]:
    """The settings that say something, in words."""
    out = []
    for name, words in WORDS.items():
        v = s.get(name)
        if v is True:
            out.append(words)
        elif isinstance(v, (str, int)) and not isinstance(v, bool) and v not in ("", 0):
            out.append(f"{words}: {v}")
    return out
