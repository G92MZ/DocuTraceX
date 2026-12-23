"""Native downloaders whose strings are encrypted one by one in the program.

- **Latrodectus**: each string is a record in the writable data. Since 1.4, ``[size][IV][text]`` with AES-256-CTR and one
  key for all, which its decoder writes on the stack byte by byte; before, ``[seed][size ^ seed][text]``, XORed with a seed
  that grows by one per byte. The records are found by trying each position: only text comes out as text.

Everything is read from the bytes; nothing runs."""

from __future__ import annotations

import re
import struct
from typing import Any

_KEY = re.compile(rb"(?:\xc6\x44\x24[\x00-\x7f].|\xc6\x84\x24[\x00-\xff]{4}.){32}", re.S)      # mov byte [rsp+n], imm8 × 32
_EXPORTS = (b"extra\0", b"follower\0", b"run\0", b"scub\0")


def _sections(data: bytes) -> list[tuple[int, bytes]]:
    """(characteristics, bytes) of the sections of a PE."""
    e = struct.unpack_from("<I", data, 0x3C)[0]
    n, opt = struct.unpack_from("<H", data, e + 6)[0], struct.unpack_from("<H", data, e + 20)[0]
    out = []
    for i in range(min(n, 96)):
        size, raw = struct.unpack_from("<II", data, e + 24 + opt + 40 * i + 16)
        out.append((struct.unpack_from("<I", data, e + 24 + opt + 40 * i + 36)[0], data[raw:raw + size]))
    return out


def _text(raw: bytes) -> str:
    """The string a record holds (UTF-16 or one byte per character, ended by zero), or ""."""
    for enc, end in (("utf-16-le", b"\0\0"), ("ascii", b"\0")):
        if raw[-len(end):] != end or enc == "utf-16-le" and len(raw) % 2:
            continue
        try:
            s = raw[:-len(end)].decode(enc)
        except UnicodeDecodeError:
            continue
        if s and all(" " <= c <= "~" or c in "\r\n\t" for c in s):
            return s
    return ""


def _stack_keys(data: bytes) -> list[bytes]:
    out = []
    for m in _KEY.finditer(data):
        raw, key, i = m[0], bytearray(), 0
        while i < len(raw):
            step = 5 if raw[i + 1] == 0x44 else 8
            key.append(raw[i + step - 1])
            i += step
        out.append(bytes(key[:32]))
    return list(dict.fromkeys(out))[:8]


def latrodectus_strings(data: bytes) -> tuple[list[str], str]:
    """(strings, how) of the records in the writable sections."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    areas = [raw[:1 << 20] for flags, raw in _sections(data) if flags & 0x80000000]
    for key in [*_stack_keys(data), None]:
        out: list[str] = []
        for r in areas:
            i = 0
            while i < len(r) - 8:
                step, text = 2, ""
                if key:
                    n = struct.unpack_from("<H", r, i)[0]
                    if 1 < n <= 4096 and i + 18 + n <= len(r):
                        text = _text(Cipher(algorithms.AES(key), modes.CTR(r[i + 2:i + 18])).decryptor().update(r[i + 18:i + 18 + n]))
                        step = 18 + n
                else:
                    seed, size = struct.unpack_from("<IH", r, i)
                    n = (size ^ seed) & 0xFFFF
                    if 1 < n <= 4096 and i + 6 + n <= len(r):
                        text = _text(bytes(c ^ (seed + 1 + k) & 0xFF for k, c in enumerate(r[i + 6:i + 6 + n])))
                        step = 6 + n
                if text:
                    out.append(text)
                    i += step + step % 2
                else:
                    i += 2
        if len(out) >= 20:
            return out, "AES-256-CTR, key on the stack" if key else "XOR with a seed that grows by one per byte"
    return [], ""


def latrodectus(data: bytes) -> dict[str, Any] | None:
    if data[:2] != b"MZ" or len(data) > 4 * 1024 * 1024 or not (_KEY.search(data) or all(x in data for x in _EXPORTS)):
        return None
    strings, how = latrodectus_strings(data)
    form = next((s for s in strings if s.startswith("counter=%d&type=%d&guid=%s")), "")
    if not form:
        return None
    urls = list(dict.fromkeys(s for s in strings if re.fullmatch(r"https?://[\w.\-]+(?::\d+)?/[\w./\-]*", s)))
    after = strings[strings.index("front") + 1:] if "front" in strings else []
    campaign = next((s for s in after[:6] if re.fullmatch(r"[A-Za-z][\w\- ]{1,40}", s) and s not in ("POST", "GET")), "")
    key = next((b for a, b in zip(strings, strings[1:]) if a == "ERROR" and re.fullmatch(r"[\w+/=\-]{4,128}", b)), "")
    agent = next((s for s in strings if s.startswith("Mozilla/")), "")
    summary: dict[str, Any] = {k: v for k, v in (("C2", urls), ("Campaign", campaign), ("RC4 key of its traffic", key), ("User agent", agent),
                                                 ("Request", form), ("Strings", f"{len(strings)}: {how}")) if v}
    return {"family": "Latrodectus", "kind": "loader" if urls else "indicators", "method": how, "confidence": "high", "summary": summary,
            "c2": list(dict.fromkeys(re.sub(r"^https?://|[:/].*$", "", u) for u in urls)),
            "fields": {**{f"url {i}": u for i, u in enumerate(urls, 1)}, "campaign": campaign, "rc4_key": key, "user_agent": agent,
                       "strings": strings[:300]}}
