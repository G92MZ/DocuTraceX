"""Native loaders and implants whose settings are encrypted in the data of the program.

- **Latrodectus**: each string is a record in the writable data. Since 1.4, ``[size][IV][text]`` with AES-256-CTR and one
  key for all, which its decoder writes on the stack byte by byte; before, ``[seed][size ^ seed][text]``, XORed with a seed
  that grows by one per byte. The records are found by trying each position: only text comes out as text.
- **Bumblebee**: servers, port and botnet, each under RC4 with a key that is beside them.
- **PlugX**: a block of fixed-size fields under RC4; the key is the number before it, in hexadecimal.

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


# --- Bumblebee -------------------------------------------------------------------------------
_BEE_SLOT = 80                                                 # the key, the port and the botnet have this room each
_BEE_KEY = re.compile(rb"[!-~]{6,64}(?=\0{48,})")
_BEE_HOSTS = re.compile(rb"^(?:[\w.\-]{4,80}:\d{1,5},)*[\w.\-]{4,80}:\d{1,5}$")


def bumblebee(data: bytes) -> dict[str, Any] | None:
    """The settings are together in the writable data: the servers (4096 bytes), the RC4 key in clear, the port and the
    botnet, each encrypted apart with that key."""
    from .remcos import rc4
    if data[:2] != b"MZ" or len(data) > 16 * 1024 * 1024:
        return None
    for flags, raw in _sections(data):
        if not flags & 0x80000000:
            continue
        # what is before the key is encrypted, and can look like part of it: the slots start at a multiple of 8
        for key, at in ((raw[i:m.end()], i) for m in _BEE_KEY.finditer(raw) for i in range((m.start() + 7) & ~7, m.end() - 5, 8)):
            for start in (at - 4096, at + _BEE_SLOT, at + 3 * _BEE_SLOT, at - 1024, at - 2 * _BEE_SLOT - 4096):
                if start < 0 or not re.match(rb"[\w.\-]{4}", rc4(key, raw[start:start + 4])):
                    continue
                hosts = rc4(key, raw[start:start + 4096]).split(b"\0")[0]
                if not _BEE_HOSTS.match(hosts):
                    continue
                small = [rc4(key, raw[at + k * _BEE_SLOT:at + (k + 1) * _BEE_SLOT]).split(b"\0")[0] for k in (1, 2, -1, -2)]
                small = [s.decode() for s in small if re.fullmatch(rb"[ -~]{1,79}", s)]
                port = next((s for s in small if s.isdigit() and 0 < int(s) < 65536), "")
                botnet = next((s for s in small if s != port), "")
                every = list(dict.fromkeys(hosts.decode().split(",")))
                real = [h for h in every if port and h.endswith(f":{port}")]
                return {"family": "Bumblebee", "kind": "loader", "method": "RC4, key beside the settings", "confidence": "high",
                        "summary": {"C2": real or every, **({"Botnet": botnet} if botnet else {}), **({"Port": port} if port else {}),
                                    **({"Decoys": f"{len(every) - len(real)} more addresses with another port, that it does not use"}
                                       if real and len(every) > len(real) else {}), "RC4 key": key.decode()},
                        "c2": [h.rsplit(":", 1)[0] for h in real or every],
                        "fields": {"botnet": botnet, "port": port, "rc4_key": key.decode(), "servers": real or every,
                                   "decoys": [h for h in every if h not in real] if real else []}}
    return None


# --- PlugX -----------------------------------------------------------------------------------
_PLUGX_SERVER = re.compile(rb"([\x01-\x3f]\0)(..)((?:[A-Za-z0-9\-]{1,40}\.)+[A-Za-z0-9\-]{1,24})\0", re.S)


def _wide(raw: bytes) -> list[str]:
    """The UTF-16 texts of a block of fixed-size fields, in order (accents too: the name of the decoy is in the language of
    who gets it)."""
    out, i = [], 0
    while i + 4 <= len(raw):
        if raw[i:i + 2] == b"\0\0" or i % 2:
            i += 2 - i % 2
            continue
        end = i
        while end + 2 <= len(raw) and raw[end:end + 2] != b"\0\0":
            end += 2
        s = raw[i:end].decode("utf-16-le", "replace")
        if len(s) >= 3 and s.isprintable():
            out.append(s)
        i = end + 2
    return out


def plugx(data: bytes) -> dict[str, Any] | None:
    """The settings are a block of fixed-size fields, nearly all zeros, under RC4; the key is the number that goes before the
    block, written in hexadecimal."""
    from .remcos import rc4
    if data[:2] != b"MZ" or len(data) > 32 * 1024 * 1024:
        return None
    for flags, raw in _sections(data):
        if not flags & 0x80000000:
            continue
        for i in range(0, min(len(raw), 1 << 17) - 0x208, 4):
            number = struct.unpack_from("<I", raw, i)[0]
            if not number or len(set(raw[i + 8:i + 72])) < 44:
                continue
            for fmt in ("%X", "%x", "%08X"):
                key = (fmt % number).encode()
                if rc4(key, raw[i + 8:i + 72]).count(0) < 48:
                    continue
                size = next((n for n in range(0x200, min(len(raw) - i - 8, 0x4000), 8) if not any(raw[i + 8 + n:i + 16 + n])),
                            min(len(raw) - i - 8, 0x4000))
                plain = rc4(key, raw[i + 8:i + 8 + size])
                servers = list(dict.fromkeys((m[3].decode(), struct.unpack("<H", m[2])[0], m[1][0]) for m in _PLUGX_SERVER.finditer(plain)))
                if not servers:
                    continue
                first = min(m.start() for m in _PLUGX_SERVER.finditer(plain))
                texts = _wide(plain[2 * (len(plain) % 2):first])
                decoy = next((t for t in texts if re.search(r"\.(?:docx?|pdf|xlsx?|pptx?|rtf|jpe?g|png|txt)$", t, re.I)), "")
                campaign = next((t for t in texts if t.isdigit()), "")
                rest = [t for t in texts if t not in (decoy, campaign)]
                shown = [f"{h}:{p}" for h, p, _k in servers]
                return {"family": "PlugX", "kind": "RAT", "method": "RC4, the number before the settings as key", "confidence": "high",
                        "summary": {"C2": shown, **({"Campaign": campaign} if campaign else {}), **({"Decoy document": decoy} if decoy else {}),
                                    **({"Other settings": rest[:8]} if rest else {}), "RC4 key": key.decode()},
                        "c2": list(dict.fromkeys(h for h, _p, _k in servers)),
                        "fields": {**{f"server {n}": s for n, s in enumerate(shown, 1)}, "campaign": campaign, "decoy": decoy,
                                   "settings": rest[:20], "rc4_key": key.decode()}}
    return None
