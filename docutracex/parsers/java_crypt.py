"""What a JAR hides, opened with what the JAR itself says: nothing of it is run.

* **Strings under Allatori** (and the obfuscators that copy it): from the end, each letter under a XOR of two values that take turns
  or, in the older ones, of one value that changes with the place. The values are the ones that turn all the strings of a decoder
  into text.
* **A program under AES** (droppers and "crypters"): the key, the nonce and the tag are texts of the same JAR. Every candidate is
  tried on the packed data, and only an answer that proves itself is accepted: the tag of AES-GCM, or a real header and padding.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import io
import re
import struct
import zipfile
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from . import class_disasm

MAX_CLASSES = 1500
MAX_READ = 64 * 1024 * 1024
MAX_KEYS = 600
_CLASS = b"\xca\xfe\xba\xbe"
_CALL = re.compile(r"([\w$.?]+)\.([\w$<>]+)\(\"((?:[^\"\\]|\\.)*)\"\)")
_LITERAL = re.compile(r"\"((?:[^\"\\]|\\.)*)\"")
_COMMON = {c: w for w, cs in ((3, "etaoinsr "), (2, "hldcumfpgwyb./:="), (1, "vkxjqzETAOINSRHLDCUMFPGWYBVKXJQZ0123456789-_\\,;()")) for c in cs}
_MAGIC = (b"PK\x03\x04", _CLASS, b"MZ", b"\x1f\x8b\x08", b"\xac\xed\x00\x05", b"\x7fELF", b"<?xml", b"{\r\n", b"{\n", b'{"')


@dataclass
class Jar:
    files: dict[str, bytes] = field(default_factory=dict)          # what is not a class
    code: dict[str, str] = field(default_factory=dict)             # class → its pseudo-code
    strings: dict[str, str] = field(default_factory=dict)          # as it is written → decoded
    literals: list[str] = field(default_factory=list)              # as they are, and then the decoded ones
    split: list[str] = field(default_factory=list)                 # long texts written in pieces, one after another, joined


def unescape(text: str) -> str:
    """The text of a literal of the pseudo-code."""
    names = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "0": "\0"}
    return re.sub(r"(?s)\\(?:u([0-9a-fA-F]{4})|(.))", lambda m: chr(int(m[1], 16)) if m[1] else names.get(m[2], m[2]), text)


def _turns(text: str, a: int, b: int) -> str:
    n = len(text)
    return "".join(chr(ord(c) ^ (b if (n - 1 - i) & 1 else a)) for i, c in enumerate(text))


def _best(texts: list[str]) -> tuple[int, int] | None:
    """The two values that turn all of them into text. Each one is found on its own letters."""
    found = []
    for turn in (0, 1):
        counts: dict[int, int] = defaultdict(int)
        for t in texts:
            for c in t[::-1][turn::2]:
                counts[ord(c)] += 1
        if any(c > 0x17F for c in counts):
            return None
        total = sum(counts.values())
        score = max((sum(n * (_COMMON.get(chr(c ^ k), 0) if 32 <= c ^ k < 127 else 0 if c ^ k in (9, 10, 13) else -4) for c, n in counts.items()), k)
                    for k in range(128))
        if total < 8 or score[0] < 1.0 * total:
            return None
        found.append(score[1])
    return (found[0], found[1]) if any(found) else None


def _walk(text: str, first: int, even: int, odd: int) -> str:
    """From the end: the key is ``first`` and then, each time, a value (the two take turns) under all the places gone by."""
    out, gone = [], 0
    for step, i in enumerate(range(len(text) - 1, -1, -1)):
        out.append(chr(ord(text[i]) ^ (((odd if step & 1 else even) ^ gone) & 0x3F if step else first)))
        gone ^= i
    return "".join(reversed(out))


def _walk_values(texts: list[str]) -> tuple[int, int, int]:
    """``first``, ``even`` and ``odd`` of :func:`_walk`, each one found on its own letters."""
    seen: list[dict[int, int]] = [defaultdict(int), defaultdict(int), defaultdict(int)]
    for t in texts:
        gone = 0
        for step, i in enumerate(range(len(t) - 1, -1, -1)):
            seen[2 if step & 1 else 1 if step else 0][ord(t[i]) ^ (gone & 0x3F if step else 0)] += 1
            gone ^= i

    def score(k: int, counts: dict[int, int]) -> int:
        return sum(n * (_COMMON.get(chr(c ^ k), 0) if 32 <= c ^ k < 127 else 0 if c ^ k in (9, 10, 13) else -4) for c, n in counts.items())
    even = max(range(64), key=lambda k: score(k, seen[1]))
    odd = max(range(64), key=lambda k: score(k, seen[2]))
    return max(range(256), key=lambda k: (score(k, seen[0]), k & 0x3F == even)), even, odd


def _worth(texts: list[str]) -> float:
    """How much they look like text, by letter."""
    total = sum(map(len, texts))
    return sum(_COMMON.get(c, 0) if 32 <= ord(c) < 127 else 0 if c in "\t\r\n" else -4 for t in texts for c in t) / total if total else 0.0


def decode_strings(code: dict[str, str]) -> dict[str, str]:
    """{as it is written: decoded} for the strings that go through a decoder of the JAR."""
    groups: dict[tuple[str, str], set[str]] = defaultdict(set)
    for text in code.values():
        for owner, name, literal in _CALL.findall(text):
            groups[owner, name].add(literal)
    out: dict[str, str] = {}
    for literals in groups.values():
        plain = {x: unescape(x) for x in literals}
        odd = sum(1 for t in plain.values() if any(ord(c) < 32 and c not in "\r\n\t" or ord(c) == 127 for c in t))
        if len(plain) < 3 or odd * 5 < len(plain):             # (the strings of an ordinary method are text already)
            continue
        texts = list(plain.values())
        if sum(map(len, texts)) < 16 or any(ord(c) > 0x17F for t in texts for c in t):
            continue
        values = _best(texts)
        ways = [{x: _turns(t, *values) for x, t in plain.items()}] if values else []
        walk = _walk_values(texts)
        ways.append({x: _walk(t, *walk) for x, t in plain.items()})
        done = max(ways, key=lambda w: _worth(list(w.values())))
        bad = sum(1 for t in done.values() for c in t if ord(c) < 32 and c not in "\t\r\n" or ord(c) > 126)
        if _worth(list(done.values())) >= 1.3 and bad * 100 <= sum(map(len, texts)):
            out.update(done)
    return out


def read(data: bytes) -> Jar | None:
    """The JAR in ``data``, or None. The names of the entries are not trusted: a class is told by its content."""
    if data[:4] != b"PK\x03\x04" or b"META-INF/" not in data and b".class" not in data:
        return None
    jar, size = Jar(), 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist()[:20_000]:
                size += info.file_size
                if size > MAX_READ or info.flag_bits & 1:
                    break
                try:
                    blob = z.read(info)
                except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, EOFError, zlib.error):
                    continue
                if blob[:4] != _CLASS:
                    if blob:
                        jar.files[info.filename] = blob
                elif len(jar.code) < MAX_CLASSES:
                    seen = class_disasm.analyze(blob, info.filename)
                    jar.code[info.filename] = str(seen.get("code") or "")
                    jar.split += _joined([str(x) for x in seen.get("strings") or []])
    except (zipfile.BadZipFile, OSError, ValueError, struct.error):
        return None
    if not jar.code:
        return None
    jar.strings = decode_strings(jar.code)
    seen = dict.fromkeys(unescape(x) for text in jar.code.values() for x in _LITERAL.findall(text))
    jar.literals = [*seen, *dict.fromkeys(jar.strings.values())]
    return jar


def b64(text: str | bytes) -> bytes | None:
    raw = re.sub(rb"\s", b"", text if isinstance(text, bytes) else text.encode("latin-1", "ignore"))
    if len(raw) < 16 or len(raw) % 4 or not re.fullmatch(rb"[A-Za-z0-9+/]+={0,2}", raw):
        return None
    try:
        return base64.b64decode(raw, validate=True)
    except binascii.Error:
        return None


def _joined(texts: list[str]) -> list[str]:
    """A Base64 text cut into pieces of the same length (the last one can be shorter), joined again."""
    out, run = [], []
    for t in [*texts, ""]:
        if run and len(run[-1]) == len(run[0]) and 0 < len(t) <= len(run[0]) and re.fullmatch(r"[A-Za-z0-9+/=]+", t):
            run.append(t)
            continue
        if len(run) > 2:
            out.append("".join(run))
        run = [t] if len(t) >= 60 and re.fullmatch(r"[A-Za-z0-9+/=]+", t) else []
    return out


def _padded(plain: bytes) -> bytes | None:
    end = plain.rfind(b"PK\x05\x06", max(0, len(plain) - 64))
    if plain.startswith(b"PK\x03\x04") and 0 < len(plain) - end < 22:      # (its last zeros were left out)
        return plain.ljust(end + 22, b"\0")
    n = plain[-1] if plain else 0
    return plain[:-n] if 1 <= n <= 16 and plain.endswith(bytes([n]) * n) else None


def _wrapped_keys(files: dict[str, bytes]) -> list[bytes]:
    """The AES keys that go under RSA, with the private key beside them (as Java writes it, or as it is)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import load_der_private_key

    out: list[bytes] = []
    for blob in files.values():
        at = blob.find(b"\x30\x82") if len(blob) < 20_000 and (blob[:4] == b"\xac\xed\x00\x05" or blob[:2] == b"\x30\x82") else -1
        private = None
        for _try in range(8):
            if at < 0:
                break
            try:
                private = load_der_private_key(blob[at:at + 4 + int.from_bytes(blob[at + 2:at + 4], "big")], None)
                break
            except (ValueError, TypeError):
                at = blob.find(b"\x30\x82", at + 1)
        if private is None or not hasattr(private, "decrypt"):
            continue
        for other in files.values():
            if len(other) != private.key_size // 8:
                continue
            for pad in (padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA1(), None), padding.PKCS1v15()):  # noqa: S303
                with contextlib.suppress(ValueError):
                    key = private.decrypt(other, pad)
                    if len(key) in (16, 24, 32):
                        out.append(key)
                        break
    return out


def payloads(jar: Jar) -> list[dict[str, object]]:
    """[{data, name, how}]: what the JAR carries under AES or DES. The key can be a text of the JAR, an entry of a file opened before,
    or be itself under RSA, with the private key beside it."""
    if not any("javax.crypto" in x or "java.security" in x for x in jar.code.values()):
        return []
    texts = [x.encode("utf-8", "replace") for x in jar.literals]
    small = [d for x in jar.literals if len(x) <= 64 for d in [b64(x)] if d]
    pool = [*texts, *small]
    files = dict(jar.files)
    keys = [*_wrapped_keys(files), *(k for k in pool if len(k) in (16, 24, 32))]
    nonces = list(dict.fromkeys(k for k in pool if len(k) == 12))[:20]
    tags = list(dict.fromkeys(k for k in small if len(k) == 16))[:20]
    ivs = list(dict.fromkeys([bytes(16), *(k for k in pool if len(k) == 16)]))[:40]

    def closed(items: list[tuple[str, bytes]]) -> list[tuple[str, bytes]]:
        return [(n, b) for n, b in items if len(b) >= 256 and not n.upper().startswith("META-INF/") and not b.startswith(_MAGIC) and b[:2] != b"MZ"]
    left = closed([(n, b64(b) or b) for n, b in files.items()])
    left += closed([(f"text {i + 1}", d) for i, d in enumerate([d for x in [*jar.split, *jar.literals] if len(x) >= 400 for d in [b64(x)] if d])])
    left = left[:60]
    out: list[dict[str, object]] = []
    for _round in range(4):
        fresh: list[bytes] = []
        for name, blob in list(left):
            if not (got := _open(blob, list(dict.fromkeys(keys))[:MAX_KEYS], nonces, tags, ivs, pool[:MAX_KEYS])):
                continue
            left.remove((name, blob))
            if got[0][:3] == b"\x1f\x8b\x08":
                with contextlib.suppress(OSError, EOFError, zlib.error):
                    got = (zlib.decompressobj(31).decompress(got[0], MAX_READ), f"{got[1]} and gzip")
            out.append({"data": got[0], "name": name, "how": got[1]})
            if got[0][:5] == b"<?xml":                         # a list of settings: the key of the next part, or the part itself, among filler
                for entry, value in re.findall(rb"<entry key=\"([^\"]*)\">([^<]*)</entry>", got[0])[:2000]:
                    fresh += [value] if len(value) in (16, 24, 32) else []
                    if len(value) >= 300 and (d := b64(value.replace(b"&#13;", b""))):
                        files[f"{name}: {entry.decode('latin-1')}"] = d
                        left += closed([(f"{name}: {entry.decode('latin-1')}", d)])
                fresh += _wrapped_keys(files)
        if not fresh:
            break
        keys = fresh
    return out


def _open(blob: bytes, keys: list[bytes], nonces: list[bytes], tags: list[bytes], ivs: list[bytes], words: list[bytes]) -> tuple[bytes, str] | None:
    from cryptography.exceptions import InvalidTag as bad_tag
    from cryptography.hazmat.primitives.ciphers import Cipher as cipher
    from cryptography.hazmat.primitives.ciphers import algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as gcm
    for key in keys:
        for nonce, body in [*((n, blob) for n in nonces), (blob[:12], blob[12:])]:
            for tail in (b"", *tags):
                try:
                    return gcm(key).decrypt(nonce, body + tail, None), "AES-GCM"
                except (bad_tag, ValueError):
                    pass
        if len(blob) % 16 == 0:
            for mode, how, body in [(modes.ECB(), "AES-ECB", blob), *((modes.CBC(iv), "AES-CBC", blob) for iv in ivs), (modes.CBC(blob[:16]), "AES-CBC", blob[16:])]:
                d = cipher(algorithms.AES(key), mode).decryptor()
                if not d.update(body[:32]).startswith(_MAGIC):
                    continue
                d = cipher(algorithms.AES(key), mode).decryptor()
                if plain := _padded(d.update(body) + d.finalize()):
                    return plain, how
    if len(blob) % 8 == 0:                                     # DES takes the first eight letters of its key
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:
            TripleDES = algorithms.TripleDES  # noqa: N806
        for key in dict.fromkeys(k[:8] for k in words if len(k) >= 8):
            mode = modes.ECB()                                 # (three times the same key is plain DES)
            if cipher(TripleDES(key * 3), mode).decryptor().update(blob[:16]).startswith(_MAGIC):
                d = cipher(TripleDES(key * 3), mode).decryptor()
                if plain := _padded(d.update(blob) + d.finalize()):
                    return plain, "DES-ECB"
    return None


def findings(jar: Jar, opened: list[dict[str, object]], loc: str) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    if jar.strings:
        telling = [s for s in dict.fromkeys(jar.strings.values()) if len(s) > 5]
        telling.sort(key=lambda s: not re.search(r"https?://|\.(?:exe|dll|jar|vbs|js|txt)\b|cmd|powershell|CurrentVersion|\d+\.\d+\.\d+\.\d+", s))
        out.append({"rule": "java_strings_decrypted", "severity": "medium", "attack": "T1027.013", "location": loc,
                    "detail": f"{len(jar.strings)} string(s) of the program were hidden (Allatori or a copy of it) and are decrypted",
                    "evidence": "\n".join(repr(s[:160])[1:-1] for s in telling[:40])})
    for p in opened:
        out.append({"rule": "java_encrypted_payload", "severity": "high", "attack": "T1027.009", "location": loc,
                    "detail": f"a loader: it carries another program under {p['how']}, with the key inside; opened, it is in Nested "
                              f"({len(p['data']):,} bytes)", "evidence": f"in {p['name']}"})  # type: ignore[arg-type]
    return out


def unpack(path: Path, out_dir: Path, loc: str) -> dict[str, object]:
    """{findings, files: [(path, name, origin)]} of the JAR in ``path``; empty when it is not one or hides nothing."""
    try:
        if path.stat().st_size > MAX_READ:
            return {"findings": [], "files": []}
        jar = read(path.read_bytes())
    except OSError:
        jar = None
    if jar is None:
        return {"findings": [], "files": []}
    opened, files = payloads(jar), []
    for i, p in enumerate(opened):
        data = p["data"]
        assert isinstance(data, bytes)
        ext = ".jar" if data[:4] == b"PK\x03\x04" else ".class" if data[:4] == _CLASS else ".xml" if data[:5] == b"<?xml" else ".json" if data[:1] == b"{" else ".exe" if data[:2] == b"MZ" else ".bin"
        base = re.sub(r"[^\w.-]+", "_", str(p["name"]).rsplit("/", 1)[-1]).strip("._")[:60] or "payload"
        dst = out_dir / f"{i + 1}_{base if base.lower().endswith(ext) else base + ext}"
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
        files.append((str(dst), dst.name, f"decrypted by DocuTraceX ({p['how']}, with the key of the JAR itself) from {p['name']}"))
    if jar.strings:
        dst = out_dir / "decrypted_strings.txt"
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("\n".join(dict.fromkeys(jar.strings.values())), "utf-8", "replace")
        files.append((str(dst), dst.name, "the strings the JAR hides (Allatori), decrypted"))
    return {"findings": findings(jar, opened, loc), "files": files}
