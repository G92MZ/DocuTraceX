"""RATs written in Java: STRRAT (and its variant with AES-GCM) and jRAT / Adwind.

* **STRRAT**: ``resources/config.txt``, Base64 of the length of the IV, the IV and AES-128-CBC. The key is PBKDF2 (SHA-1, 65,536 rounds)
  of a word that the program keeps among its strings, with the IV as salt. The variant keeps ``settings.txt``: a nonce of 12 bytes and
  AES-256-GCM, with SHA-256. The words are tried, and only the one that opens it (padding or tag) counts.
* **jRAT / Adwind**: ``server/resources/config.json`` under AES, its key under RSA and the private key in the JAR itself.

Only read: nothing is run.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from typing import Any

from ..parsers import java_crypt

_KNOWN = ("strigoi", "str1g01")
MAX_WORDS = 250


def _sealed(blob: bytes) -> bytes | None:
    """The bytes under a Base64 text that hold something encrypted, or None: a word or a list of names is not one."""
    raw = java_crypt.b64(blob) if 40 <= len(blob) <= 4000 else None
    if raw is None or len(raw) < 30:
        return None
    if raw[:4] == b"\0\0\0\x10":
        return raw
    text = blob.strip()
    mixed = all(re.search(p, text) for p in (rb"[a-z]", rb"[A-Z]", rb"\d"))
    return raw if mixed and sum(32 <= c < 127 for c in raw) < 0.6 * len(raw) else None


def prefilter(data: bytes) -> bool:
    """A JAR with a short Base64 text, or with a key as Java writes it: cheap, before reading its classes."""
    if data[:4] != b"PK\x03\x04" or b".class" not in data:
        return False
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for i in z.infolist()[:5000]:
                if not 60 <= i.file_size <= 4000 or i.flag_bits & 1:
                    continue
                blob = z.read(i)
                if _sealed(blob) is not None or blob[:4] == b"\xac\xed\x00\x05" and b"java.security.KeyRep" in blob:
                    return True
    except (zipfile.BadZipFile, NotImplementedError, OSError, ValueError, EOFError, java_crypt.zlib.error):
        return False
    return False


def _host(v: str) -> bool:
    return bool(re.fullmatch(r"(?=.{4,253}$)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", v))


def _strrat(jar: java_crypt.Jar) -> dict[str, Any] | None:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    words = list(dict.fromkeys([*_KNOWN, *(x for x in jar.literals if re.fullmatch(r"[!-~]{4,32}", x))]))[:MAX_WORDS]
    for name, blob in jar.files.items():
        raw = _sealed(blob)
        if raw is None:
            continue
        old = raw[:4] == b"\0\0\0\x10" and len(raw) >= 36 and (len(raw) - 20) % 16 == 0
        for word in words:
            if old:
                iv, body = raw[4:20], raw[20:]
                key = hashlib.pbkdf2_hmac("sha1", word.encode(), iv, 65536, 16)
                d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                plain = d.update(body) + d.finalize()
                n = plain[-1]
                if not 1 <= n <= 16 or not plain.endswith(bytes([n]) * n):
                    continue
                plain = plain[:-n]
            else:
                try:
                    plain = AESGCM(hashlib.pbkdf2_hmac("sha256", word.encode(), raw[:12], 65536, 32)).decrypt(raw[:12], raw[12:], None)
                except (InvalidTag, ValueError):
                    continue
            try:
                parts = [p.strip() for p in re.split(r"\r\n|\|", plain.decode("utf-8"))]
            except UnicodeDecodeError:
                continue
            servers = [f"{h}:{p}" for h, p in zip(parts, parts[1:], strict=False) if _host(h) and p.isdigit() and 0 < int(p) < 65536]
            if not servers:
                continue
            urls = [p for p in parts if re.match(r"https?://", p)]
            rest = [p for p in parts if p and p not in urls and not _host(p) and not p.isdigit()]
            licence = next((p for p in rest if re.fullmatch(r"[A-Z0-9]{4}(?:-[A-Z0-9]{4})+", p)), None)
            campaign = next((p for p in reversed(rest) if p not in ("true", "false", licence)), None)
            summary: dict[str, Any] = {"C2": servers, **({"Plugins from": urls} if urls else {}), **({"Campaign": campaign} if campaign else {}),
                                       **({"Licence": licence} if licence else {}), "Password": word}
            real = [s for s in servers if not s.startswith("127.")] or servers
            return {"family": "STRRAT", "kind": "RAT", "confidence": "high",
                    "method": f"{name.rsplit('/', 1)[-1]}: {'AES-CBC' if old else 'AES-GCM (variant)'}, key from the word {word!r} of the program",
                    "summary": summary, "c2": list(dict.fromkeys(s.rsplit(":", 1)[0] for s in real)),
                    "fields": {f"value {i + 1}": p[:300] for i, p in enumerate(parts) if p}}
    return None


def _jrat(jar: java_crypt.Jar) -> dict[str, Any] | None:
    for p in java_crypt.payloads(jar):
        data = p["data"]
        if not isinstance(data, bytes) or data[:1] != b"{" or not re.search(rb'(?i)"network"', data):
            continue
        try:
            conf = json.loads(data.decode("utf-8", "replace"))
        except ValueError:
            continue
        if not isinstance(conf, dict):
            continue
        conf = {str(k).upper(): v for k, v in conf.items()}    # (QRat, of the same family, writes them in lower case)
        network = conf.get("NETWORK")
        rows = [{str(k).upper(): v for k, v in r.items()} for r in network if isinstance(r, dict)] if isinstance(network, list) else []
        rows = [r for r in rows if r.get("DNS")]
        if not rows:
            continue
        servers = [f"{r['DNS']}:{r.get('PORT')}" for r in rows]
        fields = {k: str(v)[:300] for k, v in conf.items() if k != "NETWORK" and not isinstance(v, (dict, list))}
        inst = conf.get("INSTALLATION")
        fields |= {k: str(v)[:300] for k, v in {"JAR_NAME": inst.get("jarName"), "JAR_FOLDER": inst.get("jarFolder")}.items() if v} if isinstance(inst, dict) else {}
        return {"family": "jRAT / Adwind", "kind": "RAT", "confidence": "high",
                "method": f"{str(p['name']).rsplit('/', 1)[-1]}: AES, its key under RSA with the private key in the JAR",
                "summary": {"C2": servers, **{t: fields[k] for t, k in (("Name", "NICKNAME"), ("Folder", "JAR_FOLDER"), ("File", "JAR_NAME"),
                                                                       ("Run key", "JAR_REGISTRY")) if fields.get(k)}},
                "c2": list(dict.fromkeys(str(r["DNS"]) for r in rows)), "fields": fields}
    return None


def extract(data: bytes) -> list[dict[str, Any]]:
    if not prefilter(data):
        return []
    jar = java_crypt.read(data)
    found = (_strrat(jar) or _jrat(jar)) if jar else None
    return [found] if found else []
