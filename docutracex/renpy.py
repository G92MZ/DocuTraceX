"""Games made with Ren'Py used as loaders: the "game" is a Python program inside ``archive.rpa`` that opens what comes next to it.

* ``.rpa``: an archive of the engine. Its first line says where its index is and the key of its numbers;
* ``.rpyc``: a compiled script. Its Python code is kept as text in it, and it is read from there;
* the payload: a ZIP under a repeating XOR key, in the same folder, with its name and its key in a small settings file (``.key``).

An ordinary game gives nothing: its code comes out only when it opens or downloads something and runs it. The indexes and the scripts
are ``pickle`` data, which can run code when it is loaded, so they are never loaded: only their list of values is read."""

from __future__ import annotations

import base64
import binascii
import io
import json
import pickletools
import re
import struct
import textwrap
import zipfile
import zlib
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Iterator

MAX_INDEX = 32 * 1024 * 1024
MAX_SCRIPT = 16 * 1024 * 1024
MAX_SCRIPTS = 400
MAX_TEXT = 2 * 1024 * 1024
MAX_PAYLOAD = 256 * 1024 * 1024
MAX_SETTINGS = 4096
MAX_FILES = 20_000                    # of an archive: its index says little and repeats well
# what a game shows and plays: thousands of files that say nothing
_MEDIA = {".png": (b"\x89PNG",), ".jpg": (b"\xff\xd8",), ".jpeg": (b"\xff\xd8",), ".webp": (b"RIFF",), ".ogg": (b"OggS",), ".opus": (b"OggS",), ".mp3": (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2"),
          ".webm": (b"\x1a\x45\xdf\xa3",), ".ttf": (b"\0\1\0\0", b"true"), ".otf": (b"OTTO",), ".avif": (b"\0\0\0",)}

_HEAD = re.compile(rb"RPA-3\.[02] ([0-9a-fA-F]{16}) (?:[0-9a-fA-F]{8} )?([0-9a-fA-F]{8})\s*[\r\n]")
_HEAD2 = re.compile(rb"RPA-2\.0 ([0-9a-fA-F]{16})\s*[\r\n]")
_CODE = re.compile(r"(?m)^[ \t]*(?:import |from \w[\w.]* import |def \w+\s*\(|class \w+|\w[\w.]*\s*=|\w[\w.]*\()")
_RUNS = re.compile(r"\bsubprocess\b|\bos\.(?:system|popen|startfile|exec[lv]\w*|spawn\w*)\b|\bPopen\s*\(|\bctypes\b|\bCreateProcess|\bShellExecute|(?<![.\w])exec\s*\(")
_OPENS = re.compile(r"\bzipfile\b|\bextractall\s*\(|\burlopen\s*\(|\burllib\b|\brequests\.|\bb64decode\b|\bdecompress\s*\(|\bmarshal\b|\bfromhex\b|\^\s*\w+\s*\[|\bxor\w*\s*\(", re.IGNORECASE)
_WITH = re.compile(r"\b(?:powershell|pwsh|mshta|certutil|bitsadmin|msiexec|regsvr32|rundll32|curl)\b", re.IGNORECASE)


def is_archive(head: bytes) -> bool:
    return head.startswith((b"RPA-3.", b"RPA-2.0"))


def is_script(head: bytes) -> bool:
    return head.startswith(b"RENPY RPC2")


def _inflate(raw: bytes, limit: int) -> bytes:
    try:
        return zlib.decompressobj().decompress(raw, limit)
    except zlib.error:
        return b""


def index(f: Any) -> list[tuple[str, int, int, bytes]]:
    """(name, offset, size, first bytes) of the files of an archive."""
    f.seek(0)
    line = f.read(80)
    m = _HEAD.match(line)
    at, key = (int(m[1], 16), int(m[2], 16)) if m else (0, 0)
    if not m:
        two = _HEAD2.match(line)
        if not two:
            return []
        at = int(two[1], 16)
    f.seek(at)
    raw = _inflate(f.read(MAX_INDEX), MAX_INDEX)
    out: list[tuple[str, int, int, bytes]] = []
    # a dictionary: each name is followed by a list of (offset, size) or (offset, size, first bytes)
    name, numbers, start = "", [], b""

    def done() -> None:
        if name and len(numbers) >= 2:
            out.append((name, numbers[0] ^ key, numbers[1] ^ key, start))
    try:
        for op, arg, _pos in pickletools.genops(raw):
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE") or op.name in ("SHORT_BINSTRING", "BINSTRING") and len(numbers) < 2:
                if name and len(numbers) >= 2 and not arg:                 # the empty first bytes, as text
                    continue
                done()
                name, numbers, start = str(arg), [], b""
            elif isinstance(arg, int) and op.name in ("BININT", "BININT1", "BININT2", "LONG1", "LONG4", "INT", "LONG"):
                numbers.append(arg)
            elif op.name in ("SHORT_BINBYTES", "BINBYTES", "SHORT_BINSTRING", "BINSTRING") and len(numbers) >= 2:
                start = arg if isinstance(arg, bytes) else str(arg).encode("latin-1", "replace")
            if len(out) >= 100_000:
                break
    except Exception:  # noqa: BLE001  (damaged: what was read stays)
        pass
    done()
    return out


def member(f: Any, entry: tuple[str, int, int, bytes], limit: int = MAX_SCRIPT) -> bytes:
    _name, at, size, start = entry
    if at < 0 or not 0 < size <= limit:
        return b""
    f.seek(at)
    return start + f.read(size - len(start))


def code(rpyc: bytes) -> str:
    """The Python code in a compiled script, in its order."""
    packed = []
    if is_script(rpyc):
        for i in range(10, min(len(rpyc) - 12, 10 + 12 * 16), 12):
            slot, at, size = struct.unpack_from("<III", rpyc, i)
            if not slot:
                break
            packed.append(rpyc[at:at + size])
    else:
        packed.append(rpyc)
    for one in packed:                                                     # its slots say the same: the first that opens is enough
        raw = _inflate(one, MAX_SCRIPT * 2)
        said: dict[str, None] = {}
        try:
            for op, arg, _pos in pickletools.genops(raw):
                if "UNICODE" in op.name and isinstance(arg, str) and len(arg) >= 12 and _CODE.search(arg):
                    said[textwrap.dedent(arg).strip("\n")] = None        # each block keeps the margin it had in the game
        except Exception:  # noqa: BLE001
            pass
        if said:
            return "\n\n".join(said)[:MAX_TEXT] + "\n"
    return ""


# The updater that the engine puts in every game, in its own file: it downloads and starts zsync. Anything else in it counts.
_UPDATER = ("class UpdateCancelled(", "class Updater(threading.Thread)", "renpy.")
_NOT_ITS = re.compile(r"b64decode|\bmarshal\b|\bfromhex\b|\^\s*\w+\s*\[|\bctypes\.windll\b|\bextractall\s*\(\s*os\.environ", re.IGNORECASE)


def engine_updater(name: str, text: str) -> bool:
    return Path(name.replace("\\", "/")).name.lower() == "00updater.rpyc" and all(x in text for x in _UPDATER) and not _WITH.search(text) and not _NOT_ITS.search(text)


def loads(text: str) -> bool:
    """The code opens or downloads something, and runs it: itself, or with the program of Windows it starts."""
    return bool(_RUNS.search(text) and (_OPENS.search(text) or _WITH.search(text)))


def extract(path: Path, out_dir: Path, pw: str | None = None) -> list[dict[str, Any]]:
    """The files of an archive, for ``unlock``. Its pictures, its music and its fonts, when they are what they say, are only counted."""
    from .unlock import MAX_FILE, MAX_TOTAL, _safe_name
    entries: list[dict[str, Any]] = []
    used: set[str] = set()
    total = shown = 0
    with path.open("rb") as f:
        found = index(f)
        if not found:
            raise ValueError("the index of the Ren'Py archive cannot be read")
        for entry in found[:MAX_FILES]:
            name, size = entry[0], entry[2]
            data = member(f, entry, MAX_FILE) if total + size <= MAX_TOTAL else b""
            if not data:
                entries.append({"name": name, "size": size, "skipped": "empty, damaged or too large"})
                continue
            if data.startswith(_MEDIA.get(Path(name.lower()).suffix, (b"\0no",))):
                shown += 1
                continue
            out_dir.mkdir(parents=True, exist_ok=True)
            target = out_dir / _safe_name(name, used)
            target.write_bytes(data)
            total += len(data)
            entries.append({"name": name, "size": len(data), "file": str(target), "encrypted": False})
    if shown:
        entries.append({"name": f"{shown} pictures, sounds and fonts of the game", "skipped": "only counted"})
    return entries


def scripts(path: Path) -> Iterator[tuple[str, str]]:
    """(name, code) of each script of an archive or of a loose ``.rpyc`` that behaves as a loader."""
    with path.open("rb") as f:
        head = f.read(16)
        if is_script(head):
            f.seek(0)
            text = code(f.read(MAX_SCRIPT))
            if loads(text) and not engine_updater(re.sub(r"^[0-9a-f]{12,64}_|^\d+_", "", path.name), text):
                yield path.name, text
        elif is_archive(head):
            wanted = [e for e in index(f) if e[0].lower().endswith((".rpyc", ".rpymc", ".rpy", ".py"))]
            for e in wanted[:MAX_SCRIPTS]:
                raw = member(f, e)
                text = raw.decode("utf-8", "replace") if e[0].lower().endswith((".rpy", ".py")) else code(raw)
                if loads(text) and not engine_updater(e[0], text):
                    yield e[0], text


# --- the payload and its settings ------------------------------------------------------------------------------------------------------

def settings(raw: bytes) -> dict[str, str] | None:
    """{file, key, runs} of a settings file: three texts after their lengths, or a JSON; as it is or in Base64."""
    if not 8 <= len(raw) <= MAX_SETTINGS:
        return None
    tries = [raw]
    try:
        tries.append(base64.b64decode(raw.strip(), validate=True))
    except (binascii.Error, ValueError):
        pass
    for b in tries:
        if b.lstrip()[:1] == b"{":
            try:
                d = json.loads(b)
            except (ValueError, RecursionError):
                d = None
            if isinstance(d, dict) and all(isinstance(d.get(k), str) and d[k] for k in ("filename", "password")):
                return {"file": d["filename"], "key": d["password"], "runs": str(d.get("exec_file") or "")}
            continue
        if len(b) < 10:
            continue
        sizes = struct.unpack_from("<HHH", b, 1)
        if all(sizes) and 7 + sum(sizes) == len(b):
            try:
                text = b[7:].decode("utf-8")
            except UnicodeDecodeError:
                continue
            if text.isprintable() and len(text) == sum(sizes):
                return {"file": text[:sizes[0]], "key": text[sizes[0]:sizes[0] + sizes[1]], "runs": text[sizes[0] + sizes[1]:]}
    return None


def _opened(raw: bytes, password: bytes) -> bytes:
    """The same ZIP without its password, when it has one and it is the key itself."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            todo = [i for i in z.infolist() if not i.is_dir()][:2000]
            if not any(i.flag_bits & 1 for i in todo) or sum(i.file_size for i in todo) > MAX_PAYLOAD:
                return raw
            out, left = io.BytesIO(), MAX_PAYLOAD
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as new:
                for i in todo:
                    with z.open(i, pwd=password) as src:
                        data = src.read(left + 1)
                    left -= len(data)
                    if left < 0:
                        return raw
                    new.writestr(zipfile.ZipInfo(i.filename, i.date_time), data)
            return out.getvalue()
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, zlib.error, OSError, ValueError, EOFError):
        return raw


def payload(said: dict[str, str], data: bytes) -> bytes:
    """The ZIP a settings file names, without its key; empty when it is not one."""
    from . import stego
    from .resolve import padkey
    key = said["key"].encode("utf-8")
    plain = padkey.xor(data, key)
    got = stego.identify(plain) if plain[:4] == b"PK\x03\x04" else None
    return _opened(plain[:got[1]], key) if got else b""
