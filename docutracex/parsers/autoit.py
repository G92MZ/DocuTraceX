"""Compiled AutoIt scripts on their own (``.a3x``), whatever their name.

``Aut2Exe`` can write the compiled script without the interpreter: an ``.a3x`` is
the same blob a compiled EXE keeps in its ``SCRIPT`` resource — a 16-byte magic,
``AU3!EA06`` (``EA05`` for AutoIt 3.2 and older) and the encrypted, compressed
script — and ``AutoIt3.exe file.a3x`` runs it. Loaders ship one next to a
portable (often renamed) ``AutoIt3.exe`` under a harmless name.

The file is recognised by its content; the script is recovered with
AutoIt-Ripper (the same tool used for compiled EXEs: it reads the blob directly)
and handed to the nested analysis, where the generic script engine reads it.
Nothing is run.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

MAGIC = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d")
HEAD = 1024 * 1024              # loaders put more than 100 KB of something else before the script
VERSIONS = {b"AU3!EA06": "EA06 (AutoIt 3.2.6+)", b"AU3!EA05": "EA05 (AutoIt 3.0–3.2.5)"}


def start(data: bytes) -> int:
    """Where the compiled script begins: AutoIt looks for its mark, so there may be anything before it (loaders put some)."""
    at = data[:HEAD].find(MAGIC)
    if at > 0 and (data[:2] in (b"MZ", b"PK", b"BZ", b"\x1f\x8b") or data[:4] in (b"MSCF", b"Rar!", b"7z\xbc\xaf", b"\xd0\xcf\x11\xe0", b"\x7fELF", b"%PDF", b"{\\rt")
                   or data[257:262] == b"ustar"):
        return -1                               # a program, an archive or a document that has one inside
    return at if at >= 0 and data[at + 16:at + 20] in (b"AU3!", b"JB01") else -1


def version(data: bytes) -> str | None:
    """The format of a compiled AutoIt script blob, or None."""
    at = start(data)
    if at < 0:
        return None
    data = data[at:at + 32]
    return VERSIONS.get(data[16:24]) or ("JB01 (AutoHotkey / AutoIt 2)" if data[16:20] == b"JB01" else None)


def head(path: Path | str) -> bytes:
    """The part of a file where the script has to begin."""
    with open(path, "rb") as fh:
        return fh.read(HEAD)


def is_a3x(data: bytes) -> bool:
    return version(data) is not None


def hidden_program(data: bytes) -> bytes | None:
    """The program some loaders (DarkGate) keep after the end mark of the script: eight characters, the key of the script, and a PE
    under a short XOR key that repeats, with its first letters spoilt. Read from the zeros of its header; nothing is run."""
    at = data.rfind(b"AU3!EA0")
    if at < 0 or len(data) - at < 0x1000:
        return None
    for skip in (16, 8):
        body = data[at + skip:]
        head = body[:4096]
        for size in range(1, 17):
            key = bytes(Counter(head[i::size]).most_common(1)[0][0] for i in range(size))
            if not any(key):
                continue
            start_ = bytes(c ^ key[i % size] for i, c in enumerate(head))
            pe = int.from_bytes(start_[60:64], "little")
            if not 0x40 <= pe <= 0xF00 or start_[pe:pe + 4] != b"PE\0\0" or start_[pe + 4:pe + 6] not in (b"\x4c\x01", b"\x64\x86"):
                continue
            line = (key * (len(body) // size + 1))[:len(body)]
            plain = (int.from_bytes(body, "big") ^ int.from_bytes(line, "big")).to_bytes(len(body), "big")
            return _trimmed(b"MZ" + plain[2:])
    return None


def _trimmed(program: bytes) -> bytes:
    """Without the few bytes that follow the last section."""
    import pefile
    try:
        with pefile.PE(data=program, fast_load=True) as pe:
            end = max((s.PointerToRawData + s.SizeOfRawData for s in pe.sections), default=0)
    except pefile.PEFormatError:
        return program
    return program[:end] if 0 < end < len(program) < end + 4096 else program


def analyze(path: Path, out_dir: Path, where: str = "") -> dict[str, Any]:
    """Finding + the recovered files (``_files``: [(path, name)]) for one ``.a3x``."""
    try:
        first = head(path)
    except OSError:
        return {"module": "autoit", "status": "error", "findings": []}
    ver = version(first)
    res: dict[str, Any] = {"module": "autoit", "status": "ok", "findings": [], "format": ver, "_files": []}
    if not ver:
        res["status"] = "not_autoit"
        return res
    from .unpack import _unpack_autoit
    before = start(first)
    trimmed = None
    try:
        if before:
            import tempfile
            with tempfile.NamedTemporaryFile(suffix=".a3x", delete=False) as fh:
                fh.write(path.read_bytes()[before:])
                trimmed = Path(fh.name)
        rec = _unpack_autoit(trimmed or path, out_dir)
    except Exception as exc:  # noqa: BLE001
        rec = {"status": "error", "detail": str(exc)}
    finally:
        if trimmed:
            trimmed.unlink(missing_ok=True)
    res["decompile"] = {k: v for k, v in rec.items() if k in ("tool", "status", "detail", "duration_s")}
    files = sorted(p for p in out_dir.rglob("*") if p.is_file()) if rec.get("status") == "ok" else []
    res["_files"] = [(str(p), p.name) for p in files]
    res["recovered"] = [p.name for p in files]
    where = where or path.name
    program = hidden_program(path.read_bytes())
    if program:
        out_dir.mkdir(parents=True, exist_ok=True)
        dst = out_dir / "program_after_the_script.exe"
        dst.write_bytes(program)
        res["_files"].append((str(dst), dst.name))
        res["findings"].append({
            "tool": "autoit", "rule": "autoit_hidden_program", "severity": "high",
            "detail": f"a program of {len(program):,} bytes is hidden after the compiled script, under a XOR key that repeats: it is in Nested",
            "location": where, "evidence": f"after the last AU3! mark; {program[:2].decode()} header put back", "attack": "T1027.009"})
    note = (f"script recovered ({', '.join(p.name for p in files[:5])}) and analysed in Nested"
            if files else f"script not recovered: {rec.get('detail') or rec.get('status')}")
    res["findings"].append({
        "tool": "autoit", "rule": "autoit_a3x", "severity": "high" if path.suffix.lower() != ".a3x" and (files or not before) else "medium",
        "detail": f"compiled AutoIt script ({ver}) on its own, run with AutoIt3.exe"
                  + ("" if path.suffix.lower() == ".a3x" else f", named '{path.name}' to hide what it is")
                  + (f", after {before} bytes that are not its own" if before else "") + f" — {note}",
        "location": where, "evidence": first[max(0, start(first)):][:24].hex(" "), "attack": "T1059.010",
    })
    return res
