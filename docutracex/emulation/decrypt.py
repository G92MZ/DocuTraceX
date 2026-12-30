"""What a program decrypts by itself, by emulating only the stretches that do it (see the package's own notes)."""

from __future__ import annotations

import base64
import importlib.util
import json
import math
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from . import find

MAX_IMAGE = 32 * 1024 * 1024
SECONDS = 40                                                   # for all the stretches of a program
# (an address, a path, a link, a host or a registry key are worth it even if they are mostly figures or signs)
_USEFUL = re.compile(rb"://|\\|\d{1,3}(?:\.\d{1,3}){3}|[\w-]+\.[a-z]{2,}", re.I)
_TEXT = re.compile(rb"(?:[\x20-\x7e]{6,}|(?:[\x20-\x7e]\0){6,})")


def available() -> bool:
    return importlib.util.find_spec("unicorn") is not None


def allowed() -> str:
    """Why it must not run now, or nothing: it is off, Unicorn is missing, or it is Windows and this is not the container."""
    from .. import appsettings, isolation
    if not appsettings.emulate_decryption():
        return "turned off in Settings"
    if not available():
        return "Unicorn is not installed"
    if isolation.supported() and not isolation.inside():
        return "it only runs inside the isolated container, and this analysis is not in it"
    return ""


def emulate(image: bytes, base: int, x64: bool, runs: list[dict[str, int]], seconds: int = SECONDS) -> list[dict[str, Any]]:
    """The stretches, run in a process of its own: [{stop, at, written [(rva, bytes)], stack [bytes]}]."""
    if not runs or len(image) > MAX_IMAGE:
        return []
    job = {"image": base64.b64encode(image).decode(), "base": base, "x64": x64, "runs": runs, "seconds": seconds}
    try:
        p = subprocess.run([sys.executable, "-I", str(Path(__file__).with_name("worker.py"))], input=json.dumps(job),
                           capture_output=True, text=True, timeout=seconds + 30, check=False)
        done = json.loads(p.stdout or "{}").get("runs") or []
    except (subprocess.TimeoutExpired, ValueError, OSError):
        return []
    return [{"stop": str(r["stop"]), "at": int(r["at"]), "written": [(int(a), base64.b64decode(d)) for a, d in r["written"]],
             "stack": [base64.b64decode(d) for d in r["stack"]]} for r in done]


def _entropy(b: bytes) -> float:
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in Counter(b).values()) if n else 0.0


def _program(b: bytes) -> int:
    """Where a program begins in these bytes, or -1."""
    at = b.find(b"MZ")
    while at >= 0:
        pe = int.from_bytes(b[at + 0x3C:at + 0x40], "little")
        if 0x40 <= pe <= 0x1000 and b[at + pe:at + pe + 4] == b"PE\0\0":
            return at
        at = b.find(b"MZ", at + 2)
    return -1


def judge(after: bytes, before: bytes, blob: bytes, *, loader: bool = False) -> tuple[str, bytes] | None:
    """("program" | "text" | "data", bytes) if this was decrypted; nothing when it was only copied, cleared or worked with.
    ``before``: what was in its place. ``loader``: the program jumps into it, so less is asked of it."""
    if len(after) < 8 or after == before:
        return None
    at = _program(after)
    if at >= 0:
        return None if after[at:at + 512] in blob else ("program", after[at:])
    texts = [t for t in _TEXT.findall(after) if t not in blob]
    texts = [t for t in texts if _USEFUL.search(t.replace(b"\0", b"")) or sum(chr(c).isalpha() for c in t if c) >= 0.6 * len(t.replace(b"\0", b""))]
    if sum(map(len, texts)) >= max(6, len(after.rstrip(b"\0")) * 0.6):
        return "text", after.rstrip(b"\0") + (b"\0" if after.rstrip(b"\0")[-2:-1] == b"\0" else b"")
    # code or data: they were noise in the file, and are not any more
    if loader and len(after) >= 256 and _entropy(before) - _entropy(after) > 0.2:
        return "data", after
    if len(after) >= 512 and _entropy(before) > 6.8 and _entropy(before) - _entropy(after) > 0.6 and after[:64] not in blob:
        return "data", after
    return None


def scan(pe: Any, blob: bytes) -> dict[str, Any]:
    """{runs, results [{kind, data, how, routine, start, rva}]} of a 32 or 64-bit program."""
    x64 = pe.OPTIONAL_HEADER.Magic == 0x20B
    base, entry = pe.OPTIONAL_HEADER.ImageBase, pe.OPTIONAL_HEADER.AddressOfEntryPoint
    size = min(max((s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections), default=0), MAX_IMAGE)
    if pe.FILE_HEADER.Machine not in (0x14C, 0x8664) or not size or base & 0xFFF or base + size > (1 << 47 if x64 else 0x7F000000):
        return {"runs": 0, "results": []}
    image = bytearray(size)
    head = blob[:min(pe.OPTIONAL_HEADER.SizeOfHeaders, size)]
    image[:len(head)] = head
    code = []
    runs: list[dict[str, Any]] = []
    for s in pe.sections:
        data = s.get_data()[:size - s.VirtualAddress] if s.VirtualAddress < size else b""
        image[s.VirtualAddress:s.VirtualAddress + len(data)] = data
        if s.Characteristics & 0x20000000 and data:
            code.append((s.VirtualAddress, len(data)))
        if s.VirtualAddress <= entry < s.VirtualAddress + len(data) and s.Characteristics & 0x80000000:
            runs.append({"start": entry, "until": 0, "routine": entry, "how": "loader"})          # (code that can write itself)
    image = bytes(image[:size])
    runs += [{**c, "how": "call"} for c in find.calls(image, code, base, x64)]
    done = emulate(image, base, x64, runs)
    results: list[dict[str, Any]] = []
    seen: set[bytes] = set()
    for run, got in zip(runs, done, strict=False):
        if run["how"] == "loader" and got["stop"] != "decrypted":
            continue
        for rva, data in [*got["written"], *((-1, d) for d in got["stack"])]:
            found = judge(data, image[rva:rva + len(data)] if rva >= 0 else bytes(len(data)), blob, loader=run["how"] == "loader")
            if found and found[1] not in seen:
                seen.add(found[1])
                results.append({"kind": found[0], "data": found[1], "how": run["how"], "routine": run["routine"],
                                "start": run["start"], "rva": rva})
    return {"runs": len(done), "results": results}


def recover(pe: Any, blob: bytes, out: Path) -> dict[str, Any]:
    """What was decrypted, in files: {status, detail, runs, files [{name, kind, size}], findings, _files}."""
    got = scan(pe, blob)
    rec: dict[str, Any] = {"status": "ok", "runs": got["runs"], "files": [], "findings": [], "_files": []}
    texts = [r for r in got["results"] if r["kind"] == "text"]
    parts = [(r, "decrypted-" + (f"loader-{r['rva']:x}.bin" if r["how"] == "loader" else
                                 f"program-{n}.exe" if r["kind"] == "program" else f"data-{n}.bin"), r["data"])
             for n, r in enumerate((r for r in got["results"] if r["kind"] != "text"), 1)][:20]
    if texts:
        parts.append((texts[0], "decrypted-strings.txt", b"\n".join(_plain(r["data"]) for r in texts[:500]) + b"\n"))
    for r, name, data in parts:
        out.mkdir(parents=True, exist_ok=True)
        (out / name).write_bytes(data)
        rec["files"].append({"name": name, "kind": r["kind"], "size": len(data), "routine": f"{r['routine']:#x}"})
        rec["_files"].append((str(out / name), name))
    if not parts:
        rec["detail"] = f"{got['runs']} stretch(es) of code run on an emulated CPU: nothing was decrypted" if got["runs"] else \
            "no routine with the shape of a decryption loop"
        return rec
    program = any(r["kind"] == "program" for r in got["results"])
    rec["detail"] = f"{len(parts)} file(s) decrypted on an emulated CPU, running only the routines that decrypt ({got['runs']} stretches)"
    first = " · ".join(_plain(r["data"])[:200].decode("latin-1") for r in texts[:8])
    rec["findings"].append({
        "tool": "emulation", "rule": "pe_decrypted_by_emulation", "severity": "medium" if program else "low", "location": "",
        "detail": ("a program" if program else "text" if texts else "code or data") + " that was encrypted inside this one, obtained by "
                  "running only its own decryption routine on an emulated CPU (no Windows, no files, no network), in the Nested tab"
                  " · T1140", "evidence": first or ", ".join(f["name"] for f in rec["files"])})
    return rec


def _plain(b: bytes) -> bytes:
    """One line of text for each string, UTF-16 as plain text."""
    return b"\n".join(t[::2] if t[1:2] == b"\0" else t for t in _TEXT.findall(b)) or b
