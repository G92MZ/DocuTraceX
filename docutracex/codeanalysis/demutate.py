"""Undo the call / jump mutation of code obfuscators that hide control flow behind ``ret``.

Perses (and obfuscators like it) rewrite every ``call f`` of a function they move as::

    sub rsp, 8 ; push r ; lea r, [return] ; mov [rsp+8], r ; pop r       <- push the return address
    sub rsp, 8 ; push r ; <constant arithmetic> ; xchg [rsp+8], r
    mov r, 0x6000… ; rol ; bswap ; mov r, gs:[r] ; mov r, [r+0x10]        <- TEB → PEB → ImageBase
    add [rsp+8], r ; pop r ; ret                                         <- "return" into f

an imported API the same way through its import-table slot, and every ``jmp`` as the second half alone
(or ``call $+5 ; add qword [rsp], imm ; ret``). Disassemblers and decompilers take each ``ret`` for the
end of the function: the program's own functions are never reached and every function stops at its
first call. Each such block is run here in an emulator (the program's image mapped, a fake TEB / PEB
whose image base is the real one) up to its ``ret``; what it would return into is the real target, and
the block is rewritten in a copy of the file as the plain ``call`` / ``call [slot]`` / ``jmp`` it
replaced. Addresses do not change: the copy is analysed in place of the original.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from ..logging_config import get_logger

log = get_logger(__name__)

MAX_FILE = 64 << 20          # larger files are analysed as they are
TIME_S = 60.0                # the whole pass; past it, the file is analysed as it is
_SCRIPT = Path(__file__).with_name("demutate_emu.py")


def available() -> bool:
    return importlib.util.find_spec("unicorn") is not None


def patches(data: bytes) -> list[tuple[int, bytes, str]]:
    """(file offset, new bytes, kind) for every call / jump stub found; kind is call / import / jmp.
    The emulation runs in a separate, resource-limited process (``demutate_emu``); [] when it is not
    installed, fails, crashes or runs out of time."""
    if not available() or len(data) > MAX_FILE:
        return []
    from .. import limits
    lim = limits.default("emu")
    try:
        lp = limits.spawn([sys.executable, "-I", str(_SCRIPT), str(TIME_S)], lim, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out_b, err_b, timed_out = limits.communicate(lp, max(TIME_S, 0) + 30, data)
        hit = limits.cause(lp, timed_out, err_b)
        if hit or lp.proc.returncode:
            log.info("demutate: %s; analysing the file as it is",
                     limits.describe(hit, lim, TIME_S + 30) if hit else
                     (out_b or err_b or b"").decode("utf-8", "replace").strip()[-200:]
                     or f"exit code {lp.proc.returncode}")
            return []
        out = json.loads((out_b or b"[]").decode("utf-8", "replace") or "[]")
    except (ValueError, OSError) as exc:
        log.info("demutate: %s; analysing the file as it is", exc)
        return []
    return [(int(o), bytes.fromhex(h), str(k)) for o, h, k in out]


def _folds(data: bytes) -> list[tuple[int, bytes, str]]:
    """The ``peephole`` folds (lea / constant / overlap) in the sections an obfuscator added: the code it
    moved there. The program's own section is left as the compiler wrote it."""
    from . import peephole
    from .demutate_emu import _pe                         # header parsing only: no emulator imported
    info = _pe(data)
    if not info:
        return []
    execs = [s for s in info["secs"] if s["exec"]]
    out: list[tuple[int, bytes, str]] = []
    for s in execs[1:]:
        if s["vm"] or s["name"] == b".rtcod":
            continue
        out += peephole.patches(data[s["raw"]:s["raw"] + s["rsize"]], s["raw"], s["va"], info["iat"])
    return out


def _unflatten(data: bytes) -> list[tuple[int, bytes, str]]:
    """``peephole.flattening`` in the sections an obfuscator added."""
    from . import peephole
    from .demutate_emu import _pe
    info = _pe(data)
    if not info:
        return []
    out: list[tuple[int, bytes, str]] = []
    for s in [s for s in info["secs"] if s["exec"]][1:]:
        if not (s["vm"] or s["name"] == b".rtcod"):
            out += peephole.flattening(data[s["raw"]:s["raw"] + s["rsize"]], s["raw"])
    return out


_CACHE: dict[str, tuple[Path | None, dict[str, int]]] = {}
_DIR: tempfile.TemporaryDirectory | None = None


def patched(path: Path) -> tuple[Path | None, dict[str, int]]:
    """A copy of ``path`` with its call / jump stubs rewritten and its mutated instructions folded, and how
    many of each; (None, {}) when the
    file has none. Cached for the process (the same file is analysed, then decompiled on demand)."""
    global _DIR
    if Path(path).stat().st_size > MAX_FILE:
        return None, {}
    data = Path(path).read_bytes()
    key = hashlib.sha256(data).hexdigest()
    if key in _CACHE and (_CACHE[key][0] is None or _CACHE[key][0].is_file()):
        return _CACHE[key]
    ps = patches(data)
    taken = sorted((o, o + len(b)) for o, b, _k in ps)
    for o, b, k in _folds(data):                          # Alcatraz-style instruction mutation
        if not any(a < o + len(b) and o < e for a, e in taken):
            ps.append((o, b, k))
    counts: dict[str, int] = {}
    for _o, _b, k in ps:
        counts[k] = counts.get(k, 0) + 1
    if sum(counts.values()) < 3:                          # a shape that happens to fit: not an obfuscator
        _CACHE[key] = (None, {})
        return _CACHE[key]
    buf = bytearray(data)
    for o, b, _k in ps:
        buf[o:o + len(b)] = b
    for o, b, k in _unflatten(bytes(buf)):                # on the folded bytes: the dispatcher's states read
        buf[o:o + len(b)] = b
        counts[k] = counts.get(k, 0) + 1
    if _DIR is None:
        _DIR = tempfile.TemporaryDirectory(prefix="dtx-demut-")
    out = Path(_DIR.name) / f"{key[:16]}{Path(path).suffix or '.exe'}"
    out.write_bytes(bytes(buf))
    _CACHE[key] = (out, counts)
    return _CACHE[key]
