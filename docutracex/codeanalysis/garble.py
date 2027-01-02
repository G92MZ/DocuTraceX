"""Garble ``-literals`` string recovery (Go phase 7).

Garble replaces every string literal with a small closure that rebuilds it at
run time and hands the bytes to ``runtime.slicebytetostring``. Candidates are
program functions that call it and nothing but runtime helpers. Each one is
emulated — only that routine, on a simulated CPU, in a separate process, no OS
or APIs (see ``garble_emu``) — and stopped at ``slicebytetostring``: its
arguments are the decoded string. Results are marked "reconstructed by
emulation". x86-64 only (the patterns of Go's register ABI).

Recent versions of Garble leave no closure: the text is rebuilt in the middle of
the function that uses it. ``inline`` runs only the code right before each call
of the author's functions, and keeps the calls that receive a text built there.
It needs no disassembler, just the function table.
"""

from __future__ import annotations

import bisect
import importlib.util
import json
import string
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

MAX_JOBS = 300
MAX_FN_SIZE = 8192
TIMEOUT = 120
SBTS = ("runtime.slicebytetostring",)
_PRINT = set(string.printable.encode())


def available() -> bool:
    return importlib.util.find_spec("unicorn") is not None


def candidates(full: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for f in full.get("functions") or []:
        cn = f.get("callee_names") or []
        if not any(n in SBTS for n in cn) or (f.get("size") or 0) > MAX_FN_SIZE:
            continue
        others = [n for n in cn if not n.startswith("runtime.")]
        if others:
            continue                                        # a real function, not a literal-decoding closure
        out.append(f)
    return out[:MAX_JOBS]


def _emulate(job: dict[str, Any], timeout: int) -> tuple[Any, dict[str, Any]]:
    """(output of the emulator, {}) or (None, why there is none)."""
    from .. import limits
    lim = limits.default("emu")
    try:
        lp = limits.spawn([sys.executable, "-I", str(Path(__file__).with_name("garble_emu.py"))], lim, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out_b, err_b, timed_out = limits.communicate(lp, timeout, json.dumps(job).encode())
        hit = limits.cause(lp, timed_out, err_b)
        if hit:
            return None, {"status": "failed", "detail": "emulator " + limits.describe(hit, lim, timeout), "limit_hit": hit}
        if lp.proc.returncode:
            err = (err_b or b"").decode("utf-8", "replace").strip().splitlines()
            return None, {"status": "failed",
                          "detail": f"emulator: {(err[-1] if err else 'exit code ' + str(lp.proc.returncode))}"[:300]}
        return json.loads((out_b or b"[]").decode("utf-8", "replace") or "[]"), {}
    except (ValueError, OSError) as exc:
        return None, {"status": "failed", "detail": f"emulator: {exc}"[:300]}


def _sections(data: bytes, binf) -> list[list[Any]]:
    return [[s.va, data[s.offset:s.offset + s.size].hex()] for s in binf.sections if s.va and s.offset and s.size]


MAX_SITES = 40_000
MAX_GAP = 9000                        # bytes of code before a call that may build its text
MAX_INLINE_CODE = 24 * 1024 * 1024
MAX_INLINE_IMAGE = 64 * 1024 * 1024


def inline(data: bytes, binf, names: list[dict[str, Any]], module: str = "", seconds: float = 40.0) -> list[dict[str, Any]]:
    """[{function, addr, value, calls}] of the texts that the author's functions rebuild right before they use them."""
    import numpy as np

    from ..golang import uses
    if (binf.arch or "").lower() not in ("amd64", "x86_64", "x86-64", "x64") or not available():
        return []
    if sum(s.size for s in binf.sections if s.va and s.offset) > MAX_INLINE_IMAGE:
        return []
    by = {f["start"]: f for f in names}
    mine = {f["start"] for f in names if uses.own(f, module)}
    if not mine:
        return []
    low, top = min(by), max(f["end"] for f in names)
    sites: list[list[Any]] = []
    where: dict[int, str] = {}
    called: list[tuple[int, int]] = []                          # (call, target) in the author's functions, in order
    left = MAX_INLINE_CODE
    for start in sorted(mine, key=lambda v: (not by[v]["name"].startswith("main."), v)):
        size, off = by[start]["end"] - start, binf.va_to_off(start)
        if off is None or not 8 <= size <= left:
            continue
        left -= size
        code = data[off:off + size]
        line: list[int] = []
        for i in np.flatnonzero(np.frombuffer(code, np.uint8)[:-4] == 0xE8).tolist():
            target = start + i + 5 + struct.unpack_from("<i", code, i + 1)[0]
            if not low <= target < top:
                continue
            call = start + i
            called.append((call, target))
            if target in by and target not in mine and len(sites) < MAX_SITES:
                back = [*([start] if len(line) < 8 else []), *(line[-k] + 5 for k in (8, 4, 2, 1) if len(line) >= k)]
                back = [b for b in back if 20 <= call - b <= MAX_GAP]
                if back:
                    sites.append([call, back])
                    where[call] = by[start]["name"]
            line.append(call)
    if not sites:
        return []
    got, _why = _emulate({"sections": _sections(data, binf), "sites": sites, "text": [low, top], "max_insn": 20_000, "seconds": seconds},
                         int(seconds) + 30)
    called.sort()

    def given_to(call: int) -> str:
        """The first function that is not of the runtime, at most a few calls after the text is made."""
        i = bisect.bisect_left(called, (call, 0))
        for c, t in called[i:i + 4]:
            name = by.get(t, {}).get("name") or ""
            if c - call > 300:
                break
            if name and not name.startswith("runtime."):
                return name
        return ""
    made: dict[int, dict[str, list[int]]] = {}                  # instruction → text → [runs that gave it, call]
    makers = {a for a, f in by.items() if f["name"] == "runtime.slicebytetostring"} or None
    growing = set() if makers else _growing(got or [], where)
    for call, text, runs, at, target in got or []:
        if (target not in makers) if makers else (target in growing):
            continue                                            # a text in the making: the call gives it more room
        one = made.setdefault(at, {}).setdefault(bytes.fromhex(text).decode("ascii", "replace"), [0, call])
        one[0] += runs
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for texts in made.values():
        kept: list[str] = []
        for value in sorted(texts, key=lambda v: -texts[v][0])[:200]:
            # a run that began too late leaves some characters wrong: the same text, told apart by where it is made
            if any(len(k) == len(value) and 2 * sum(a != b for a, b in zip(k, value, strict=True)) < len(k) for k in kept):
                continue
            kept.append(value)
            call = texts[value][1]
            out.setdefault((where[call], value), {"function": where[call], "addr": call, "value": value, "calls": given_to(call)})
    return sorted(out.values(), key=lambda t: t["addr"])


def _growing(got: list[list[Any]], where: dict[int, str]) -> set[int]:
    """The functions that are given the same text again and again, each time longer (``growslice``)."""
    seen: dict[int, dict[str, set[str]]] = {}
    for call, text, _runs, _at, target in got:
        seen.setdefault(target, {}).setdefault(where[call], set()).add(text)
    out = set()
    for target, fns in seen.items():
        total = part = 0
        for texts in fns.values():
            row = sorted(texts)[:5000]
            total += len(row)
            part += sum(len(a) >= 6 and b.startswith(a) for a, b in zip(row, row[1:]))
        if total >= 20 and part * 3 > total:
            out.add(target)
    return out


def recover(full: dict[str, Any], data: bytes, binf, names: list[dict[str, Any]], mode: str) -> dict[str, Any]:
    res: dict[str, Any] = {"status": "ok", "strings": [], "candidates": 0, "failed": []}
    if mode != "go":
        return {"status": "skipped", "detail": "Go binaries only", "strings": []}
    if (binf.arch or "").lower() not in ("amd64", "x86_64", "x86-64", "x64"):
        return {"status": "skipped", "detail": f"x86-64 only (this is {binf.arch or 'unknown'})", "strings": []}
    cands = candidates(full)
    res["candidates"] = len(cands)
    if not cands:
        return res
    if not available():
        res.update(status="unavailable", detail="the Unicorn emulator is not installed in the portable Python "
                                                "(Diagnostics → Retry tool-deps)")
        return res
    sbts = [n["start"] for n in names if n["name"] in SBTS]
    if not sbts:
        return {"status": "skipped", "detail": "runtime.slicebytetostring not in the function table", "strings": []}
    job = {"sections": _sections(data, binf), "jobs": [{"entry": f["addr"]} for f in cands], "sbts": sbts,
           "functions": [n["start"] for n in names], "max_insn": 200000}
    out, why = _emulate(job, TIMEOUT)
    if why:
        res.update(why)
        return res
    by = {f["addr"]: f for f in cands}
    for r in out:
        f = by.get(r["entry"])
        if f is None:
            continue
        if "value" not in r:
            res["failed"].append({"function": f["name"], "detail": r.get("error", "")})
            continue
        raw = bytes.fromhex(r["value"])
        text = raw.decode("utf-8", "replace")
        res["strings"].append({"function": f["name"], "addr": f["addr"], "value": text[:2000], "size": len(raw),
                               "printable": all(b in _PRINT for b in raw),
                               "status": "reconstructed", "method": "emulation (Garble literal)"})
    res["failed"] = res["failed"][:100]
    return res
