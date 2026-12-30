"""Which stretches of a program are worth emulating: calls to routines with the shape of a decryption loop."""

from __future__ import annotations

import bisect
from typing import Any

MAX_CODE = 4 * 1024 * 1024
MAX_ROUTINES, MAX_CALLS = 16, 6
_BACK = 24                                                     # instructions before a call that can prepare it
_MIX = {"xor", "add", "sub", "not", "neg", "rol", "ror"}
_LEAVES = {"ret", "retf", "int3", "int", "hlt", "syscall", "sysenter", "ud2", "iretd"}


def _loop_decrypts(body: list[tuple[int, int, str, str]]) -> bool:
    """A loop that mixes data (a xor that is not to clear a register, or two other operations) and writes it to memory."""
    mixed = xored = wrote = False
    n = 0
    for _at, _size, name, ops in body:
        if name == "call":
            return False
        dst, _, src = ops.partition(", ")
        to_memory = "[" in dst and "[e" + "sp" not in dst and "[rsp" not in dst
        if name in _MIX:
            if name == "xor" and dst != src:
                xored = True
            elif name != "xor" and not (name in ("add", "sub") and src in ("1", "4", "8", "-1")):
                n += 1
            wrote |= to_memory and name not in ("add", "sub") or to_memory and "[" not in src
        elif name == "mov" and to_memory and not src.startswith("0x") and not src.isdigit():
            wrote = True
        elif name.startswith("stos"):
            wrote = True
    mixed = xored or n >= 2
    return mixed and wrote


def calls(image: bytes | bytearray, code: list[tuple[int, int]], base: int, x64: bool) -> list[dict[str, Any]]:
    """[{start, until, routine}] as addresses from the base: from the first instruction that prepares each call, up to the
    one after it. ``code``: (address, size) of each stretch of code."""
    try:
        from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs
    except ImportError:
        return []
    cs = Cs(CS_ARCH_X86, CS_MODE_64 if x64 else CS_MODE_32)
    cs.skipdata = True
    ins: list[tuple[int, int, str, str]] = []
    left = MAX_CODE
    for at, size in code:
        size = min(size, left, len(image) - at)
        left -= max(size, 0)
        if size > 0:
            ins += cs.disasm_lite(bytes(image[at:at + size]), base + at)
    where = [i[0] for i in ins]
    index = {a: n for n, a in enumerate(where)}

    def target(ops: str) -> int:
        try:
            return int(ops, 16) if ops.startswith("0x") else -1
        except ValueError:
            return -1
    called: dict[int, list[int]] = {}
    for n, (_at, _size, name, ops) in enumerate(ins):
        if name == "call" and (t := target(ops)) in index:
            called.setdefault(t, []).append(n)
    starts = sorted(called)
    routines: dict[int, None] = {}
    for n, (at, _size, name, ops) in enumerate(ins):
        if name[0] not in "jl" or name in ("jmp", "lea", "leave", "lodsb", "lodsd", "lock"):
            continue
        t = target(ops)
        if not 0 < at - t <= 0x400 or t not in index or not _loop_decrypts(ins[index[t]:n]):
            continue
        k = bisect.bisect_right(starts, t) - 1
        if k >= 0 and t - starts[k] <= 0x800 and (k + 1 == len(starts) or starts[k + 1] > at):
            routines[starts[k]] = None
    out: list[dict[str, Any]] = []
    # (a routine called everywhere is rather a hash or a copy: the ones with fewest calls go first)
    for r in sorted(routines, key=lambda a: len(called[a]))[:MAX_ROUTINES]:
        for n in called[r][:MAX_CALLS]:
            first = n
            while first and n - first < _BACK:
                _a, _s, name, _o = ins[first - 1]
                if name in _LEAVES or name == "call" or name[0] == "j" or name == ".byte" or name.startswith("loop"):
                    break
                first -= 1
            out.append({"start": ins[first][0] - base, "until": ins[n][0] + ins[n][1] - base, "routine": r - base})
    return out
