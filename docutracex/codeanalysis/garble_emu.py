"""Bounded emulation of Go string-decoding routines (Garble ``-literals``).

Run as a separate process (``python -I garble_emu.py < job.json``): Unicorn
(GPL-2) is never imported by DocuTraceX itself. Only the given routine runs,
on a simulated x86-64 CPU: the binary's sections are mapped read-only into an
empty address space, with a fake stack and a fake goroutine (``g``) so the
stack check never fires. There is no operating system, no API, no file, no
network: every other call returns 0 at once. The routine is stopped when it
reaches ``runtime.slicebytetostring`` (whose ``ptr`` / ``len`` arguments are
the decoded string), at a time / instruction limit, or on anything unexpected.

Input JSON: {"sections": [[va, hex]], "jobs": [{"entry": va}], "sbts": [va],
"functions": [va], "max_insn": n}. Output JSON: [{"entry", "value" | "error"}].

Recent versions of Garble rebuild the text inside the function that uses it. For
those the input has ``"sites": [[call, [start, …]]]`` and ``"text": [low, top]``
(the addresses of the code): it runs from each start up to the call, and every
call on the way is skipped as if it had given a piece of fresh memory. One that
receives a piece of memory and its length, all of it text, is the one that makes
the string. Output JSON: [[call, hex, runs, at, target]]: the call the run was for, how many
of its runs gave that text, the instruction that made it and the function it calls.
"""

from __future__ import annotations

import json
import re
import sys
import time

PAGE = 0x1000
STACK, STACK_SIZE = 0x7F0000000000, 0x100000
GPTR = 0x7E0000000000
SENTINEL = 0x7D0000000000


def _run(sections: list[tuple[int, bytes]], entry: int, sbts: set[int], funcs: set[int], max_insn: int) -> dict:
    from unicorn import (
        UC_ARCH_X86,
        UC_HOOK_CODE,
        UC_HOOK_MEM_UNMAPPED,
        UC_MODE_64,
        UC_PROT_ALL,
        Uc,
        UcError,
    )
    from unicorn.x86_const import (
        UC_X86_REG_R14,
        UC_X86_REG_RAX,
        UC_X86_REG_RBX,
        UC_X86_REG_RCX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSP,
    )

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mapped: list[tuple[int, int]] = []

    def map_range(lo: int, hi: int) -> None:
        lo, hi = lo & ~(PAGE - 1), (hi + PAGE - 1) & ~(PAGE - 1)
        for a, b in mapped:                                   # skip what is already mapped
            if a <= lo < b:
                lo = b
            if a < hi <= b:
                hi = a
        if hi > lo:
            mu.mem_map(lo, hi - lo, UC_PROT_ALL)
            mapped.append((lo, hi))
    for va, data in sections:
        map_range(va, va + max(len(data), 1))
    for va, data in sections:
        mu.mem_write(va, data)
    map_range(STACK, STACK + STACK_SIZE)
    map_range(GPTR, GPTR + PAGE)                               # g: stackguard0 = 0, the stack check never trips
    map_range(SENTINEL, SENTINEL + PAGE)
    rsp = STACK + STACK_SIZE - 0x2000
    mu.mem_write(rsp, SENTINEL.to_bytes(8, "little"))
    mu.reg_write(UC_X86_REG_RSP, rsp)
    mu.reg_write(UC_X86_REG_R14, GPTR)
    out: dict = {}
    extra = [0]

    def on_code(uc, addr, size, _user):
        if addr in sbts:
            ptr, n = uc.reg_read(UC_X86_REG_RBX), uc.reg_read(UC_X86_REG_RCX)
            if 0 < n <= 4096:
                try:
                    out["value"] = bytes(uc.mem_read(ptr, n))
                except UcError:
                    out["error"] = "string outside mapped memory"
            else:
                out["error"] = f"implausible length {n}"
            uc.emu_stop()
        elif addr == SENTINEL:
            out.setdefault("error", "returned without building a string")
            uc.emu_stop()
        elif addr in funcs and addr != entry:                  # any other call: return 0 at once (no runtime, no API)
            sp = uc.reg_read(UC_X86_REG_RSP)
            ret = int.from_bytes(uc.mem_read(sp, 8), "little")
            uc.reg_write(UC_X86_REG_RSP, sp + 8)
            uc.reg_write(UC_X86_REG_RAX, 0)
            uc.reg_write(UC_X86_REG_RIP, ret)

    def on_unmapped(uc, _access, addr, size, _value, _user):
        if extra[0] >= 64:
            return False
        extra[0] += 1
        map_range(addr, addr + max(size, 1))                    # zero page (heap-like scratch), bounded
        return True
    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
    try:
        mu.emu_start(entry, SENTINEL + 0x10, timeout=2_000_000, count=max_insn)
    except UcError as exc:
        out.setdefault("error", f"emulation stopped: {exc}")
    if "value" not in out and "error" not in out:
        out["error"] = "limit reached"
    return out


HEAP, HEAP_SIZE, PIECE = 0x7C0000000000, 0x200000, 0x1000
MAX_TEXT = 2048
_OURS = re.compile(rb"1363394\d{8}|0{12}")            # the address of a piece written as a number, or an empty one
_TEXT = frozenset(range(32, 127)) | {9, 10, 13}


def _stops(va: int, data: bytes, low: int, top: int, targets: dict[int, int]) -> bytes:
    """The code with every call to another function of the program turned into a stop."""
    out, at = bytearray(data), data.find(b"\xe8")
    while 0 <= at <= len(data) - 5:
        target = va + at + 5 + int.from_bytes(data[at + 1:at + 5], "little", signed=True)
        if low <= va + at < top and low <= target < top:
            targets[va + at] = target
            out[at:at + 5] = b"\xcc\x90\x90\x90\x90"
            at += 4
        at = data.find(b"\xe8", at + 1)
    return bytes(out)


def _inline(sections: list[tuple[int, bytes]], sites: list, text: list[int], max_insn: int, seconds: float) -> list:
    from unicorn import UC_ARCH_X86, UC_HOOK_INTR, UC_MODE_64, Uc, UcError
    from unicorn import x86_const as x
    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    spans: list[list[int]] = []
    for lo, hi in sorted((va & ~(PAGE - 1), (va + len(data) + PAGE - 1) & ~(PAGE - 1)) for va, data in sections if data):
        if spans and lo <= spans[-1][1]:
            spans[-1][1] = max(hi, spans[-1][1])
        else:
            spans.append([lo, hi])
    for lo, hi in spans:
        mu.mem_map(lo, hi - lo)
    targets: dict[int, int] = {}
    for va, data in sections:
        mu.mem_write(va, _stops(va, data, *text, targets))
    mu.mem_map(STACK, 0x40000)
    mu.mem_map(GPTR, PAGE)
    mu.mem_map(HEAP, HEAP_SIZE)
    used = [0]

    def piece() -> int:
        used[0] = (used[0] + PIECE) % HEAP_SIZE
        mu.mem_write(HEAP + used[0], bytes(PIECE))
        return HEAP + used[0]

    def built(ptr: int, n: int) -> bytes:
        if 3 <= n <= MAX_TEXT and (STACK <= ptr < STACK + 0x40000 - n or HEAP <= ptr < HEAP + HEAP_SIZE - n):
            raw = bytes(mu.mem_read(ptr, n))
            if _TEXT.issuperset(raw) and len(set(raw)) > 1 and not _OURS.search(raw):
                return raw
        return b""
    found: list[tuple[int, bytes]] = []

    def on_intr(uc, number, _user):
        if number == 3:
            ptr, n = uc.reg_read(x.UC_X86_REG_RBX), uc.reg_read(x.UC_X86_REG_RCX)
            raw = built(ptr, n)
            if raw:                                             # the string is that memory: what the code does next is right
                found.append((uc.reg_read(x.UC_X86_REG_RIP), raw))
                uc.reg_write(x.UC_X86_REG_RAX, ptr)
                uc.reg_write(x.UC_X86_REG_RBX, n)
                return
            uc.reg_write(x.UC_X86_REG_RAX, piece())
            uc.reg_write(x.UC_X86_REG_R11, GPTR + 0x800)         # where the write barrier says to note the pointers
        else:
            uc.emu_stop()
    mu.hook_add(UC_HOOK_INTR, on_intr)
    zero = [getattr(x, "UC_X86_REG_" + r) for r in ("RBX", "RCX", "RDX", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R15")]
    args = [x.UC_X86_REG_RAX, x.UC_X86_REG_RBX, x.UC_X86_REG_RCX]
    clean = mu.context_save()
    end = time.monotonic() + seconds
    out = []
    for call, starts in sites:
        votes: dict[tuple[int, bytes], int] = {}
        for start in starts:
            if time.monotonic() > end:
                return out
            found.clear()
            mu.context_restore(clean)
            for reg in zero:
                mu.reg_write(reg, 0)
            mu.mem_write(STACK + 0x10000, bytes(0xC000))
            mu.reg_write(x.UC_X86_REG_RSP, STACK + 0x14000)
            mu.reg_write(x.UC_X86_REG_RBP, STACK + 0x1A000)
            mu.reg_write(x.UC_X86_REG_R14, GPTR)
            mu.reg_write(x.UC_X86_REG_RAX, piece())
            try:
                mu.emu_start(start, call, 200_000, max_insn)
            except UcError:                                     # what it had built before is still good
                pass
            else:
                if mu.reg_read(x.UC_X86_REG_RIP) == call:
                    a = [mu.reg_read(r) for r in args]
                    found.append((call, built(a[1], a[2]) or built(a[0], a[1])))
            for one in dict.fromkeys(found):
                if one[1]:
                    votes[one] = votes.get(one, 0) + 1
        out += [[call, raw.hex(), n, at, targets.get(at, targets.get(at - 1, 0))] for (at, raw), n in votes.items()]
    return out


def main() -> int:
    job = json.loads(sys.stdin.read())
    sections = [(int(va), bytes.fromhex(h)) for va, h in job["sections"]]
    if "sites" in job:
        sys.stdout.write(json.dumps(_inline(sections, job["sites"], job["text"], int(job["max_insn"]), float(job["seconds"]))))
        return 0
    sbts = {int(x) for x in job["sbts"]}
    funcs = {int(x) for x in job["functions"]}
    res = []
    for j in job["jobs"]:
        r = _run(sections, int(j["entry"]), sbts, funcs, int(job.get("max_insn", 200000)))
        res.append({"entry": j["entry"], **({"value": r["value"].hex()} if "value" in r else {"error": r["error"]})})
    sys.stdout.write(json.dumps(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
