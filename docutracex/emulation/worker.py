"""Runs stretches of a program on an emulated CPU, and gives the bytes they wrote.

A separate process (``python -I worker.py < job.json``): Unicorn (GPL-2) is never imported by DocuTraceX itself. The
memory holds the image of the program and a stack, and nothing else. The first thing that would need Windows stops it:
a call to an API (its address is not there), the PEB, an interrupt, a system call. So do a jump into bytes that the
stretch itself wrote (what was decrypted is never run), the end of the stretch, and the limits of time and writes.

Input JSON: {"image": base64, "base": n, "x64": bool, "runs": [{"start": rva, "until": rva or 0}], "seconds": total}.
Output JSON: {"runs": [{"stop": why, "at": rva, "written": [[rva, base64]], "stack": [base64]}]}.
"""

from __future__ import annotations

import base64
import json
import sys
import time

STACK_SIZE = 0x100000
FRAME = 0x20000                                                # room over the stack pointer, for the locals of the caller
RUN_SECONDS, MAX_BLOCKS, MAX_WRITES = 4, 3_000_000, 4_000_000
MAX_OUT = 8 * 1024 * 1024


def _spans(marks: bytearray, gap: int = 8) -> list[tuple[int, int]]:
    """[(start, end)] of what is marked, joining what is almost together."""
    out: list[list[int]] = []
    at = marks.find(1)
    while at >= 0:
        end = marks.find(0, at)
        end = len(marks) if end < 0 else end
        if out and at - out[-1][1] <= gap:
            out[-1][1] = end
        else:
            out.append([at, end])
        at = marks.find(1, end)
    return [(a, b) for a, b in out]


def run_one(image: bytes, base: int, x64: bool, start: int, until: int, seconds: float) -> dict:
    from unicorn import (
        UC_ARCH_X86,
        UC_HOOK_BLOCK,
        UC_HOOK_INSN,
        UC_HOOK_INTR,
        UC_HOOK_MEM_WRITE,
        UC_MODE_32,
        UC_MODE_64,
        Uc,
        UcError,
    )
    from unicorn import x86_const as x
    mu = Uc(UC_ARCH_X86, UC_MODE_64 if x64 else UC_MODE_32)
    if hasattr(mu, "ctl_set_tcg_buffer_size"):                 # (it takes 1 GB of addresses if it is not told)
        mu.ctl_set_tcg_buffer_size(32 * 1024 * 1024)
    size = len(image) + 0xFFF & ~0xFFF
    mu.mem_map(base, size)
    mu.mem_write(base, image)
    top = 0x7FFF00000000 if x64 else 0x7F000000
    if base < top + STACK_SIZE and top < base + size:          # (an image where the stack goes)
        top = 0x10000000
    mu.mem_map(top, STACK_SIZE)
    sp = top + STACK_SIZE - FRAME
    mu.reg_write(x.UC_X86_REG_RSP if x64 else x.UC_X86_REG_ESP, sp)
    mu.reg_write(x.UC_X86_REG_RBP if x64 else x.UC_X86_REG_EBP, sp + FRAME - 0x1000)
    marks, on_stack = bytearray(size), bytearray(STACK_SIZE)
    state = {"stop": "", "at": start, "writes": 0, "blocks": 0}

    def write(uc, _access, addr, n, _value, _user):
        state["writes"] += 1
        if state["writes"] > MAX_WRITES:
            state["stop"] = "limit"
            uc.emu_stop()
        elif base <= addr < base + size - n:
            marks[addr - base:addr - base + n] = b"\1" * n
        elif top <= addr < top + STACK_SIZE - n:
            on_stack[addr - top:addr - top + n] = b"\1" * n

    def block(uc, addr, n, _user):
        state["blocks"] += 1
        state["at"] = addr - base
        if not base <= addr < base + size:
            state["stop"] = "outside"
        elif any(marks[addr - base:addr - base + max(n, 1)]):
            state["stop"] = "decrypted"
        elif state["blocks"] > MAX_BLOCKS:
            state["stop"] = "limit"
        else:
            return
        uc.emu_stop()

    def interrupt(uc, _n, _user):
        state["stop"] = "interrupt"
        uc.emu_stop()
    mu.hook_add(UC_HOOK_MEM_WRITE, write)
    mu.hook_add(UC_HOOK_BLOCK, block)
    mu.hook_add(UC_HOOK_INTR, interrupt)
    # (without a hook, Unicorn goes past a system call as if it were nothing)
    for ins in (x.UC_X86_INS_SYSCALL, x.UC_X86_INS_SYSENTER):
        mu.hook_add(UC_HOOK_INSN, lambda uc, _user: interrupt(uc, 0, None), None, 1, 0, ins)
    t0 = time.monotonic()
    try:
        mu.emu_start(base + start, base + until if until else base + size, timeout=int(max(seconds, 0.1) * 1_000_000))
        if not state["stop"]:
            state["stop"] = "limit" if time.monotonic() - t0 >= seconds else "end"
    except UcError as exc:
        state["stop"] = state["stop"] or f"outside ({exc})"
    left = MAX_OUT
    out: dict = {"stop": state["stop"], "at": state["at"], "written": [], "stack": []}
    for a, b in _spans(marks):
        if b - a >= 8 and left > 0:
            out["written"].append([a, base64.b64encode(bytes(mu.mem_read(base + a, min(b - a, left)))).decode()])
            left -= b - a
    # (under the stack pointer there is only what the routines used for themselves)
    for a, b in _spans(on_stack[STACK_SIZE - FRAME:]):
        if b - a >= 8 and left > 0:
            out["stack"].append(base64.b64encode(bytes(mu.mem_read(sp + a, min(b - a, left)))).decode())
            left -= b - a
    return out


def main() -> int:
    if sys.platform != "win32":                                # (on Windows, the container has its own limits)
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (2 << 30, 2 << 30))
    job = json.loads(sys.stdin.read())
    image, done, end = base64.b64decode(job["image"]), [], time.monotonic() + job["seconds"]
    for r in job["runs"]:
        left = end - time.monotonic()
        if left <= 0:
            break
        try:
            done.append(run_one(image, job["base"], job["x64"], r["start"], r.get("until") or 0, min(left, RUN_SECONDS)))
        except Exception as exc:  # noqa: BLE001  (one stretch must not lose the others)
            done.append({"stop": f"error ({type(exc).__name__})", "at": r["start"], "written": [], "stack": []})
    sys.stdout.write(json.dumps({"runs": done}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
