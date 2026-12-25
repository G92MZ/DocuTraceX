"""Code analysis engine (Rizin + rz-ghidra): functions, calls, strings,
disassembly and pseudocode of native binaries — statically.

Shared by the Go Malware Intelligence (function names from GoReSym / the
pclntab) and by any native PE / ELF (Rizin's own analysis). Flow:

1. **Inventory**: define the functions (Go: from the name table; native:
   Rizin ``aa``), read their size, blocks, complexity, loops, calls and data
   references, and their instructions (``afij`` / ``pdfj``).
2. **Context**: callers / callees, called APIs or Go packages, strings used
   (Go strings rebuilt from pointer + length), XOR loops.
3. **Priority**: score + reasons (``priority.py``).
4. **Decompilation** of the top functions with rz-ghidra (``pdgj``), in
   batches against the time budget.

Limits (env-tunable): 30 min per binary, extended up to 40 while it is still
decompiling; 3 GB of RAM per Rizin process; one code analysis at a time across
the whole app. Pseudocode is a reconstruction — the instructions, addresses
and references it comes from are kept next to it.
"""

from __future__ import annotations

import json
import os
import re
import struct
import time
from pathlib import Path
from typing import Any

from ..logging_config import get_logger
from .. import pefuncs
from . import demutate, kuna, priority, rz

log = get_logger(__name__)

ENGINE_VERSION = "6"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


BUDGET_S = _env_int("DOCUTRACEX_CODE_BUDGET_MIN", 30) * 60
MAX_S = _env_int("DOCUTRACEX_CODE_MAX_MIN", 40) * 60
MEM_MB = _env_int("DOCUTRACEX_CODE_MEM_MB", 3072)
DECOMPILE_N = _env_int("DOCUTRACEX_CODE_DECOMPILE", 100)
DEC_FN_S = _env_int("DOCUTRACEX_CODE_DECOMPILE_FN_S", 90)    # automatic decompilation, per function
DEC_TOTAL_S = _env_int("DOCUTRACEX_CODE_DECOMPILE_TOTAL_S", 600)    # the whole automatic decompilation
DEC_JUNK_S = 120              # … of a program that looks virtualised / protected
DEC_DEVIRT_FN_S = _env_int("DOCUTRACEX_CODE_DEVIRT_FN_S", 150)   # per function when Kuna devirtualises one
DEC_DEVIRT_TOTAL_S = _env_int("DOCUTRACEX_CODE_DEVIRT_TOTAL_S", 1200)   # … and for all of them
INVENTORY_MAX = _env_int("DOCUTRACEX_CODE_FUNCTIONS", 4000)
DISASM_KEEP = 300                 # functions whose instructions are stored
OPS_KEEP = 1500                   # instructions kept per function
MAX_BLOCKS = 400                  # CFG view
BLOCK_OPS = 40
DECOMPILE_MAX_SIZE = _env_int("DOCUTRACEX_CODE_DECOMPILE_MAX_BYTES", 24000)   # bigger: on demand only
DECOMPILE_MAX_SIZE = _env_int("DOCUTRACEX_CODE_DECOMPILE_MAX_BYTES", 24000)   # bigger: on demand only
AAC_MAX_BYTES = 32 << 20       # larger binaries without .pdata: aa only (aac walks every call: minutes)
MAX_FN_BYTES = 256 * 1024     # larger 'functions' are data / zeros walked as code
BATCH = 250
DEC_BATCH = 10
_FLAG_BAD = re.compile(r"[^A-Za-z0-9_.]")
_CALL_TYPES = ("call", "ucall", "icall", "ircall", "rcall", "jmp", "ujmp", "ijmp", "irjmp")
_REG = re.compile(r"^(?:[re]?[abcd]x|[re]?[sd]il?|[re]?[sb]p|r\d{1,2}[dwb]?|[xw]\d{1,2}|lr|pc|ip|eip|rip|e?ax)$")
_CALLEE = re.compile(r"^(?:call|jmp|bl|blx|b)\s+(?:qword |dword )?(?:\[)?([A-Za-z_][\w.@$?]*)")


def available() -> bool:
    exe = rz.executable()
    return exe is not None and rz.sleigh_home(exe) is not None


def _flag(name: str, prefix: str) -> str:
    return prefix + _FLAG_BAD.sub("_", name)[:200]


_CLOSURE = re.compile(r"\.func\d+(\.\d+)*$|\.gowrap\d+$")


def _traits(f: dict[str, Any], mode: str) -> list[str]:
    """Go / program-structure markers of a function (call graph decorations)."""
    names = f.get("callee_names") or []
    name = f.get("name") or ""
    out = []
    if name in ("main.main", "main", "entry0", "WinMain", "wWinMain", "DllMain", "_start") or name.startswith("entry"):
        out.append("entry")
    if name.endswith((".init", ".init.0")) or re.search(r"\.init\.\d+$", name):
        out.append("init")
    if mode == "go":
        if _CLOSURE.search(name):
            out.append("closure")
        if any("runtime.newproc" in n for n in names):
            out.append("goroutine")
        if any(n.startswith(("runtime.deferproc", "runtime.deferreturn")) for n in names):
            out.append("defer")
        if any(n in ("runtime.gopanic", "runtime.gorecover") for n in names):
            out.append("panic/recover")
        if any(n.startswith("reflect.") for n in names):
            out.append("reflection")
        if any(n.startswith("runtime.") and ("itab" in n or "assertE2I" in n or "typeAssert" in n) for n in names):
            out.append("interface")
    if f.get("indirect_calls"):
        out.append("indirect calls")
    return out


def _readable(flag: str) -> str:
    """'sym.imp.KERNEL32.dll_VirtualAlloc' → 'KERNEL32.dll_VirtualAlloc', 'sym.main.foo' → 'main.foo'."""
    for p in ("sym.imp.", "sym.", "go."):
        if flag.startswith(p):
            return flag[len(p):] if p != "sym.imp." else "imp." + flag[len(p):]
    return flag


def _pretty(code: str, annotations: list, names: dict) -> str:  # noqa: ANN001
    """rz-ghidra's pseudocode, named and with MBA / opaque expressions simplified (as Kuna's)."""
    out = _pretty_raw(code, annotations, names)
    try:
        from . import mba
        new, n = mba.simplify_code(out)
    except Exception:  # noqa: BLE001
        return out
    return (f"// DocuTraceX: {n} mixed boolean-arithmetic / opaque expression(s) simplified "
            "(each checked equal on random and corner values)\n" + new) if n else out


def _pretty_raw(code: str, annotations: list[dict[str, Any]], names_by_addr: dict[int, str]) -> str:
    """Put the real (Go) names back where rz-ghidra printed flag names."""
    spans = sorted((a for a in annotations if a.get("type") == "function_name" and a.get("offset") in names_by_addr),
                   key=lambda a: -a["start"])
    for a in spans:
        code = code[:a["start"]] + names_by_addr[a["offset"]] + code[a["end"]:]
    return code


class _Reader:
    """Bytes at virtual addresses (for strings referenced by the code)."""

    def __init__(self, data: bytes):
        from ..golang import binfmt
        self.data = data
        self.bin = binfmt.parse(data)

    def at(self, va: int, n: int) -> bytes:
        off = self.bin.va_to_off(va)
        return self.data[off:off + n] if off is not None and n > 0 else b""

    def is_code(self, va: int) -> bool:
        """Inside a code section (.text / __text / CODE…)."""
        return any(sec.size and sec.va <= va < sec.va + sec.size and sec.name.lower().strip(".") in
                   ("text", "__text", "code", "init", "fini") for sec in self.bin.sections)

    def cstring(self, va: int) -> str:
        raw = self.at(va, 512)
        if not raw:
            return ""
        if len(raw) > 3 and raw[1] == 0 and raw[3] == 0:                  # UTF-16LE
            s = raw.decode("utf-16-le", "replace").split("\x00", 1)[0]
        else:
            s = raw.split(b"\x00", 1)[0].decode("latin-1", "replace")
        return s if len(s) >= 4 and all(c.isprintable() or c in "\t\r\n" for c in s) else ""


_IMM = re.compile(r"mov\s+\w+,\s*(0x[0-9a-f]+|\d+)$")
_XOR_IMM = re.compile(r"xor\s+(?:byte |word |dword |qword )?[^,]+,\s*(0x[0-9a-f]+|\d+)$")


def trampoline_target(data: bytes, fo: int | None, rva: int) -> int | None:
    """Where the stub at ``rva`` (file offset ``fo``) jumps: ``jmp rel32`` / ``jmp rel8``, or Perses' jump through
    a return (``call $+5; add qword [rsp], imm; ret``). None when it is not such a stub."""
    import struct
    if fo is None or fo + 16 > len(data):
        return None
    c = data[fo:fo + 16]
    if c[0] == 0xE9:
        return (rva + 5 + struct.unpack_from("<i", c, 1)[0]) & 0xFFFFFFFF
    if c[0] == 0xEB:
        return (rva + 2 + struct.unpack_from("<b", c, 1)[0]) & 0xFFFFFFFF
    if c[:5] == b"\xe8\x00\x00\x00\x00":                  # call $+5: the return address is rva + 5
        if c[5:9] == b"\x48\x81\x04\x24" and c[13] == 0xC3:      # add qword [rsp], imm32; ret
            return (rva + 5 + struct.unpack_from("<i", c, 9)[0]) & 0xFFFFFFFF
        if c[5:9] == b"\x48\x83\x04\x24" and c[10] == 0xC3:      # add qword [rsp], imm8; ret
            return (rva + 5 + struct.unpack_from("<b", c, 9)[0]) & 0xFFFFFFFF
    return None


_PROLOGUES = (b"\x48\x83\xec", b"\x48\x81\xec", b"\x40\x53", b"\x40\x55", b"\x40\x56", b"\x40\x57",
              b"\x48\x89\x5c\x24", b"\x48\x89\x4c\x24", b"\x48\x89\x54\x24", b"\x48\x8b\xc4",
              b"\x4c\x8b\xdc", b"\x55\x48\x8b\xec", b"\x55\x48\x89\xe5", b"\x41\x54", b"\x41\x56",
              b"\x41\x57", b"\x48\x89\x6c\x24", b"\x48\x89\x74\x24", b"\x89\x54\x24", b"\x89\x4c\x24")


_PAD = (0xCC, 0xC3, 0x90)


def prologue_starts(data: bytes, limit: int = 4000) -> list[int]:
    """Function starts in a packed x64 PE's original code section, by their prologues: only when the entry
    point lies outside that section (a loader runs first) and the section's code is in clear. A start is a
    known prologue at a 16-byte boundary, or right after the int3 / ret / nop padding of the function before."""
    try:
        if data[:2] != b"MZ":
            return []
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        opt = pe + 24
        if struct.unpack_from("<H", data, opt)[0] != 0x20B:
            return []
        entry = struct.unpack_from("<I", data, opt + 16)[0]
        base = struct.unpack_from("<Q", data, opt + 24)[0]
        sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
        for i in range(struct.unpack_from("<H", data, pe + 6)[0]):
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, sh + 40 * i + 8)
            if struct.unpack_from("<I", data, sh + 40 * i + 36)[0] & 0x20000000:
                break
        else:
            return []
    except struct.error:
        return []
    if va <= entry < va + max(vsize, rsize) or not rsize:
        return []                                         # the entry is the program's: nothing to guess
    code = data[raw:raw + min(rsize, vsize or rsize)]
    out = []
    for p in range(len(code) - 4):
        prev = code[p - 1] if p else 0xCC
        if prev in _PAD or (p % 16 == 0 and prev == 0):
            if any(code.startswith(x, p) for x in _PROLOGUES):
                out.append(base + va + p)
                if len(out) >= limit:
                    break
    return out


def devirt_order(ranked: list[dict[str, Any]], own: tuple[int, int],
                 spans: dict[int, int] | None = None) -> list[dict[str, Any]]:
    """The functions to devirtualise, in order: the program's own (in its original code section), its entry
    point first, then by score; with the same one, the shortest as compiled (``spans``: its bytes in the function
    table) before, so that more of them fit in the time. The virtual machine's code (elsewhere) is not among them."""
    spans = spans or {}
    return sorted((f for f in ranked if f.get("user", True) and own[0] <= f["addr"] < own[1]),
                  key=lambda f: ("entry" not in (f.get("traits") or []), -(f.get("score") or 0),
                                 spans.get(f["addr"], 0), f["addr"]))


def _first_exec_range(data: bytes) -> tuple[int, int] | None:
    """[start, end) virtual addresses of a PE's first executable section: the code the compiler wrote."""
    try:
        if data[:2] != b"MZ":
            return None
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        opt = pe + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", data, opt + 28)[0]
        sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
        for i in range(struct.unpack_from("<H", data, pe + 6)[0]):
            vsize, va = struct.unpack_from("<II", data, sh + 40 * i + 8)
            if struct.unpack_from("<I", data, sh + 40 * i + 36)[0] & 0x20000000:
                return base + va, base + va + max(vsize, 1)
    except struct.error:
        return None
    return None


def pe_function_starts(data: bytes, limit: int = INVENTORY_MAX) -> list[int]:
    """Where the functions of an x64 PE start, from its exception directory (.pdata): every function
    that has a stack frame has a RUNTIME_FUNCTION entry, chained ones (a function's later parts) skipped;
    the leaf functions, which need none, by the direct calls that reach them (``pefuncs``).
    Rizin's ``aa`` only follows the entry point and the symbols, so without this a binary with no
    export / debug symbols shows a single function. Virtual addresses, in order; [] for anything else."""
    import struct
    try:
        if data[:2] != b"MZ":
            return []
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, pe + 24)[0] != 0x20B:
            return []                                   # PE32+ only: x86 has no .pdata
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt = pe + 24
        base = struct.unpack_from("<Q", data, opt + 24)[0]
        if struct.unpack_from("<I", data, opt + 108)[0] <= 3:
            return []
        exc_rva, exc_size = struct.unpack_from("<II", data, opt + 112 + 3 * 8)
        sh = opt + struct.unpack_from("<H", data, pe + 20)[0]
        secs = []
        vm_secs: set[int] = set()
        for i in range(nsec):
            o = sh + 40 * i
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, o + 8)
            chars = struct.unpack_from("<I", data, o + 36)[0]
            secs.append((va, max(vsize, rsize), raw, rsize, bool(chars & 0x20000000)))
            name = data[o:o + 8].rstrip(b"\0")
            # a virtual machine's own section (VMProtect: not paged; Oreans: .rtcod): a jump into it is a
            # virtualised function's entry, its bytecode interpreter, not a moved body to read
            if chars & 0x08000000 or name == b".rtcod":
                vm_secs.add(i)

        def off(rva: int) -> int | None:
            for va, size, raw, rsize, _x in secs:
                if va <= rva < va + size and rva - va < rsize:
                    return raw + rva - va
            return None

        def code(rva: int) -> bool:
            return any(va <= rva < va + size and x for va, size, _r, _rs, x in secs)
        o = off(exc_rva) if exc_rva and exc_size else None
        if o is None:
            return []
        out: list[int] = []
        seen: set[int] = set()
        bad = prev = 0
        n = min(exc_size // 12, 1 << 20)
        for i in range(n):
            begin, end, unwind = struct.unpack_from("<III", data, o + 12 * i)
            u = off(unwind & ~1) if not unwind & 1 else None
            # a real table is sorted, each entry inside code, its UNWIND_INFO version 1 or 2; a packed
            # program (Enigma, UPX…) keeps the directory pointing at bytes that only exist once unpacked
            if begin < prev or end <= begin or not code(begin) or (not unwind & 1 and (u is None or data[u] & 7 not in (1, 2))):
                bad += 1
                continue
            prev = begin
            if unwind & 1 or (data[u] >> 3) & 0x4 or begin in seen:
                continue                                # chained: the rest of a function already listed
            seen.add(begin)
            out.append(begin)
        if not n or bad * 20 > n:
            return []                                   # more than 5 % garbage: not a table to trust
        # the program's own code is the first executable section; a protector adds its own (VMProtect,
        # CodeVirtualizer: the virtualised functions' entries, whose code is the VM): left out, it only
        # costs time and gives junk
        def sec_of(rva: int) -> int:
            return next((i for i, (va, size, _r, _rs, x) in enumerate(secs) if x and va <= rva < va + size), -1)
        by: dict[int, int] = {}
        for b in out:
            by[sec_of(b)] = by.get(sec_of(b), 0) + 1
        first = min((i for i in by if i >= 0), default=-1)
        keep = first if by.get(first, 0) * 10 >= len(out) else max(by, key=by.get)
        own = [b for b in out if sec_of(b) == keep][:limit]
        # and the leaf functions, which have no .pdata entry: the direct calls reach them (in the room left)
        leaves = [b for b in pefuncs.leaf_starts(data) if sec_of(b) == keep and b not in seen]
        leaves = leaves[:limit - len(own)]
        seen.update(leaves)
        own = sorted(own + leaves)
        # code obfuscators that move each function's body into a section of their own (Alcatraz, Perses,
        # es3n1n/obfuscator) leave at the old address only a jump to it: the body is the function to read
        moved = []
        entry = struct.unpack_from("<I", data, opt + 16)[0]
        for b in ([entry] if entry and entry not in seen else []) + own:      # the entry point too
            t = trampoline_target(data, off(b), b)
            if t is not None and sec_of(t) not in (keep, -1) and sec_of(t) not in vm_secs and t not in seen:
                seen.add(t)
                moved.append(t)
        # the moved bodies first: they jump back into the old section, and a body Rizin reaches before the
        # function that holds that spot is cut there (the function would end at the jump's target)
        return [base + b for b in moved[:max(0, limit - len(own))] + own]
    except (struct.error, IndexError):
        return []


def virtualised_functions(path: Path, data: bytes) -> tuple[str, dict[int, str]]:
    """(the code virtualiser that protects the program or "", {virtual address: protector} of its functions that VMProtect or
    CodeVirtualizer rewrote): what is left at the address is the way into the virtual machine. Some entries hide
    their jump: the program can be virtualised and list fewer than there are, or none."""
    if data[:2] != b"MZ":
        return "", {}
    try:
        import pefile

        from ..parsers import unpack
        with pefile.PE(data=data, fast_load=True) as pe:
            base = pe.OPTIONAL_HEADER.ImageBase
            prot = [x for x in unpack.code_protection(pe) if x["kind"] == "virtualiser"]
            return (prot[0]["label"] if prot else ""), {base + a: x["label"] for x in prot for a in x.get("entries") or []}
    except Exception as exc:  # noqa: BLE001  (a mark on the list, never worth losing the analysis)
        log.warning("virtualised functions of %s: %s", path.name, exc)
        return "", {}


def vm_note(label: str, code: str = "") -> str:
    """What the pseudocode of a virtualised function is, as its first line. Kuna says in the code when it
    rebuilt the function from the virtual machine, and what it could not follow."""
    if "VM-protected function recovered" in code:
        if "devirtualize: incomplete" not in code:
            return f"// DocuTraceX: function virtualised by {label}; Kuna rebuilt its code from the virtual machine\n"
        return (f"// DocuTraceX: function virtualised by {label}; Kuna rebuilt only part of its code: what is missing, "
                "or reads as jumps and constants, is still in the virtual machine (see it in Dynamic)\n")
    if "CodeVirtualizer" in label:          # no decompiler here undoes it
        return (f"// DocuTraceX: function virtualised by {label}: this is only the way into its virtual machine, "
                "not what the function does (see it in Dynamic)\n")
    return (f"// DocuTraceX: function virtualised by {label}: where this reads as jumps and constants it is the way "
            "into the virtual machine, not what the function does (see it in Dynamic)\n")


def with_vm_note(code: str, label: str | None) -> str:
    return code if not label or "function virtualised by" in code[:400] else vm_note(label, code) + code


def _is_rust(data: bytes) -> bool:
    from . import rustlib
    return rustlib.is_rust(data)


def _data_refs(ops: list[dict[str, Any]]) -> tuple[list[list[int | None]], list[int]]:
    """Data the function points at ([address, length or None] — the length when a
    ``mov reg, imm`` follows the ``lea``, as Go slices / strings and many C calls
    do) and the immediates it XORs with (decoding keys)."""
    blobs: dict[int, int | None] = {}
    keys: list[int] = []
    for i, op in enumerate(ops):
        dis = (op.get("disasm") or "").lower()
        m = _XOR_IMM.match(dis)
        if m:
            k = int(m.group(1), 0)
            if 0 < k < 1 << 32 and k not in keys:
                keys.append(k)
        ptr = op.get("ptr") if op.get("refptr") is not False else None
        if not isinstance(ptr, int) or ptr <= 0 or op.get("type") in ("call", "jmp", "cjmp"):
            continue
        n = None
        for nxt in ops[i + 1:i + 4]:
            mm = _IMM.match((nxt.get("disasm") or "").lower())
            if mm:
                v = int(mm.group(1), 0)
                n = v if 1 <= v <= 1 << 20 else None
                break
        if blobs.get(ptr) is None:
            blobs[ptr] = n
    return [[a, n] for a, n in list(blobs.items())[:64]], keys[:16]


def _strings_and_xor(ops: list[dict[str, Any]], reader: _Reader, mode: str) -> tuple[list[dict[str, Any]], int]:
    out: list[dict[str, Any]] = []
    xor = 0
    for i, op in enumerate(ops):
        dis = (op.get("disasm") or "").lower()
        if op.get("type") == "xor" and "," in dis:
            a, b = (x.strip() for x in dis.split(" ", 1)[1].split(",", 1))
            if a != b:
                xor += 1
        ptr = op.get("ptr") if op.get("refptr") is not False else None
        if not isinstance(ptr, int) or ptr <= 0:
            continue
        s = ""
        if mode == "go":                                  # Go string: lea reg,[ptr] ... mov reg2, LEN
            for nxt in ops[i + 1:i + 4]:
                m = re.match(r"mov\s+\w+,\s*(0x[0-9a-f]+|\d+)$", (nxt.get("disasm") or "").lower())
                if m:
                    n = int(m.group(1), 0)
                    if 1 <= n <= 4096:
                        raw = reader.at(ptr, n)
                        try:
                            t = raw.decode("utf-8")
                        except UnicodeDecodeError:
                            t = ""
                        if len(t) == n and all(c.isprintable() or c in "\t\r\n" for c in t):
                            s = t
                    break
        if not s and mode != "go":                      # Go strings carry no NUL: never read past the length
            s = reader.cstring(ptr)
        if s:
            out.append({"value": s[:500], "addr": ptr, "at": op.get("offset")})
    return out, xor


def _trim_ops(ops: list[dict[str, Any]]) -> list[dict[str, Any]]:
    keep = ("offset", "bytes", "disasm", "type", "jump", "fail", "ptr")
    return [{k: o[k] for k in keep if k in o} for o in ops[:OPS_KEEP]]


def _within_limits(ends: dict[int, int]) -> list[str]:
    """Rizin commands that define a function at each start and follow no jump out of [start, end)."""
    return ["e analysis.limits=true",
            *(f"e analysis.from={a:#x}\ne analysis.to={e:#x}\naf @ {a:#x}" for a, e in ends.items()),
            "e analysis.limits=false"]


def analyze(path: Path, *, mode: str, names: list[dict[str, Any]] | None, out_file: Path,
            lock_path: Path, progress=None) -> dict[str, Any]:
    """Analyse one binary; the full result goes to ``out_file`` (JSON) and a
    summary is returned. ``mode`` is "go" (names required) or "native"."""
    t0 = time.monotonic()
    summary: dict[str, Any] = {"engine": "rizin + rz-ghidra", "engine_version": ENGINE_VERSION, "mode": mode,
                               "status": "ok", "warnings": [], "file": out_file.name}
    if not available():
        summary.update(status="unavailable", detail="Rizin + rz-ghidra not provisioned (tools/rizin/)")
        return summary
    exe = rz.executable()
    summary["rizin"] = rz.version(exe)
    data = path.read_bytes()
    reader = _Reader(data)
    deadline, hard = t0 + BUDGET_S, t0 + MAX_S
    if mode == "native":
        path, undone = _work_copy(path)
        if undone:
            summary["demutated"] = undone
            summary["warnings"].append(
                "code obfuscation undone before the analysis (calls hidden behind 'ret', mutated lea / "
                "constants, overlapping instructions, flattened control flow): "
                + ", ".join(f"{n} {k}" for k, n in sorted(undone.items())))

    def left() -> float:
        return max(30.0, hard - time.monotonic())

    with rz.exclusive(lock_path):
        prelude: list[str] = ["f- reloc.*"] if mode == "go" else ["aa"]
        rust = mode == "native" and _is_rust(data)
        rust_starts: list[int] = []
        rust_split: dict[str, Any] | None = None
        rust_entry: set[int] = set()
        table_ends: dict[int, int] = {}          # a virtualised program's functions: {start: where the next begins}
        protected, vm_entries = virtualised_functions(path, data) if mode == "native" else ("", {})
        if rust:
            from . import rustlib
            rust_starts = rustlib.elf_function_starts(data)
            if not rust_starts and (table := pe_function_starts(data, 1 << 20)):
                rust_starts = sorted({*table, *rustlib.pe_leaf_starts(data, reader)})
            if not rust_starts:
                prelude.append("aac")      # no table of its functions (x86 PE): the ones the calls reach
        elif mode == "native":
            starts = pe_function_starts(data)
            if starts and protected and (own_range := _first_exec_range(data)):
                # virtualised: what the compiler wrote over is junk and jumps into the virtual machine. Following
                # them (aa too) gives pieces that are not functions and functions of megabytes: each of the
                # table's within its own limits, and nothing else
                table_ends = dict(zip(sorted(starts), [*sorted(starts)[1:], own_range[1]]))
                prelude = [*_within_limits(table_ends)]
            elif starts:                   # x64 PE: every function from .pdata (aa alone finds the entry only)
                prelude += [f"af @ {a:#x}" for a in starts]
            elif len(data) <= AAC_MAX_BYTES:
                prelude.append("aac")      # no .pdata (x86, ELF…): the functions the calls reach
            if not starts:
                # a packer's loader runs first (Enigma…): the entry point is its, the program's own entry is
                # reached by a computed jump no call follows, and its .pdata is gone — the code section's
                # function prologues are the program's functions
                seeds = prologue_starts(data)
                if seeds:
                    prelude += [f"af @ {a:#x}" for a in seeds]
                    summary["warnings"].append(f"the entry point is a loader's (packed?): {len(seeds)} function(s) "
                                               "of the original code section found by their prologues")
        names_by_addr: dict[int, str] = {}
        fn_list: list[dict[str, Any]] = []
        project: Path | None = None
        huge = 0
        if mode == "go":
            for n in names or []:
                flag = _flag(n["name"], "go.")
                names_by_addr[n["start"]] = n["name"]
                prelude.append(f"f {flag} {max(1, n['end'] - n['start'])} @ {n['start']:#x}")
            user = [n for n in names or [] if n.get("user")]
            fn_list = sorted(user, key=lambda n: n["start"])[:INVENTORY_MAX]
            if len([n for n in names or [] if n.get("user")]) > INVENTORY_MAX:
                summary["warnings"].append(f"only the first {INVENTORY_MAX} program functions are analysed")
        else:
            if rust:
                # Rust's own main is only handed to std::rt::lang_start as a pointer (lea), never called:
                # define the code the C entry functions point at, so the author's code is a function too
                r0 = rz.run(path, [("m", "pdfj @ main"), ("e", "pdfj @ entry0")], timeout=min(left(), 120),
                            mem_mb=MEM_MB, prelude=prelude)
                ptrs: list[int] = []
                for key in ("m", "e"):
                    for op in (rz.as_json(r0["outputs"].get(key)) or {}).get("ops") or []:
                        p = op.get("ptr")
                        if op.get("type") == "lea" and isinstance(p, int) and reader.is_code(p) and p not in ptrs:
                            ptrs.append(p)
                            if key == "m":
                                rust_entry.add(p)
                if rust_starts:
                    # thousands of functions, most of them the libraries': the author's first
                    rust_entry &= set(rust_starts)
                    if reader.bin.arch == "amd64":
                        rust_split = rustlib.split(reader, rust_starts, rust_entry)
                    order = rustlib.order_for_analysis(reader, rust_starts, rust_split or {"evidence": {}, "part": None},
                                                       rust_entry, INVENTORY_MAX)
                    # each within its own limits: Rizin follows no jump into the next function, and is much faster
                    after = dict(zip(rust_starts, [*rust_starts[1:], rust_starts[-1] + 4096]))
                    prelude += _within_limits({p: after[p] for p in order})
                else:
                    prelude += [f"af @ {p:#x}" for p in ptrs[:32]]
            # the analysis is saved as a Rizin project: the later steps load it instead of running the
            # prelude again (thousands of functions from .pdata take minutes to analyse, a load seconds)
            import tempfile
            keep_dir = tempfile.TemporaryDirectory(prefix="dtx-rzdb-")    # removed when analyze returns
            proj = Path(keep_dir.name) / "analysis.rzdb"
            r = rz.run(path, [("afl", "aflj"), ("ps", f"Ps {proj.as_posix()}")], timeout=min(left(), BUDGET_S),
                       mem_mb=MEM_MB, prelude=prelude)
            if not r.get("killed") and proj.is_file() and proj.stat().st_size:
                project, prelude = proj, []
            afl = rz.as_json(r["outputs"].get("afl")) or []
            if r.get("killed"):
                summary["warnings"].append(f"Rizin analysis stopped: {r['killed']}")
                # every later step re-runs the same analysis (the prelude): it would only be
                # killed again, each time with the rest of the hard limit — stop here
                afl = []
            huge = 0
            in_table = set(rust_starts) or set(table_ends)
            for f in afl:
                nm = f.get("name") or ""
                if nm.startswith(("sym.imp.", "loc.imp.", "reloc.")):
                    continue
                if in_table and f["offset"] not in in_table and nm.startswith("fcn."):
                    continue                                # a jump's target, not a function: the table has them all
                if (f.get("size") or 0) > MAX_FN_BYTES:
                    # not a function: Rizin walking zeros / data (an entry point at 0, in the
                    # headers, of a PE with no code) — disassembling it as JSON takes minutes
                    huge += 1
                    continue
                names_by_addr[f["offset"]] = nm
                fn_list.append({"name": nm, "start": f["offset"], "end": f["offset"] + (f.get("size") or 0),
                                "user": not nm.startswith(("flirt.", "sym.std")), "named": not nm.startswith("fcn.")})
            # a jump target Rizin made a function of inside a function it already holds (code moved out by
            # an obfuscator jumping back in): part of that function, not one of its own
            spans = sorted((n["start"], n["end"]) for n in fn_list if n["end"] - n["start"] > 1)
            fn_list = [n for n in fn_list if n["end"] - n["start"] > 1
                       or not any(s < n["start"] < e for s, e in spans)]
            first = {a: i for i, a in enumerate(order)} if rust_starts else {}
            fn_list = sorted(fn_list, key=lambda n: (not n["user"], first.get(n["start"], len(first)), n["start"]))[:INVENTORY_MAX]
            if huge:
                summary["warnings"].append(f"{huge} 'function(s)' larger than {MAX_FN_BYTES // 1024} KB skipped "
                                           "(data or padding walked as code)")
        summary["functions_total"] = len(names or []) if mode == "go" else max(len(fn_list), len(rust_starts))

        # 1. inventory
        functions: dict[int, dict[str, Any]] = {}
        disasm: dict[int, list[dict[str, Any]]] = {}
        for i in range(0, len(fn_list), BATCH):
            if time.monotonic() > deadline:
                summary["warnings"].append("time budget reached during the inventory")
                break
            chunk = fn_list[i:i + BATCH]
            groups = []
            for n in chunk:
                a = n["start"]
                cmds = [(f"af:{a}", f"af @ {a:#x}")] if mode == "go" else []
                cmds += [(f"i:{a}", f"afij @ {a:#x}"), (f"d:{a}", f"pdfj @ {a:#x}")]
                groups.append((str(a), cmds))
            if progress:
                progress(f"inventory {i + len(chunk)}/{len(fn_list)}")
            r = rz.run_groups(path, groups, timeout=left(), mem_mb=MEM_MB, prelude=prelude, deadline=hard,
                                 project=project)
            if r.get("killed"):
                summary["warnings"].append(f"Rizin stopped during the inventory: {r['killed']}")
            for n in chunk:
                a = n["start"]
                info = rz.as_json(r["outputs"].get(f"i:{a}"))
                info = info[0] if isinstance(info, list) and info else None
                if not info:
                    continue
                pdf = rz.as_json(r["outputs"].get(f"d:{a}")) or {}
                ops = pdf.get("ops") or []
                callees = []
                indirect = 0
                spawns: list[int] = []
                last_fn_ptr = None
                for op in ops:
                    t = op.get("type")
                    m = _CALLEE.match(op.get("disasm") or "")
                    if t == "lea" and op.get("ptr") in names_by_addr:
                        last_fn_ptr = op["ptr"]                   # a function value (closure / goroutine body)
                    if m and t in _CALL_TYPES and not _REG.match(m.group(1)):
                        callees.append(m.group(1))
                        if "newproc" in m.group(1) and last_fn_ptr is not None:
                            spawns.append(last_fn_ptr)            # go f(): the body handed to runtime.newproc
                    elif t in _CALL_TYPES and t != "jmp" and not op.get("jump"):
                        indirect += 1                             # target in a register / memory: unresolved
                strs, xor = _strings_and_xor(ops, reader, mode)
                refs, xkeys = _data_refs(ops)
                back = sum(1 for op in ops if op.get("type") == "cjmp" and isinstance(op.get("jump"), int)
                           and a <= op["jump"] < (op.get("offset") or 0))       # backward branches = loops
                functions[a] = {
                    "addr": a, "name": n["name"], "named": n.get("named", True), "user": n.get("user", True),
                    "file": n.get("file") or "", "line": n.get("line"),
                    "size": info.get("size") or info.get("realsz"), "blocks": info.get("nbbs"),
                    "complexity": info.get("cc"), "loops": max(info.get("loops") or 0, back), "stack": info.get("stackframe"),
                    "calls": sorted({c["to"] for c in info.get("callrefs") or [] if c.get("type") == "CALL"}),
                    "callee_names": [c for c in dict.fromkeys(callees) if c != _flag(n["name"], "go.")][:200],
                    "strings": strs[:100], "xor_ops": xor, "instructions": len(ops),
                    "indirect_calls": indirect, "spawns": sorted(set(spawns)),
                    "data_refs": refs, "xor_keys": xkeys,
                }
                disasm[a] = ops
            if r.get("killed") and "memory" in (r.get("killed") or ""):
                break

        # 2. context: callers, readable callee names
        flag_to_name: dict[str, str] = {}
        for v in names_by_addr.values():
            flag_to_name[_flag(v, "go.")] = v
            flag_to_name[_flag(v, "sym.")] = v              # symbol-table names of non-stripped builds
        for f in functions.values():
            f["callee_names"] = [flag_to_name.get(c) or _readable(c) for c in f["callee_names"]]
            for c in f["calls"]:
                if c in functions:
                    functions[c].setdefault("callers", []).append(f["addr"])
        for f in functions.values():
            f["traits"] = _traits(f, mode)
        if mode == "native":
            if rust:
                # stripped Rust: the standard library and the crates apart from the author's code
                summary["rust"] = rustlib.classify(functions, reader, starts=rust_starts, known=rust_split, entry=rust_entry)
        # 3. priority
        for f in functions.values():
            f["score"], f["reasons"], f["categories"] = priority.score(
                f, f["callee_names"], [s["value"] for s in f["strings"]], mode)
        own = _first_exec_range(data) if mode == "native" else None
        for a, label in vm_entries.items():
            if a in functions:
                f = functions[a]
                f["virtualised"] = label
                f["traits"].append("virtualised")
                f["reasons"].append(f"virtualised by {label}: its code runs in a virtual machine")
        # the program's own functions first (library ones — FLIRT, std, Rust crates — after, by score)
        # (in Rust, main and those known to be the author's before the ones nothing is known about) and, in a
        # virtualised program, the virtual machine's code, which is not the program's, after them
        main = rust_entry if mode == "native" else set()
        authors = {a for a, f in functions.items() if a in main or f.get("origin") == "author"}

        def order(f: dict[str, Any]) -> tuple:
            vm = bool(protected and own and not own[0] <= f["addr"] < own[1])
            known = (0 if f["addr"] in main else 1 if f["addr"] in authors else
                     2 if authors.intersection(f.get("callers") or ()) else 3)
            return (not f.get("user", True), vm, known, -f["score"], -(f.get("size") or 0))

        def rank(fs: list[dict[str, Any]]) -> list[dict[str, Any]]:
            fs = sorted(fs, key=order)
            for k, f in enumerate(fs):
                f["rank"] = k + 1
            return fs
        ranked = rank(list(functions.values()))

        # 4. decompilation of the top functions, against the budget
        decompiled: dict[str, Any] = {}
        for f in ranked:
            if f["user"] and (f.get("size") or 0) > DECOMPILE_MAX_SIZE:
                f["decompile_note"] = "too large for the automatic pass: decompile it on demand"
        todo = [f for f in ranked if f["user"] and (f.get("size") or 0) <= DECOMPILE_MAX_SIZE][:DECOMPILE_N]
        kills = 0
        # a program where Rizin walks much of the code as 'functions' too big to be real is virtualised or
        # protected (VMProtect, CodeVirtualizer…): its decompilation is the VM's, slow and of no use — a short
        # pass, and the run says so; the rest stays on demand
        junky = huge * 4 > huge + len(fn_list) if mode == "native" else False
        # a VM protector with Kuna's devirtualisation on: the program's own functions are the entries left in
        # the original code section (each enters the VM); the VM's handlers, which score high, are not functions
        # of the program — the devirtualiser gets the time, slowly, on the right ones, the program's entry first
        devirt = bool((junky or protected) and own and kuna.executable() is not None and kuna.deobfuscation())
        if devirt:
            mine = devirt_order(ranked, own, {a: e - a for a, e in table_ends.items()})
            todo = mine[:DECOMPILE_N]
            summary["warnings"].append(f"virtualised program: Kuna devirtualises the {len(mine)} function(s) of its "
                                       "original code section first (slow: up to "
                                       f"{DEC_DEVIRT_FN_S} s each, {DEC_DEVIRT_TOTAL_S // 60} min in all); the rest "
                                       "on demand (Functions → Decompile, or Decompile all)")
        dec_end = time.monotonic() + (DEC_DEVIRT_TOTAL_S if devirt else DEC_JUNK_S if junky else DEC_TOTAL_S)
        if junky and not devirt:
            summary["warnings"].append(f"{huge} of {huge + len(fn_list)} code regions look like data or a virtual "
                                       "machine walked as code (a protector?): short automatic decompilation; "
                                       "behaviour is better seen in Dynamic")
        # Kuna first when it is installed (native code): the functions it writes are done; rz-ghidra takes the rest
        if mode == "native" and todo and kuna.executable() is not None:
            kres = kuna.decompile(path, [f["addr"] for f in todo], per_fn_s=DEC_DEVIRT_FN_S if devirt else DEC_FN_S,
                                  deadline=min(dec_end, hard),
                                  # devirtualising takes minutes: one function per run, so that a run stopped
                                  # by the time limit loses that one and not the others of its batch
                                  batch=1 if devirt else kuna.BATCH)
            for f in todo:
                k = kres.get(f["addr"]) or {}
                rebuilt = "VM-protected function recovered" in (k.get("code") or "")
                if rebuilt and protected and not f.get("virtualised"):
                    f["virtualised"] = protected          # its jump into the machine was hidden: Kuna found it
                    f["traits"].append("virtualised")
                    f["reasons"].append(f"virtualised by {protected}: its code runs in a virtual machine")
                if devirt and f.get("virtualised") and not rebuilt and (
                        k.get("status") != "ok" or "halt_baddata" in k["code"]):
                    # no other decompiler reads it: what they write is the junk left at the address
                    if not k:
                        f["decompile_note"] = "the time ran out before this virtualised function: decompile it on demand"
                    else:
                        why = k.get("detail") if k.get("status") != "ok" else "only the way into it can be read"
                        decompiled[str(f["addr"])] = {"status": "failed", "engine": "kuna", "detail":
                                                      f"virtualised by {f['virtualised']}, and Kuna did not rebuild it from "
                                                      f"the virtual machine ({why}). What it does is seen in Dynamic"}
                    continue
                if k.get("status") == "ok":
                    decompiled[str(f["addr"])] = {"code": k["code"], "status": "ok", "engine": "kuna"}
                    f["decompiled"] = True
            done_k = sum(1 for f in todo if f.get("decompiled"))
            summary["decompiler"] = f"Kuna {kuna.version()}" + (" + rz-ghidra" if done_k < len(todo) else "")
            if kuna.deobfuscation():
                summary["decompiler"] += (f" (deobfuscation on: {kuna.deobfuscation()} — VMProtect / Themida "
                                          "devirtualisation)")
            if devirt:
                left_out = sum(1 for f in todo if f["addr"] not in kres)
                if left_out:
                    summary["warnings"].append(f"decompilation time used up: Kuna did not get to {left_out} of the "
                                               f"{len(todo)} functions; Decompile all takes them")
            todo = [f for f in todo if not f.get("decompiled") and not (devirt and f.get("virtualised"))]
        for i in range(0, len(todo), DEC_BATCH):
            now = time.monotonic()
            if now > dec_end:
                summary["warnings"].append(f"decompilation time used up: {len(decompiled)} of {len(todo)} functions "
                                           "decompiled automatically, the rest on demand")
                break
            if now > hard or (now > deadline and not decompiled):
                summary["warnings"].append(f"time limit reached: {len(decompiled)} of {len(todo)} functions decompiled")
                break
            if now > deadline:
                summary["extended"] = True                  # still producing: allowed until the hard limit
            chunk = todo[i:i + DEC_BATCH]
            groups = []
            for f in chunk:
                cmds = [(f"af:{f['addr']}", f"af @ {f['addr']:#x}")] if mode == "go" else []
                groups.append((str(f["addr"]), cmds + [(f"g:{f['addr']}", f"pdgj @ {f['addr']:#x}")]))
            if progress:
                progress(f"decompiling {i + len(chunk)}/{len(todo)}")
            # a time per function, not the whole budget: rz-ghidra can spin for an hour on one obfuscated or
            # virtualised function (a VMProtect / CodeVirtualizer entry) and leave the rest undone
            r = rz.run_groups(path, groups, timeout=min(left(), DEC_FN_S + 20 * len(groups)), mem_mb=MEM_MB,
                              prelude=prelude, deadline=hard, project=project)
            outs = dict(r["outputs"])
            if r.get("killed"):
                # one function blew the limits: retry the rest of the batch one by one
                kills += 1
                for f, grp in zip(chunk, groups):
                    if rz.as_json(outs.get(f"g:{f['addr']}")) or time.monotonic() > hard:
                        continue
                    r1 = rz.run_groups(path, [grp], timeout=min(left(), DEC_FN_S), mem_mb=MEM_MB, prelude=prelude,
                                       deadline=hard, project=project)
                    outs.update(r1["outputs"])
                    if r1.get("killed"):
                        f["decompile_note"] = f"automatic pass stopped: {r1['killed']}; decompile it on demand"
            for f in chunk:
                g = rz.as_json(outs.get(f"g:{f['addr']}"))
                if isinstance(g, dict) and g.get("code"):
                    decompiled[str(f["addr"])] = {"code": _pretty(g["code"], g.get("annotations") or [], names_by_addr),
                                                  "status": "ok", "engine": "rz-ghidra"}
                    f["decompiled"] = True
                else:
                    decompiled[str(f["addr"])] = {"status": "failed",
                                                  "detail": r.get("killed") or "rz-ghidra could not decompile it"}
            if r.get("killed"):
                summary["warnings"].append(f"Rizin stopped while decompiling ({r['killed']}); retried one by one")
                if kills >= 5:
                    break

        for f in ranked:
            d = decompiled.get(str(f["addr"])) if f.get("virtualised") else None
            if d and d.get("code"):
                d["code"] = with_vm_note(d["code"], f["virtualised"])

        # 5. imported APIs (PE / ELF / Mach-O import tables) and who calls them
        apis = _imports(path, ranked)
        if mode == "native":
            _from_decompiled(ranked, decompiled, apis, reader)
            if _apis_of_rebuilt(ranked, decompiled, apis):
                for f in ranked:
                    if f.get("virtualised"):
                        kept = [r for r in f["reasons"] if r.startswith("virtualised by")]
                        f["score"], f["reasons"], f["categories"] = priority.score(
                            f, f["callee_names"], [s["value"] for s in f["strings"]], mode)
                        f["reasons"] += kept
                ranked = rank(ranked)

    keep = {f["addr"] for f in ranked[:DISASM_KEEP]}
    strings = [dict(s, function=f["name"]) for f in ranked for s in f["strings"]]
    full = {"summary": None, "functions": ranked, "decompiled": decompiled,
            "disasm": {str(a): _trim_ops(ops) for a, ops in disasm.items() if a in keep},
            "strings": strings[:5000], "apis": apis}
    summary.update({
        "elapsed_s": round(time.monotonic() - t0, 1), "functions_analyzed": len(functions),
        "decompiled": sum(1 for d in decompiled.values() if d.get("status") == "ok"),
        "strings": len(strings), "apis": len(apis), "limits": {"budget_min": BUDGET_S // 60, "max_min": MAX_S // 60, "mem_mb": MEM_MB,
                                            "decompile": DECOMPILE_N},
        "top": [{"addr": f["addr"], "name": f["name"], "score": f["score"], "categories": f["categories"]}
                for f in ranked[:15]],
    })
    if summary["warnings"] and summary["status"] == "ok":
        summary["status"] = "partial"
    full["summary"] = summary
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(full), encoding="utf-8")
    return summary


_C_CALL = re.compile(r"\b([A-Za-z_]\w+)\(")
_C_LIT = re.compile(r'(?<![\w\'])L?"((?:[^"\\\n]|\\.)*)"')
_IAT_REF = re.compile(r"(ImageBaseAddress \+ (0x[0-9a-f]+))(\))")
_ESC = {"n": "\n", "t": "\t", "r": "\r", "0": "\0", "\\": "\\", '"': '"', "'": "'", "a": "\a", "b": "\b",
        "f": "\f", "v": "\v"}


def _c_unescape(s: str) -> str:
    return re.sub(r"\\(x[0-9a-fA-F]{1,4}|.)",
                  lambda m: chr(int(m.group(1)[1:], 16)) if m.group(1)[0] == "x" else _ESC.get(m.group(1), m.group(1)), s)


def _from_decompiled(ranked: list[dict[str, Any]], decompiled: dict[str, Any], apis: list[dict[str, Any]],
                     reader: "_Reader") -> None:
    """What the decompiler recovered that the disassembly hid. Code obfuscators (Perses, Alcatraz…) build
    the address of a string or of an import from pieces; Kuna folds them back: its string literals join the
    function's strings, and an import reached through the PEB's image base (``ImageBaseAddress + 0x2020``,
    the import table slot) is named in the code and counted as a use of that API."""
    import struct
    by_slot = {}
    base = None
    try:
        d0 = reader.data
        if d0[:2] == b"MZ":
            opt = struct.unpack_from("<I", d0, 0x3C)[0] + 24
            magic = struct.unpack_from("<H", d0, opt)[0]
            base = struct.unpack_from("<Q", d0, opt + 24)[0] if magic == 0x20B else struct.unpack_from("<I", d0, opt + 28)[0]
    except struct.error:
        pass
    for a in apis:
        if isinstance(a.get("plt"), int):
            by_slot[a["plt"]] = a
    for f in ranked:
        d = decompiled.get(str(f["addr"]))
        if not d or d.get("engine") != "kuna" or not d.get("code"):
            continue
        code = d["code"]
        have = {x["value"] for x in f["strings"]}
        lits = [_c_unescape(m.group(1)) for m in _C_LIT.finditer(code)]
        if "VM-protected function recovered" in code:
            # a rebuilt strlen starts at the text's second character: the same string without its first one
            lits = [v for v in lits if not any(len(w) == len(v) + 1 and w.endswith(v) for w in lits)]
        for v in lits:
            if len(v) >= 4 and v not in have and len(f["strings"]) < 100:
                have.add(v)
                f["strings"].append({"value": v[:500], "addr": None, "at": None, "source": "decompiled"})
        if by_slot and base is not None:
            def name(m: re.Match) -> str:
                a = by_slot.get(base + int(m.group(2), 16))
                if not a:
                    return m.group(0)
                if f["name"] not in a["used_by"]:
                    a["used_by"].append(f["name"])
                return f"{m.group(1)} /* {a['name']} */{m.group(3)}"
            d["code"] = _IAT_REF.sub(name, code)


def _apis_of_rebuilt(ranked: list[dict[str, Any]], decompiled: dict[str, Any], apis: list[dict[str, Any]]) -> int:
    """The imported APIs a virtualised function calls in the code Kuna rebuilt: its disassembly shows none of
    them, so they join its callees and the APIs' users. How many were added."""
    by_name = {a["name"]: a for a in apis}
    added = 0
    for f in ranked:
        code = (decompiled.get(str(f["addr"])) or {}).get("code") or ""
        if not f.get("virtualised") or "VM-protected function recovered" not in code:
            continue
        for n in dict.fromkeys(_C_CALL.findall(code)):
            a = by_name.get(n)
            full = f"imp.{a['lib']}_{n}" if a else ""
            if a and full not in f["callee_names"]:
                f["callee_names"].append(full)
                if f["name"] not in a["used_by"]:
                    a["used_by"].append(f["name"])
                added += 1
    return added


def _imports(path: Path, ranked: list[dict[str, Any]]) -> list[dict[str, Any]]:
    r = rz.run(path, [("imp", "iij")], timeout=120, mem_mb=MEM_MB)
    imps = rz.as_json(r.get("outputs", {}).get("imp")) or []
    users: dict[str, list[str]] = {}
    for f in ranked:
        for c in f.get("callee_names") or []:
            if c.startswith("imp."):
                key = c[4:].rsplit("_", 1)[-1] if ".dll_" in c.lower() else c[4:]
                users.setdefault(key.lower(), []).append(f["name"])
    out = []
    for i in imps if isinstance(imps, list) else []:
        name = i.get("name") or ""
        if not name:
            continue
        low = name.lower()
        cats = [k for k, c in priority.CATEGORIES.items() if any(x in low for x in c.get("api", ()))]
        out.append({"name": name, "lib": i.get("libname") or "", "ordinal": i.get("ordinal"),
                    "plt": i.get("plt"), "categories": cats,
                    "used_by": list(dict.fromkeys(users.get(low, [])))[:50]})
    out.sort(key=lambda x: (not x["categories"], not x["used_by"], (x["lib"] or "").lower(), x["name"].lower()))
    return out[:5000]


def _hex(s: str) -> int:
    try:
        return int(s, 16)
    except ValueError:
        return -1


def _work_copy(path: Path) -> tuple[Path, dict[str, int]]:
    """The file to analyse: a copy with its ret-hidden calls / jumps rewritten when it has them."""
    try:
        alt, counts = demutate.patched(path)
    except Exception as exc:  # noqa: BLE001 - never stop the analysis over it
        log.debug("demutate failed: %s", exc)
        return path, {}
    try:
        with open(alt, "rb") as fh:                       # an antivirus may have taken the copy away
            fh.read(2)
    except (OSError, TypeError):
        return path, {}
    return alt, counts


def decompile_one(path: Path, addr: int, *, mode: str, names: list[dict[str, Any]] | None,
                  lock_path: Path) -> dict[str, Any]:
    """Decompile a single function on demand (Code view)."""
    if not available():
        return {"status": "unavailable"}
    if mode == "native":
        path = _work_copy(path)[0]
    prelude = ["f- reloc.*"] if mode == "go" else ["aa"]
    names_by_addr = {}
    for n in names or []:
        names_by_addr[n["start"]] = n["name"]
        prelude.append(f"f {_flag(n['name'], 'go.')} {max(1, n['end'] - n['start'])} @ {n['start']:#x}")
    k = (kuna.decompile(path, [addr], per_fn_s=300, deadline=time.monotonic() + 600).get(addr) or {}) \
        if mode == "native" and kuna.executable() is not None else {}
    # af: the function may be one found only through .pdata (not by aa)
    cmds = [("af", f"af @ {addr:#x}")] + [("d", f"pdfj @ {addr:#x}")] + (
        [] if k.get("status") == "ok" else [("g", f"pdgj @ {addr:#x}")])
    with rz.exclusive(lock_path, wait_s=600):
        r = rz.run(path, cmds, timeout=600, mem_mb=MEM_MB, prelude=prelude)
    pdf = rz.as_json(r["outputs"].get("d")) or {}
    ops = _trim_ops(pdf.get("ops") or []) if isinstance(pdf, dict) else []
    if k.get("status") == "ok":
        return {"status": "ok", "code": k["code"], "ops": ops, "engine": "kuna"}
    g = rz.as_json(r["outputs"].get("g"))
    if isinstance(g, dict) and g.get("code"):
        return {"status": "ok", "code": _pretty(g["code"], g.get("annotations") or [], names_by_addr), "ops": ops}
    return {"status": "failed", "ops": ops,
            "detail": (r.get("killed") or r.get("stderr") or r.get("error") or "rz-ghidra could not decompile it")[-300:]}


def decompile_many(path: Path, addrs: list[int], *, mode: str, names: list[dict[str, Any]] | None,
                   lock_path: Path) -> dict[int, dict[str, Any]]:
    """Decompile several functions in ONE Rizin session (one analysis pass for
    all of them): {addr: decompile_one-like result}."""
    if not available():
        return {a: {"status": "unavailable"} for a in addrs}
    if mode == "native":
        path = _work_copy(path)[0]
    prelude = ["f- reloc.*"] if mode == "go" else ["aa"]
    names_by_addr = {}
    for n in names or []:
        names_by_addr[n["start"]] = n["name"]
        prelude.append(f"f {_flag(n['name'], 'go.')} {max(1, n['end'] - n['start'])} @ {n['start']:#x}")
    ks = kuna.decompile(path, list(addrs), per_fn_s=240, deadline=time.monotonic() + 300 + 240 * len(addrs)) \
        if mode == "native" and kuna.executable() is not None else {}
    cmds: list[tuple[str, str]] = []
    for i, addr in enumerate(addrs):
        cmds.append((f"af{i}", f"af @ {addr:#x}"))     # Go names, or a function found only through .pdata
        cmds.append((f"d{i}", f"pdfj @ {addr:#x}"))
        if (ks.get(addr) or {}).get("status") != "ok":
            cmds.append((f"g{i}", f"pdgj @ {addr:#x}"))
    with rz.exclusive(lock_path, wait_s=1800):
        r = rz.run(path, cmds, timeout=300 + 240 * len(addrs), mem_mb=MEM_MB, prelude=prelude)
    out: dict[int, dict[str, Any]] = {}
    for i, addr in enumerate(addrs):
        pdf = rz.as_json(r["outputs"].get(f"d{i}")) or {}
        ops = _trim_ops(pdf.get("ops") or []) if isinstance(pdf, dict) else []
        if (ks.get(addr) or {}).get("status") == "ok":
            out[addr] = {"status": "ok", "code": ks[addr]["code"], "ops": ops, "engine": "kuna"}
            continue
        g = rz.as_json(r["outputs"].get(f"g{i}"))
        if isinstance(g, dict) and g.get("code"):
            out[addr] = {"status": "ok", "code": _pretty(g["code"], g.get("annotations") or [], names_by_addr), "ops": ops}
        else:
            out[addr] = {"status": "failed", "ops": ops,
                         "detail": (r.get("killed") or r.get("stderr") or r.get("error")
                                    or "rz-ghidra could not decompile it")[-300:]}
    return out


def cfg_one(path: Path, addr: int, *, mode: str, names: list[dict[str, Any]] | None,
            lock_path: Path) -> dict[str, Any]:
    """Control-flow graph of one function: basic blocks (with their
    instructions) and the jump / fall-through edges between them."""
    if not available():
        return {"status": "unavailable"}
    if mode == "native":
        path = _work_copy(path)[0]
    prelude = ["f- reloc.*"] if mode == "go" else ["aa"]
    for n in names or []:
        prelude.append(f"f {_flag(n['name'], 'go.')} {max(1, n['end'] - n['start'])} @ {n['start']:#x}")
    cmds = [("af", f"af @ {addr:#x}")] + [("b", f"afbj @ {addr:#x}"),
                                                                    ("d", f"pdfj @ {addr:#x}")]
    with rz.exclusive(lock_path, wait_s=600):
        r = rz.run(path, cmds, timeout=300, mem_mb=MEM_MB, prelude=prelude)
    bbs = rz.as_json(r["outputs"].get("b")) or []
    pdf = rz.as_json(r["outputs"].get("d")) or {}
    ops = (pdf.get("ops") or []) if isinstance(pdf, dict) else []
    if not isinstance(bbs, list) or not bbs:
        return {"status": "failed", "detail": (r.get("killed") or r.get("stderr") or "no basic blocks")[-300:]}
    blocks = []
    for b in bbs[:MAX_BLOCKS]:
        start, size = b.get("addr"), b.get("size") or 0
        bops = [o for o in ops if start <= (o.get("offset") or -1) < start + size]
        blocks.append({"addr": start, "size": size, "jump": b.get("jump"), "fail": b.get("fail"),
                       "switch": [c.get("jump") for c in (b.get("switch_op") or {}).get("cases") or []][:64],
                       "ninstr": b.get("ninstr") or len(bops), "ops": _trim_ops(bops)[:BLOCK_OPS]})
    edges = []
    have = {b["addr"] for b in blocks}
    for b in blocks:
        if b["jump"] in have:
            edges.append({"from": b["addr"], "to": b["jump"], "kind": "jump" if b["fail"] is not None else "always"})
        if b["fail"] in have:
            edges.append({"from": b["addr"], "to": b["fail"], "kind": "fail"})
        for c in b["switch"]:
            if c in have:
                edges.append({"from": b["addr"], "to": c, "kind": "switch"})
    return {"status": "ok", "blocks": blocks, "edges": edges, "truncated": len(bbs) > MAX_BLOCKS,
            "loops": sum(1 for e in edges if e["to"] <= e["from"])}
