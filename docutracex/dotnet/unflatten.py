"""ConfuserEx control-flow flattening undone, in place (own code; de4dot step 2).

ConfuserEx's *control flow* protection cuts a method into blocks and puts them behind
one ``switch``: every block ends by computing the next state and jumping back to the
dispatcher::

    ldc.i4 K1                         ; entry state
    ldc.i4 K2 ; xor ; dup ; stloc S   ; the dispatcher (K2 / xor optional)
    ldc.i4 N ; rem.un ; switch (B0 … Bn-1) ; br Bdefault
    B3: …the real code… ; ldloc S ; ldc.i4 A ; mul ; ldc.i4 B ; xor ; br dispatcher

The state arithmetic is constant, so the whole chain can be followed statically:
from the entry state, each block's tail gives the next state, the next block. The
method is then rebuilt with the blocks in execution order, each tail replaced by a
plain ``br`` to the block it leads to, the dispatcher and the state variable gone.
Branches inside the blocks are re-targeted; instructions are copied byte for byte.

The rebuilt body is written over the old one in the same space (it is always
smaller: the dispatcher and the tails go away) with the header's code size updated,
so no RVA, token or size elsewhere changes. Methods with exception handlers, a state that
cannot be followed, or a result that would not fit are left as they are. Nothing
is executed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

MASK = 0xFFFFFFFF
_SHORT_BR = {0x2B + i: 0x38 + i for i in range(13)}       # br.s … blt.un.s → br … blt.un
_LONG_BR = set(range(0x38, 0x45))
_LEAVE_S, _LEAVE = 0xDE, 0xDD
_ENDS = {"ret", "throw", "rethrow", "br", "br.s", "leave", "leave.s", "endfinally", "jmp"}
_ARITH = {"mul": lambda a, b: a * b, "xor": lambda a, b: a ^ b, "add": lambda a, b: a + b,
          "sub": lambda a, b: a - b, "and": lambda a, b: a & b, "or": lambda a, b: a | b,
          "shl": lambda a, b: a << (b & 31), "shr.un": lambda a, b: a >> (b & 31)}


def _local(ins: Any, data: bytes, kind: str) -> int | None:
    """Local index of an ``ldloc`` / ``stloc`` (kind = "ld" or "st")."""
    name = ins.opcode.name
    if not name.startswith(kind + "loc"):
        return None
    if name[-2:] in (".0", ".1", ".2", ".3"):
        return int(name[-1])
    if name.endswith(".s"):
        return data[ins.offset + 1]
    return int.from_bytes(data[ins.offset + 2:ins.offset + 4], "little")


def _ldc(ins: Any) -> int | None:
    try:
        v = ins.get_ldc()
    except Exception:  # noqa: BLE001
        return None
    return None if v is None else int(v) & MASK


_UNARY = {"neg": lambda a: -a, "not": lambda a: ~a}


def _expression(ops: list[Any], data: bytes, var: int) -> Any:
    """fn(x) for an IL expression over ``ldloc var`` and constants (ConfuserEx's Expression
    predicate), or None when it is anything else."""
    depth = 0
    for ins in ops:
        if _ldc(ins) is not None or _local(ins, data, "ld") == var:
            depth += 1
        elif ins.opcode.name in _ARITH and depth >= 2:
            depth -= 1
        elif ins.opcode.name in _UNARY and depth >= 1:
            pass
        else:
            return None
    if depth != 1:
        return None

    def run(x: int) -> int:
        st: list[int] = []
        for ins in ops:
            c = _ldc(ins)
            if c is not None:
                st.append(c)
            elif ins.opcode.name in _UNARY:
                st.append(_UNARY[ins.opcode.name](st.pop()) & MASK)
            elif ins.opcode.name in _ARITH:
                bb, aa = st.pop(), st.pop()
                st.append(_ARITH[ins.opcode.name](aa, bb) & MASK)
            else:
                st.append(x)
        return st[0] & MASK
    return run


def emulate_x86(code: bytes, arg: int, limit: int = 20000) -> int | None:
    """eax after running a native 32-bit predicate (ConfuserEx's x86 predicate: one int
    argument on the stack, result in eax) under Unicorn; None when it cannot run."""
    try:
        import unicorn
        from unicorn import x86_const as x
    except ImportError:
        return None
    base, stack, ret = 0x10000000, 0x20000000, 0x30000000
    try:
        mu = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_32)
        mu.mem_map(base, (len(code) + 0xFFF) & ~0xFFF)
        mu.mem_write(base, code)
        mu.mem_map(stack, 0x10000)
        mu.mem_map(ret, 0x1000)
        sp = stack + 0x8000
        mu.mem_write(sp, ret.to_bytes(4, "little") + (arg & MASK).to_bytes(4, "little"))
        mu.reg_write(x.UC_X86_REG_ESP, sp)
        mu.emu_start(base, ret, count=limit)
        if mu.reg_read(x.UC_X86_REG_EIP) != ret:
            return None
        return mu.reg_read(x.UC_X86_REG_EAX) & MASK
    except Exception:  # noqa: BLE001  (unicorn.UcError: a method that is not a plain predicate)
        return None


def _dispatcher(insns: list[Any], data: bytes, native: dict[int, bytes] | None = None) -> dict[str, Any] | None:
    """The ConfuserEx dispatcher of a method, or None. ``f`` turns the value a block leaves into
    the state: ``x ^ K`` (Normal predicate), an IL expression (Expression predicate) or a native
    x86 method (x86 predicate, emulated; ``native`` maps its token to its code)."""
    for k, sw in enumerate(insns):
        if sw.opcode.name != "switch" or k < 4:
            continue
        rem, ldn, st, dup = insns[k - 1], insns[k - 2], insns[k - 3], insns[k - 4]
        if rem.opcode.name != "rem.un" or _ldc(ldn) is None or dup.opcode.name != "dup":
            continue
        state = _local(st, data, "st")
        n = _ldc(ldn)
        if state is None or not isinstance(sw.operand, list) or n != len(sw.operand) or not n:
            continue
        head_k, key, pred = k - 4, None, "none"
        f = (lambda v: v & MASK)
        if k >= 6 and insns[k - 5].opcode.name == "xor" and _ldc(insns[k - 6]) is not None:
            head_k, key, pred = k - 6, _ldc(insns[k - 6]), "normal"
            f = (lambda v, kk=key: (v ^ kk) & MASK)
        elif k >= 5 and insns[k - 5].opcode.name == "call" and native and int(insns[k - 5].operand) in native:
            code = native[int(insns[k - 5].operand)]
            if emulate_x86(code, 0) is None:
                continue
            head_k, pred = k - 5, "x86"
            f = (lambda v, c=code: emulate_x86(c, v))
        else:
            for j in range(k - 5, max(0, k - 40), -1):           # stloc T; <expression of T>; dup …
                t = _local(insns[j], data, "st")
                if t is None or t == state:
                    continue
                fn = _expression(insns[j + 1:k - 4], data, t)
                if fn is not None:
                    head_k, pred, f = j, "expression", fn
                break
        nxt = insns[k + 1] if k + 1 < len(insns) else None
        default = nxt.operand if nxt is not None and nxt.opcode.name in ("br", "br.s") else None
        end_k = k + 1 + (default is not None)
        return {"head": insns[head_k].offset, "head_k": head_k, "end_k": end_k, "key": key, "n": n,
                "f": f, "predicate": pred,
                "state": state, "targets": list(sw.operand), "default": default}
    return None


def _state_ops(ops: list[Any], data: bytes, state: int) -> Any:
    """``fn(S)`` when ``ops`` leave exactly one value computed from constants and the state local
    (``dup`` / ``pop`` filler allowed), else None."""
    depth = 0
    for ins in ops:
        name = ins.opcode.name
        if _ldc(ins) is not None or _local(ins, data, "ld") == state:
            depth += 1
        elif name in _ARITH and depth >= 2:
            depth -= 1
        elif name == "dup" and depth >= 1:
            depth += 1
        elif name == "pop" and depth >= 1:
            depth -= 1
        else:
            return None
    if depth != 1:
        return None

    def run(s: int) -> int:
        st: list[int] = []
        for ins in ops:
            c = _ldc(ins)
            name = ins.opcode.name
            if c is not None:
                st.append(c)
            elif _local(ins, data, "ld") == state:
                st.append(s)
            elif name == "dup":
                st.append(st[-1])
            elif name == "pop":
                st.pop()
            else:
                b, a = st.pop(), st.pop()
                st.append(_ARITH[name](a, b) & MASK)
        return st[0]
    return run


def _tail(block: list[Any], j: int, data: bytes, state: int, suffix: list[Any] | None = None) -> tuple[int, Any] | None:
    """The state expression right before ``block[j]`` (a ``br`` back to the dispatcher, or a ``br``
    into the shared end ``suffix`` of such a tail): (first index, fn(S))."""
    best = None
    for start in range(j - 1, max(-1, j - 10), -1):
        fn = _state_ops(block[start:j] + (suffix or []), data, state)
        if fn is not None:
            best = (start, fn)
    if best is None and suffix and _state_ops(suffix, data, state) is not None:
        best = (j, _state_ops(suffix, data, state))
    return best


def _tail_sites(blk: list[Any], data: bytes, state: int, head: int) -> list[tuple[int, tuple[int, Any]]] | None:
    """Every exit of a block to the dispatcher: (index of its br, (first tail index, fn(S))).
    Besides ``…; br head`` this takes the if / else arms of ConfuserEx's
    ``brfalse A; ldc X; dup; br.s B; A: ldc Y; dup; B: pop; …; br head``, where an arm jumps
    into the end of the other arm's tail."""
    at = {ins.offset: i for i, ins in enumerate(blk)}
    sites = []
    for j, ins in enumerate(blk):
        if ins.opcode.name not in ("br", "br.s") or ins.operand != head:
            continue
        t = _tail(blk, j, data, state)
        if t is None:
            return None
        sites.append((j, t))
        q = j                                                # the run of tail-like ops before the br
        while q > 0 and (_ldc(blk[q - 1]) is not None or _local(blk[q - 1], data, "ld") == state
                         or blk[q - 1].opcode.name in _ARITH or blk[q - 1].opcode.name in ("dup", "pop")):
            q -= 1
        for k, br in enumerate(blk):
            p = at.get(br.operand) if br.opcode.name in ("br", "br.s") and isinstance(br.operand, int) else None
            if p is None or not (q <= p <= j) or k >= q:
                continue
            arm = _tail(blk, k, data, state, blk[p:j])
            if arm is None:
                return None
            sites.append((k, arm))
    return sites


def unflatten_method(body: Any, data: bytes, native: dict[int, bytes] | None = None) -> tuple[bytes, dict[str, Any]] | None:
    """New code bytes (never longer than the old) for a flattened method, or None."""
    if body.exception_handlers:
        return None
    insns = list(body.instructions)
    d = _dispatcher(insns, data, native)
    if d is None or d["head_k"] < 1:
        return None
    x0 = _ldc(insns[d["head_k"] - 1])
    if x0 is None:
        return None
    prefix = insns[:d["head_k"] - 1]
    code_start, code_end = insns[0].offset, insns[0].offset + body.code_size
    starts = sorted({t for t in d["targets"] + ([d["default"]] if d["default"] is not None else [])
                     if code_start <= t < code_end})
    after_disp = insns[d["end_k"]].offset if d["end_k"] < len(insns) else code_end
    by_off = {ins.offset: i for i, ins in enumerate(insns)}
    if any(s not in by_off or d["head"] <= s < after_disp for s in starts):
        return None
    blocks: dict[int, list[Any]] = {}
    bounds = sorted(set(starts) | {d["head"], code_end})
    for s in starts:
        nxt = next(b for b in bounds if b > s)
        blocks[s] = [ins for ins in insns[by_off[s]:] if ins.offset < nxt]

    def block_for(x: int) -> tuple[int, int] | None:
        v = d["f"](x)
        if v is None:
            return None
        i = v % d["n"]
        t = d["targets"][i]
        return (t if t in blocks else None, v) if True else None

    # follow the states
    seen: dict[int, set[int]] = {}                          # block → the states it is entered with
    order: list[int] = []
    tails: dict[tuple[int, int], tuple[int, int]] = {}       # (block, index of br) → (first tail index, next block)
    first = block_for(x0)
    if first is None or first[0] is None:
        return None
    work: list[tuple[int, int]] = [first]                    # (block, the state it is entered with)
    steps = 0
    while work:
        steps += 1
        if steps > 10_000:
            return None
        b, s = work.pop()
        if b in seen:
            # a block reached from several places (a merge, a loop) is entered with several states;
            # fine as long as each of its exits still leads to the same block whatever the state
            if s in seen[b]:
                continue
            if len(seen[b]) >= 64:
                return None
            seen[b].add(s)
        else:
            seen[b] = {s}
            order.append(b)
        blk = blocks[b]
        sites = _tail_sites(blk, data, d["state"], d["head"])
        if sites is None:
            return None
        for j, t in sites:
            nb = block_for(t[1](s))
            if nb is None or nb[0] is None:
                return None
            if tails.get((b, j), (t[0], nb[0])) != (t[0], nb[0]):
                return None                                  # the exit depends on the state: not this pattern
            tails[(b, j)] = (t[0], nb[0])
            work.append(nb)
        if blk[-1].opcode.name not in _ENDS:                 # falls through into the next original block
            nxt = next((x for x in starts if x > b), None)
            if nxt is None:
                return None
            work.append((nxt, s))
    # rebuild
    # the code before the dispatcher keeps its branches, relocated: one that skips to the
    # dispatcher's entry now goes straight to the first block
    entry = insns[d["head_k"] - 1].offset
    items: list[tuple] = []
    for i in prefix:
        it = _item(i, data)
        if it[0] in ("br", "leave") and it[2] == entry:
            it = (it[0], it[1], ("block", first[0]), it[3])
        elif it[0] == "switch":
            it = ("switch", [("block", first[0]) if x == entry else x for x in it[1]], it[2])
        items.append(it)
    for b in order:
        blk = blocks[b]
        cut = {j: v for (bb, j), v in tails.items() if bb == b}
        skip = set()
        for j, (first, _nb) in cut.items():
            if skip & set(range(first, j + 1)):
                return None                                  # two tails share instructions
            skip.update(range(first, j))
        for j, ins in enumerate(blk):
            if j in skip:
                continue
            if j in cut:
                # the tail goes; a branch into it (if / else choosing the next state) lands on its br
                labels = [blk[x].offset for x in range(cut[j][0], j + 1)]
                items.append(("br", 0x38, ("block", cut[j][1]), labels))
                continue
            items.append(_item(ins, data))
        if blk[-1].opcode.name not in _ENDS:
            nxt = next(x for x in starts if x > b)
            items.append(("br", 0x38, ("block", nxt), None))
    # a br to the block that comes right after it is just the fall-through: drop it (its labels stay)
    def labels_of(it: tuple) -> list:
        return it[-1] if isinstance(it[-1], list) else [it[-1]]
    for k in range(len(items) - 1):
        it = items[k]
        if it[0] == "br" and isinstance(it[2], tuple) and blocks[it[2][1]][0].offset in labels_of(items[k + 1]):
            items[k] = ("raw", b"", labels_of(it))
    # layout: offsets of each item; labels = original offsets and block starts
    first_item = {}
    pos, where = 0, []
    for it in items:
        where.append(pos)
        for lab in (it[-1] if isinstance(it[-1], list) else [it[-1]]):
            if lab is not None and lab not in first_item:
                first_item[lab] = pos
        pos += _size(it)
    total = pos
    if total > body.code_size:
        return None
    block_pos = {}
    for b in order:
        block_pos[b] = first_item.get(blocks[b][0].offset)

    def target(t: Any) -> int | None:
        if isinstance(t, tuple):
            return block_pos.get(t[1])
        return first_item.get(t)
    out = bytearray()
    for it, at in zip(items, where):
        kind = it[0]
        if kind == "raw":
            out += it[1]
        elif kind == "br":
            tg = target(it[2])
            if tg is None:
                return None
            out += bytes([it[1]]) + ((tg - (at + 5)) & MASK).to_bytes(4, "little")
        elif kind == "leave":
            tg = target(it[2])
            if tg is None:
                return None
            out += bytes([_LEAVE]) + ((tg - (at + 5)) & MASK).to_bytes(4, "little")
        elif kind == "switch":
            n = len(it[1])
            end = at + 5 + 4 * n
            out += b"\x45" + n.to_bytes(4, "little")
            for t in it[1]:
                tg = target(t)
                if tg is None:
                    return None
                out += ((tg - end) & MASK).to_bytes(4, "little")
    return bytes(out), {"blocks": len(order), "cases": d["n"], "dispatcher_removed": True, "predicate": d["predicate"],
                        "size_before": body.code_size, "size_after": total}


def _item(ins: Any, data: bytes) -> tuple:
    op = ins.opcode.value
    if op in _SHORT_BR or op in _LONG_BR:
        return ("br", _SHORT_BR.get(op, op), ins.operand, ins.offset)
    if op in (_LEAVE, _LEAVE_S):
        return ("leave", None, ins.operand, ins.offset)
    if ins.opcode.name == "switch":
        return ("switch", list(ins.operand), ins.offset)
    return ("raw", data[ins.offset:ins.offset + ins.size], ins.offset)


def _size(it: tuple) -> int:
    if it[0] == "raw":
        return len(it[1])
    if it[0] == "switch":
        return 5 + 4 * len(it[1])
    return 5


def unflatten(src: Path, dst: Path) -> dict[str, Any]:
    """Write ``dst``: ``src`` with its flattened methods rebuilt in execution order."""
    import dnfile
    from dncil.cil.body import CilMethodBody

    from .cil import _owners, _reader_class

    data = bytearray(Path(src).read_bytes())
    pe = dnfile.dnPE(data=bytes(data))
    t = pe.net.mdtables if pe.net else None
    done: list[dict[str, Any]] = []
    if t is not None and t.MethodDef:
        owners = _owners(t)
        reader = _reader_class(pe)
        native: dict[int, bytes] = {}                        # x86 predicates: native method bodies
        for rid, m in enumerate(t.MethodDef, 1):
            if m.Rva and getattr(m.ImplFlags, "miNative", False):    # CodeTypeMask = Native
                try:
                    off = pe.get_offset_from_rva(m.Rva)
                    native[0x06000000 | rid] = bytes(data[off:off + 0x400])
                except Exception:  # noqa: BLE001, S112
                    continue
        for rid, m in enumerate(t.MethodDef, 1):
            if not m.Rva:
                continue
            try:
                body = CilMethodBody(reader(m.Rva))
                insns = list(body.instructions)
                if not insns:
                    continue
                got = unflatten_method(body, bytes(data), native)
            except Exception:  # noqa: BLE001, S112  (a hostile body is left as it is)
                continue
            if got is None:
                continue
            code, info = got
            start = insns[0].offset
            hdr = start - body.header_size
            if body.header_size == 1:                       # tiny header: the size is in the byte itself
                data[hdr] = (len(code) << 2) | 2
            else:                                           # fat header: CodeSize at +4
                data[hdr + 4:hdr + 8] = len(code).to_bytes(4, "little")
            data[start:start + body.code_size] = code + b"\x00" * (body.code_size - len(code))
            done.append(dict(info, method=owners.get(rid, f"#{rid}")))
    Path(dst).write_bytes(bytes(data))
    return {"methods": len(done), "details": done[:200]}
