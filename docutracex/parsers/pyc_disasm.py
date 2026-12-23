"""Python bytecode, CPython 2.7, 3.0 and 3.2–3.14, read in pure Python (own code; replaces pycdc).

The analysing interpreter's ``marshal`` / ``dis`` only understand their own
version and can crash natively on foreign bytecode, so this module does it all
by hand:

* ``loads`` — a bounds-checked reader of the marshal format (refs, interned
  strings, small tuples, code objects of every layout 3.8 → 3.14);
* the opcode tables of each release (``pyc_opcodes.json``, extracted from the
  CPython ``opcode`` modules), with EXTENDED_ARG and the 3.11+ inline caches;
* ``pseudo_source`` — a stack simulation that turns the instructions back into
  statements: imports, assignments, calls with their arguments and keywords,
  f-strings, ``def`` / ``class`` with their bodies, conditions and loops as flat
  lines. Not a full decompiler (no nested blocks), but every call, string and
  name is there, readable and scannable by the behaviour rules.

Nothing is executed and the reader never trusts a size or an index.

A new CPython release: ``python scripts/pyc_opcodes.py 3.15`` extracts its
table and reports what the reader still lacks (see that script's docstring).
"""

from __future__ import annotations

import json
import re
import struct
from pathlib import Path
from typing import Any, Self

_TABLES: dict[str, dict[str, Any]] = json.loads(
    (Path(__file__).with_name("pyc_opcodes.json")).read_text(encoding="utf-8"))
# first magic of each release line (the json holds the final one)
_FIRST_MAGIC = {"3.0": 3000, "3.1": 3141, "3.2": 3160, "3.3": 3190, "3.4": 3250, "3.5": 3320, "3.6": 3360, "3.7": 3390, "3.8": 3400, "3.9": 3420, "3.10": 3430, "3.11": 3450, "3.12": 3500, "3.13": 3550,
                "3.14": 3600}
_MAX_DEPTH = 200
_MAX_ITEMS = 1_000_000
_MAX_LINES = 20_000


def _vt(ver: str) -> tuple[int, ...]:
    return tuple(int(x) for x in ver.split("."))


_PY27 = range(62171, 62212)        # 2.7a0 … 2.7 final


def version_for_magic(magic: int) -> str | None:
    if magic in _PY27:
        return "2.7" if "2.7" in _TABLES else None
    for ver, first in sorted(_FIRST_MAGIC.items(), key=lambda kv: kv[1], reverse=True):
        if magic >= first:
            if ver not in _TABLES:                       # 3.1: no table (its build does not run here)
                return None
            return ver if magic <= _TABLES[ver]["magic"] + 40 else None
    return None


def pyc_version(blob: bytes) -> str | None:
    if len(blob) < 8 or blob[2:4] != b"\r\n":
        return None
    ver = version_for_magic(struct.unpack_from("<H", blob, 0)[0])
    return ver if ver and len(blob) >= header_size(ver) else None


def header_size(ver: str) -> int:
    """magic + mtime (2.x, 3.0–3.2) + source size (3.3–3.6) + flags (3.7+)."""
    v = _vt(ver)
    return 16 if v >= (3, 7) else 12 if v >= (3, 3) else 8


# --- marshal ------------------------------------------------------------------

class Code:
    """A code object, version-neutral."""

    def __init__(self) -> None:
        self.argcount = self.posonly = self.kwonly = self.flags = self.firstlineno = 0
        self.code = b""
        self.consts: list[Any] = []
        self.names: list[str] = []
        self.varnames: list[str] = []
        self.cellvars: list[str] = []
        self.freevars: list[str] = []
        self.localsplus: list[str] = []
        self.name = self.qualname = self.filename = ""

    def __repr__(self) -> str:
        return f"<code {self.qualname or self.name}>"


class _Null:
    def __repr__(self) -> str:
        return "<NULL>"


NULL = _Null()


class MarshalError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes, ver: str) -> None:
        self.d, self.i, self.ver = data, 0, tuple(int(x) for x in ver.split("."))
        self.py2 = self.ver < (3, 0)
        self.interned: list[str] = []
        self.refs: list[Any] = []
        self.items = 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise MarshalError("truncated")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def i32(self) -> int:
        return struct.unpack("<i", self.take(4))[0]

    def u32(self) -> int:
        return struct.unpack("<I", self.take(4))[0]

    def byte(self) -> int:
        return self.take(1)[0]

    def obj(self, depth: int = 0) -> Any:
        if depth > _MAX_DEPTH:
            raise MarshalError("too deep")
        self.items += 1
        if self.items > _MAX_ITEMS:
            raise MarshalError("too many items")
        code = self.byte()
        flag, t = code & 0x80, chr(code & 0x7F)
        slot = None
        if flag and t not in "r":
            slot = len(self.refs)
            self.refs.append(None)

        def keep(v: Any) -> Any:
            if slot is not None:
                self.refs[slot] = v
            return v

        if t == "0":
            return NULL
        if t == "N":
            return None
        if t == "F":
            return False
        if t == "T":
            return True
        if t == ".":
            return Ellipsis
        if t == "S":
            return StopIteration
        if t == "i":
            return keep(self.i32())
        if t == "I":
            return keep(struct.unpack("<q", self.take(8))[0])
        if t == "l":
            n = self.i32()
            digits = [struct.unpack("<H", self.take(2))[0] for _ in range(min(abs(n), 100_000))]
            v = sum(dg << (15 * k) for k, dg in enumerate(digits))
            return keep(-v if n < 0 else v)
        if t == "g":
            return keep(struct.unpack("<d", self.take(8))[0])
        if t == "f":
            return keep(float(self.take(self.byte()).decode("ascii", "replace") or 0))
        if t == "y":
            return keep(complex(*struct.unpack("<dd", self.take(16))))
        if t == "x":
            re_ = float(self.take(self.byte()) or 0)
            return keep(complex(re_, float(self.take(self.byte()) or 0)))
        if t == "s":
            b = self.take(self.u32())
            return keep(_Py2Str(b) if self.py2 else b)
        if t == "t" and self.py2:                        # interned byte string (2.x)
            sv = _Py2Str(self.take(self.u32()))
            self.interned.append(sv)
            return sv
        if t == "R" and self.py2:                        # reference to an interned string (2.x)
            k = self.u32()
            if k >= len(self.interned):
                raise MarshalError("bad string ref")
            return self.interned[k]
        if t in "tu":
            return keep(self.take(self.u32()).decode("utf-8", "surrogatepass"))
        if t in "aA":
            return keep(self.take(self.u32()).decode("latin-1"))
        if t in "zZ":
            return keep(self.take(self.byte()).decode("latin-1"))
        if t == "r":
            k = self.u32()
            if k >= len(self.refs):
                raise MarshalError("bad ref")
            return self.refs[k]
        if t in "([<>":
            n = self.u32()
            if n > len(self.d):
                raise MarshalError("bad size")
            lst: list[Any] = []
            keep(lst if t == "[" else ())
            for _ in range(n):
                lst.append(self.obj(depth + 1))
            v = lst if t == "[" else tuple(lst) if t == "(" else frozenset(_hashable(x) for x in lst)
            return keep(v)
        if t == ")":
            n = self.byte()
            lst = [self.obj(depth + 1) for _ in range(n)]
            return keep(tuple(lst))
        if t == "{":
            dct: dict[Any, Any] = {}
            keep(dct)
            while True:
                k = self.obj(depth + 1)
                if k is NULL:
                    return dct
                dct[_hashable(k)] = self.obj(depth + 1)
        if t == ":":                                     # slice (3.14)
            return keep(slice(self.obj(depth + 1), self.obj(depth + 1), self.obj(depth + 1)))
        if t == "c":
            co = Code()
            keep(co)
            self._code(co, depth)
            return co
        raise MarshalError(f"unknown marshal type {t!r} at {self.i - 1}")

    def _code(self, co: Code, depth: int) -> None:
        co.argcount = self.i32()
        if self.ver >= (3, 8):
            co.posonly = self.i32()
        if self.ver >= (3, 0):
            co.kwonly = self.i32()
        if self.ver < (3, 11):
            self.i32()                                   # nlocals
        self.i32()                                       # stacksize
        co.flags = self.i32()
        co.code = self.obj(depth + 1)
        co.consts = list(self.obj(depth + 1) or ())
        co.names = [str(x) for x in self.obj(depth + 1) or ()]
        if self.ver < (3, 11):
            co.varnames = [str(x) for x in self.obj(depth + 1) or ()]
            co.freevars = [str(x) for x in self.obj(depth + 1) or ()]
            co.cellvars = [str(x) for x in self.obj(depth + 1) or ()]
            co.filename = str(self.obj(depth + 1))
            co.name = co.qualname = str(self.obj(depth + 1))
            co.firstlineno = self.i32()
            self.obj(depth + 1)                          # lnotab / linetable
        else:
            co.localsplus = [str(x) for x in self.obj(depth + 1) or ()]
            kinds = self.obj(depth + 1) or b""
            co.varnames = [n for n, k in zip(co.localsplus, kinds) if k & 0x20]
            co.filename = str(self.obj(depth + 1))
            co.name = str(self.obj(depth + 1))
            co.qualname = str(self.obj(depth + 1))
            co.firstlineno = self.i32()
            self.obj(depth + 1)                          # linetable
            self.obj(depth + 1)                          # exceptiontable
        if isinstance(co.code, _Py2Str):
            co.code = co.code.raw
        if not isinstance(co.code, bytes):
            raise MarshalError("code without bytes")


class _Py2Str(str):
    """A 2.x byte string, shown as text (latin-1) but keeping its bytes."""

    raw: bytes = b""

    def __new__(cls, b: bytes) -> Self:
        o = super().__new__(cls, b.decode("latin-1"))
        o.raw = b
        return o


def _hashable(x: Any) -> Any:
    try:
        hash(x)
        return x
    except TypeError:
        return repr(x)


def loads(data: bytes, ver: str) -> Any:
    return _Reader(data, ver).obj()


def load_pyc(blob: bytes) -> tuple[Code, str]:
    ver = pyc_version(blob)
    if ver is None:
        raise MarshalError("not a .pyc of CPython 2.7, 3.0 or 3.2–3.14")
    co = loads(blob[header_size(ver):], ver)
    if not isinstance(co, Code):
        raise MarshalError("no code object")
    return co, ver


# --- instructions -------------------------------------------------------------

class Instr:
    __slots__ = ("arg", "offset", "op", "opname")

    def __init__(self, offset: int, op: int, opname: str, arg: int) -> None:
        self.offset, self.op, self.opname, self.arg = offset, op, opname, arg


def instructions(co: Code, ver: str) -> list[Instr]:
    tab = _TABLES[ver]
    names = {v: k for k, v in tab["opmap"].items()}
    cache = tab.get("cache", {})
    have = tab["have_argument"]
    code, out, ext, i = co.code, [], 0, 0
    if _vt(ver) < (3, 6):                        # 1 byte, or 3 with a 16-bit argument
        while i < len(code):
            op = code[i]
            name = names.get(op, f"<{op}>")
            start = i
            if op >= have:
                if i + 2 >= len(code):
                    break
                arg = code[i + 1] | code[i + 2] << 8
                i += 3
            else:
                arg = 0
                i += 1
            if name == "EXTENDED_ARG":
                ext = arg << 16
                continue
            out.append(Instr(start, op, name, ext | arg))
            ext = 0
        return out
    while i + 1 < len(code):
        op, arg = code[i], code[i + 1]
        name = names.get(op, f"<{op}>")
        start = i
        i += 2
        if name == "EXTENDED_ARG":
            ext = (ext | arg) << 8
            continue
        full = ext | arg if op >= have else 0
        ext = 0
        out.append(Instr(start, op, name, full))
        i += 2 * cache.get(name, 0)
    return out


def jump_target(ins: Instr, ver: str) -> int | None:
    tab = _TABLES[ver]
    unit = 2 if _vt(ver) >= (3, 10) else 1
    if ins.op in tab["hasjabs"]:
        return ins.arg * unit
    if ins.op in tab["hasjrel"]:
        cache = tab.get("cache", {}).get(ins.opname, 0)
        size = (3 if ins.op >= tab["have_argument"] else 1) if _vt(ver) < (3, 6) else 2
        nxt = ins.offset + size + 2 * cache
        back = "BACKWARD" in ins.opname or ins.opname in ("JUMP_BACKWARD_NO_INTERRUPT",)
        return nxt - ins.arg * unit if back else nxt + ins.arg * unit
    return None


# --- pseudo source ------------------------------------------------------------

class V:
    """A stack value: its source text, the Python constant when known, a kind."""

    __slots__ = ("_text", "decos", "extra", "items", "kind", "py")

    def __init__(self, text: str, py: Any = None, kind: str = "expr", extra: Any = None,
                 items: list[str] | None = None) -> None:
        self._text, self.py, self.kind, self.extra = text, py, kind, extra
        self.items = items                   # of a list / set / dict still being filled, one by one
        self.decos: list[str] = []           # decorators, for a function or a class

    @property
    def text(self) -> str:
        if self.items is None:
            return self._text
        return self._text[0] + ", ".join(self.items) + self._text[-1]

    def __repr__(self) -> str:
        return self.text


_BIN = {"DIVIDE": "/", "ADD": "+", "SUBTRACT": "-", "MULTIPLY": "*", "TRUE_DIVIDE": "/", "FLOOR_DIVIDE": "//",
        "MODULO": "%", "POWER": "**", "LSHIFT": "<<", "RSHIFT": ">>", "AND": "&", "OR": "|", "XOR": "^",
        "MATRIX_MULTIPLY": "@"}
_LOADS = {"LOAD_NAME", "LOAD_GLOBAL", "LOAD_FAST", "LOAD_DEREF", "LOAD_CLASSDEREF", "LOAD_FAST_CHECK",
          "LOAD_FAST_AND_CLEAR", "LOAD_FAST_BORROW", "LOAD_FROM_DICT_OR_GLOBALS", "LOAD_FROM_DICT_OR_DEREF",
          "LOAD_CLOSURE"}
_STORES = {"STORE_NAME", "STORE_GLOBAL", "STORE_FAST", "STORE_DEREF"}
_QUIET = {"BREAK_LOOP", "CONTINUE_LOOP", "NOP", "CACHE", "RESUME", "PRECALL", "TO_BOOL", "NOT_TAKEN", "COPY_FREE_VARS", "MAKE_CELL",
          "RETURN_GENERATOR", "SETUP_ANNOTATIONS", "GEN_START", "EXTENDED_ARG", "INTERPRETER_EXIT",
          "POP_BLOCK", "SETUP_LOOP", "SETUP_FINALLY", "SETUP_EXCEPT", "SETUP_ASYNC_WITH", "JUMP_FORWARD", "JUMP_BACKWARD", "JUMP_ABSOLUTE", "JUMP",
          "JUMP_NO_INTERRUPT", "CLEANUP_THROW",
          "ASYNC_GEN_WRAP"}
_RESET = {"WITH_CLEANUP", "PUSH_EXC_INFO", "POP_EXCEPT", "RERAISE",
          "WITH_EXCEPT_START", "END_FINALLY", "BEGIN_FINALLY", "CALL_FINALLY", "POP_FINALLY",
          "WITH_CLEANUP_START", "WITH_CLEANUP_FINISH", "END_ASYNC_FOR"}


_CLASS_NOISE = {"__module__", "__qualname__", "__firstlineno__", "__classdict__", "__static_attributes__",
                "__classcell__", "__classdictcell__", "__doc__"}


def _lit(v: Any) -> str:
    if isinstance(v, Code):
        return f"<code {v.qualname or v.name}>"
    if isinstance(v, frozenset):
        return "{" + ", ".join(_lit(x) for x in v) + "}" if v else "frozenset()"
    if isinstance(v, tuple):
        return "(" + ", ".join(_lit(x) for x in v) + ("," if len(v) == 1 else "") + ")"
    r = repr(v)
    return r if len(r) < 4000 else r[:4000] + "…"


class _Sim:
    def __init__(self, ver: str, out: list[str], depth: int, shown: set[int] | None = None) -> None:
        self.ver, self.out, self.depth = ver, out, depth
        self.shown: set[int] = set() if shown is None else shown      # code objects already written
        self.tab = _TABLES[ver]

    def emit(self, line: str, ind: int) -> None:
        if len(self.out) < _MAX_LINES:
            self.out.append("    " * ind + line)

    def run(self, co: Code, ind: int, module: bool = False) -> None:
        ver = self.ver
        self.shown.add(id(co))
        v = tuple(int(x) for x in ver.split("."))
        stack: list[V] = []
        sending = False                                  # inside the loop that "await" / "yield from" compile to
        kwnames: tuple = ()
        print_items: list[str] = []
        print_to = [""]
        pending: tuple[str, V] | None = None             # for / with waiting for their target
        locs = co.localsplus if v >= (3, 11) else co.varnames
        cells = co.localsplus if v >= (3, 11) else co.cellvars + co.freevars
        try:
            ins_list = instructions(co, ver)
        except Exception:  # noqa: BLE001
            self.emit("# (bytecode unreadable)", ind)
            return

        def pop() -> V:
            return stack.pop() if stack else V("?")

        def popn(n: int) -> list[V]:
            n = max(0, min(n, 10_000))
            got = [pop() for _ in range(n)]
            return got[::-1]

        def name(k: int) -> str:
            return co.names[k] if 0 <= k < len(co.names) else f"name_{k}"

        def local(k: int) -> str:
            return locs[k] if 0 <= k < len(locs) else f"local_{k}"

        def cell(k: int) -> str:
            return cells[k] if 0 <= k < len(cells) else f"cell_{k}"

        def const(k: int) -> V:
            c = co.consts[k] if 0 <= k < len(co.consts) else None
            if isinstance(c, Code):
                return V(_lit(c), c, "code")
            return V(_lit(c), c, "const")

        def store(target: str, val: V) -> None:
            nonlocal pending
            if val.kind == "unpack":
                grp = val.extra
                k = len(grp["names"])
                grp["names"].append(("*" if k == grp["star"] else "") + target)
                if len(grp["names"]) < grp["n"]:
                    return
                tgt = ", ".join(grp["names"])
                if pending and pending[0].endswith("for") and grp["src"].text == "<item>":
                    self.emit(f"{pending[0]} {tgt} in {pending[1].text}:", ind)
                    pending = None
                else:
                    self.emit(f"{tgt} = {grp['src'].text}", ind)
                return
            if pending:
                kind, src = pending
                pending = None
                if kind.endswith("for"):
                    self.emit(f"{kind} {target} in {src.text}:", ind)
                    return
                if kind.endswith("with"):
                    self.emit(f"{kind} {src.text} as {target}:", ind)
                    return
            if val.kind == "import":
                mod = val.extra
                if val.py:                                 # fromlist: the module is kept for IMPORT_FROM
                    return
                first = mod.split(".")[0]
                self.emit(f"import {mod}" if target == first else f"import {mod} as {target}", ind)
                return
            if val.kind == "importfrom":
                mod, nm = val.extra
                self.emit(f"from {mod} import {nm}" + ("" if nm == target else f" as {target}"), ind)
                return
            for d in reversed(val.decos):
                self.emit(f"@{d}", ind)
            if val.kind == "func":
                self.function(val.extra, target, ind)
                return
            if val.kind == "class":
                _cname, body, bases = val.extra
                self.emit(f"class {target}{'(' + bases + ')' if bases else ''}:", ind)
                if self.depth < 20 and isinstance(body, Code):
                    _Sim(ver, self.out, self.depth + 1, self.shown).run(body, ind + 1)
                return
            if target in _CLASS_NOISE:
                return
            if val.text in (target, "?"):                   # a comprehension puts the names it used back
                if val.text == "?" and self.out and self.out[-1].lstrip().startswith("except") and " as " not in self.out[-1]:
                    self.out[-1] = f"{self.out[-1][:-1]} as {target}:"
                return
            self.emit(f"{target} = {val.text}", ind)

        def load_name(op: str, arg: int) -> str:
            if op == "LOAD_GLOBAL" and v >= (3, 11):
                if arg & 1:
                    stack.append(V("NULL", kind="null"))
                return name(arg >> 1)
            if op.startswith("LOAD_FROM_DICT_OR_") and stack and stack[-1].text == "locals()":
                pop()
            if op in ("LOAD_NAME", "LOAD_GLOBAL", "LOAD_FROM_DICT_OR_GLOBALS"):
                return name(arg)
            if op in ("LOAD_DEREF", "LOAD_CLASSDEREF", "LOAD_CLOSURE", "LOAD_FROM_DICT_OR_DEREF"):
                return cell(arg)
            return local(arg)

        def call(args: list[V], kw: tuple = ()) -> None:
            nk = len(kw)
            pos, kws = (args[:-nk], args[-nk:]) if nk else (args, [])
            f = pop()
            if f.kind == "null":
                f = pop()
            elif stack and stack[-1].kind == "null":
                pop()
            elif v >= (3, 11) and stack and not args and (f.kind in ("func", "class") or stack[-1].kind == "func"):
                args = pos = [f]                            # [decorator, function] / [genexpr, iterator]: no NULL
                f = pop()
            if f.kind == "self":                            # 3.11–3.13 [meth, self] pair
                f = pop() if stack else f
            parts = [a.text for a in pos] + [f"{k}={a.text}" for k, a in zip(kw, kws)]
            if f.kind == "enter":                           # 3.14 with: __enter__()
                nonlocal pending
                pending = (f.extra, V(f.text))
                stack.append(V("<with value>"))
                return
            if len(args) == 1 and not kw and args[0].kind in ("func", "class") and not args[0].text.startswith("<function <"):
                args[0].decos.append(f.text)                # @f above a def or a class
                stack.append(args[0])
                return
            if f.kind == "func" and len(args) == 1 and f.text.startswith("<function <"):
                stack.append(V(self.comprehension(f.extra.get("code"), args[0].text)))
                return
            if f.text in ("None", "?", "NULL") or f.text.startswith("<with"):
                for x in args:                              # what is called is unknown here; its arguments are not
                    if x.kind == "call":
                        self.emit(x.text, ind)
                stack.append(V("?"))
                return
            if f.kind == "func" and not args and v < (3, 0):    # 2.x class body: called, then BUILD_CLASS
                stack.append(V("<class body>", kind="classbody", extra=f.extra.get("code")))
                return
            if f.text == "__build_class__" and len(pos) >= 2:
                body = pos[0].extra.get("code") if pos[0].kind == "func" else None
                cname = pos[1].py if isinstance(pos[1].py, str) else pos[1].text
                stack.append(V(f"<class {cname}>", kind="class",
                               extra=(cname, body,
                                      ", ".join([a.text for a in pos[2:]] + [f"{k}={a.text}" for k, a in zip(kw, kws)]))))
                return
            stack.append(V(f"{f.text}({', '.join(parts)})", kind="call"))

        loops: dict[int, int] = {}                       # end of a "for" -> stack size with its iterator
        saved: dict[int, list[V]] = {}                   # target of a conditional jump -> the stack it leaves
        skip_to = -1
        same = False                                     # 3.14 "if any is any": an inlined copy of any() / all() follows
        joins: dict[int, list[tuple[int, str]]] = {}     # end of "A if c else B", "A or B" -> stack size with A
        for pos_, ins in enumerate(ins_list):
            op, arg = ins.opname, ins.arg
            if ins.offset < skip_to:
                continue
            if ins.offset in loops and v < (3, 12) and len(stack) >= loops[ins.offset] > 0:
                k = loops[ins.offset] - 1                    # the loop is over: its iterator goes
                if stack[k].kind == "iter":
                    del stack[k]
            if len(stack) < len(saved.get(ins.offset, ())):          # the other branch ended (return, raise, continue):
                stack[:] = saved[ins.offset]                          # this one starts from what there was at the "if"
            for h, word in joins.pop(ins.offset, ()):              # both sides of "A if c else B" are here now
                if len(stack) == h + 1 and h > 0:
                    b, a = pop(), pop()
                    stack.append(V(f"({a.text} {word} {b.text})", kind="call" if "call" in (a.kind, b.kind) else "expr"))
            if op == "JUMP_FORWARD" and stack and stack[-1].kind in ("expr", "const", "call", "BUILD_LIST", "BUILD_SET") \
                    and stack[-1].text[:1] not in ("<", "?"):
                joins.setdefault(jump_target(ins, ver) or 0, []).insert(0, (len(stack), "if ... else"))
            if stack and op.startswith("JUMP_IF_") and op.endswith("_OR_POP"):
                joins.setdefault(jump_target(ins, ver) or 0, []).insert(0, (len(stack), "or" if "TRUE" in op else "and"))
                continue
            if stack and op == "COPY" and arg == 1 and v >= (3, 12):            # the same, in three instructions
                near = [x for x in ins_list[pos_ + 1:pos_ + 5] if x.opname not in ("TO_BOOL", "NOT_TAKEN")][:2]
                if len(near) == 2 and near[0].opname in ("POP_JUMP_IF_TRUE", "POP_JUMP_IF_FALSE") and near[1].opname == "POP_TOP":
                    word = "or" if "TRUE" in near[0].opname else "and"
                    joins.setdefault(jump_target(near[0], ver) or 0, []).insert(0, (len(stack), word))
                    skip_to = near[1].offset + 1
                    continue
            try:
                if op in _QUIET:
                    continue
                if op == "LOAD_CONST":
                    stack.append(const(arg))
                elif op == "LOAD_SMALL_INT":
                    stack.append(V(str(arg), arg, "const"))
                elif op in _LOADS:
                    stack.append(V(load_name(op, arg)))
                elif op in ("LOAD_FAST_LOAD_FAST", "LOAD_FAST_BORROW_LOAD_FAST_BORROW"):
                    stack.append(V(local(arg >> 4)))
                    stack.append(V(local(arg & 15)))
                elif op == "LOAD_ATTR" and stack and stack[-1].kind == "import" and not stack[-1].py:
                    pass                                        # ≤ 3.6 "import a.b as c": walks to a.b
                elif op in ("LOAD_ATTR", "LOAD_METHOD"):
                    obj = pop()
                    if op == "LOAD_ATTR" and v >= (3, 12):
                        nm, meth = name(arg >> 1), arg & 1
                    else:
                        nm, meth = name(arg), op == "LOAD_METHOD"
                    expr = V(f"{obj.text}.{nm}", extra=obj)
                    if meth:
                        stack.append(V("NULL", kind="null"))
                    stack.append(expr)
                elif op == "LOAD_SUPER_ATTR":
                    popn(3)
                    if arg & 1:
                        stack.append(V("NULL", kind="null"))
                    stack.append(V(f"super().{name(arg >> 2)}"))
                elif op == "LOAD_BUILD_CLASS":
                    stack.append(V("__build_class__"))
                elif op == "LOAD_ASSERTION_ERROR":
                    stack.append(V("AssertionError"))
                elif op == "LOAD_LOCALS":
                    stack.append(V("locals()"))
                elif op == "LOAD_SPECIAL":                      # 3.14: pops 1, pushes 2
                    x = pop()
                    if arg in (0, 2):
                        stack.append(V("NULL", kind="null"))
                        stack.append(V(x.text, kind="enter", extra="async with" if arg else "with"))
                    else:
                        stack.append(V("<with exit>", kind="null"))
                        stack.append(V("<with exit>", kind="null"))
                elif op == "PUSH_NULL":
                    stack.append(V("NULL", kind="null"))
                elif op in _STORES:
                    t = cell(arg) if op == "STORE_DEREF" else name(arg) if op in ("STORE_NAME", "STORE_GLOBAL") \
                        else local(arg)
                    store(t, pop())
                elif op == "STORE_FAST_STORE_FAST":
                    store(local(arg >> 4), pop())
                    store(local(arg & 15), pop())
                elif op == "STORE_FAST_LOAD_FAST":
                    store(local(arg >> 4), pop())
                    stack.append(V(local(arg & 15)))
                elif op == "STORE_ATTR":
                    obj = pop()
                    val = pop()
                    if val.kind == "unpack" or pending:         # self.a, self.b = f() / with x as self.a
                        store(f"{obj.text}.{name(arg)}", val)
                    else:
                        self.emit(f"{obj.text}.{name(arg)} = {val.text}", ind)
                elif op == "STORE_SUBSCR":
                    key, obj, val = pop(), pop(), pop()
                    if val.kind == "unpack" or pending:
                        store(f"{obj.text}[{key.text}]", val)
                    else:
                        self.emit(f"{obj.text}[{key.text}] = {val.text}", ind)
                elif op in ("DELETE_NAME", "DELETE_GLOBAL", "DELETE_FAST", "DELETE_DEREF"):
                    nm = name(arg) if op in ("DELETE_NAME", "DELETE_GLOBAL") else local(arg)
                    self.emit(f"del {nm}", ind)
                elif op == "DELETE_ATTR":
                    self.emit(f"del {pop().text}.{name(arg)}", ind)
                elif op == "DELETE_SUBSCR":
                    key, obj = pop(), pop()
                    self.emit(f"del {obj.text}[{key.text}]", ind)
                elif op == "IMPORT_NAME":
                    fromlist, _level = pop(), pop()
                    mod = name(arg)
                    stack.append(V(mod, bool(fromlist.py), "import", mod))
                elif op == "IMPORT_FROM":
                    top = stack[-1] if stack and stack[-1].kind == "import" else None
                    mod = top.extra if top else "?"
                    if top is not None and not top.py and mod.rsplit(".", 1)[-1] == name(arg):
                        stack.append(V(mod, False, "import", mod))        # import a.b as c
                    else:
                        stack.append(V(name(arg), kind="importfrom", extra=(mod, name(arg))))
                elif op == "IMPORT_STAR" or (op == "CALL_INTRINSIC_1"
                                             and _intrinsic(self.tab, arg) == "INTRINSIC_IMPORT_STAR"):
                    m = pop()
                    self.emit(f"from {m.extra or m.text} import *", ind)
                    if op == "CALL_INTRINSIC_1":
                        stack.append(V("None", None, "const"))
                elif op == "CALL_INTRINSIC_1":
                    x = pop()
                    what = _intrinsic(self.tab, arg)
                    stack.append(V(f"[*{x.text}]" if what == "INTRINSIC_LIST_TO_TUPLE" else x.text,
                                   x.py, x.kind, x.items if what == "INTRINSIC_LIST_TO_TUPLE" else x.extra) if what in ("INTRINSIC_LIST_TO_TUPLE", "INTRINSIC_UNARY_POSITIVE")
                                 else x)
                elif op == "KW_NAMES":
                    c = co.consts[arg] if 0 <= arg < len(co.consts) else ()
                    kwnames = tuple(c) if isinstance(c, tuple) else ()
                elif v < (3, 6) and op.startswith("CALL_FUNCTION"):
                    # ≤ 3.5: arg = positional count | keyword-pair count << 8; *args / **kw on top
                    dstar = pop() if op.endswith("KW") else None
                    star = pop() if "VAR" in op else None
                    pairs = popn(2 * ((arg >> 8) & 0xFF))
                    pos = popn(arg & 0xFF)
                    kws = [(str(pairs[k].py) if isinstance(pairs[k].py, str) else pairs[k].text, pairs[k + 1])
                           for k in range(0, len(pairs), 2)]
                    if star is None and dstar is None:
                        stack.extend(pos + [x for _, x in kws])
                        call(popn(len(pos) + len(kws)), tuple(k for k, _ in kws))
                    else:
                        f = pop()
                        parts = [a.text for a in pos] + [f"{k}={x.text}" for k, x in kws]
                        parts += ([f"*{star.text}"] if star else []) + ([f"**{dstar.text}"] if dstar else [])
                        stack.append(V(f"{f.text}({', '.join(parts)})", kind="call"))
                elif op in ("CALL", "CALL_FUNCTION", "CALL_METHOD"):
                    call(popn(arg), kwnames)
                    kwnames = ()
                elif op in ("CALL_FUNCTION_KW", "CALL_KW"):
                    kn = pop()
                    names_ = tuple(kn.py) if isinstance(kn.py, tuple) else ()
                    call(popn(arg), names_)
                elif op == "CALL_FUNCTION_EX":
                    kw = pop() if arg & 1 or v >= (3, 14) else None      # 3.14: always there, NULL without **kw
                    if kw is not None and kw.kind == "null":
                        kw = None
                    a = pop()
                    f = pop()
                    if f.kind == "null":
                        f = pop()
                    elif stack and stack[-1].kind == "null":
                        pop()
                    parts = a.extra if isinstance(a.extra, list) else [f"*{a.text}"]
                    for x in ([] if kw is None else kw.items if kw.items is not None else [f"**{kw.text}"]):
                        km = re.match(r"'([A-Za-z_]\w*)': ", x)
                        parts = [*parts, f"{km.group(1)}={x[km.end():]}" if km else x]
                    stack.append(V(f"{f.text}({', '.join(parts)})", kind="call"))
                elif v < (3, 6) and op in ("MAKE_FUNCTION", "MAKE_CLOSURE"):
                    # ≤ 3.5: [defaults, kw pairs, annotations, closure,] code[, qualname 3.3+]
                    code = pop()
                    if code.kind != "code":
                        code = pop()
                    if op == "MAKE_CLOSURE":
                        pop()
                    nann = (arg >> 16) & 0x7FFF if v >= (3, 0) else 0
                    popn(nann)
                    popn(2 * ((arg >> 8) & 0xFF) if v >= (3, 0) else 0)
                    defs = popn(arg & 0xFF if v >= (3, 0) else arg)
                    dv = V("()", tuple(d.py for d in defs), "const") if defs and all(
                        d.kind == "const" for d in defs) else None
                    stack.append(V(f"<function {getattr(code.py, 'name', '?')}>", kind="func",
                                   extra={"code": code.py, "defaults": dv}))
                elif op == "BUILD_CLASS":                       # 2.x
                    body, bases, cname = pop(), pop(), pop()
                    nm = cname.py if isinstance(cname.py, str) else cname.text
                    b = bases.text[1:-1].rstrip(",") if bases.text.startswith("(") else bases.text
                    stack.append(V(f"<class {nm}>", kind="class",
                                   extra=(nm, body.extra if body.kind == "classbody" else None, b)))
                elif op == "STORE_LOCALS":                      # 3.0–3.3 class body prologue (__locals__)
                    pop()
                elif op == "PRINT_ITEM":                        # 2.x print statement
                    print_items.append(pop().text)
                elif op == "PRINT_ITEM_TO":
                    to = pop()
                    print_items.append(pop().text)
                    print_to[0] = to.text
                    stack.append(to)
                elif op in ("PRINT_NEWLINE", "PRINT_NEWLINE_TO"):
                    if op == "PRINT_NEWLINE_TO":
                        print_to[0] = pop().text
                    self.emit("print " + (f">>{print_to[0]}, " if print_to[0] else "") + ", ".join(print_items), ind)
                    print_items.clear()
                    print_to[0] = ""
                elif op == "EXEC_STMT":                         # 2.x exec code in g, l
                    loc, glb, code_ = pop(), pop(), pop()
                    where = [x.text for x in (glb, loc) if not (x.kind == "const" and x.py is None)]
                    self.emit(f"exec {code_.text}" + (" in " + ", ".join(dict.fromkeys(where)) if where else ""), ind)
                elif op.startswith(("SLICE+", "STORE_SLICE+", "DELETE_SLICE+")):
                    k = int(op[-1])
                    hi = pop().text if k & 2 else ""
                    lo = pop().text if k & 1 else ""
                    obj = pop()
                    if op.startswith("SLICE"):
                        stack.append(V(f"{obj.text}[{lo}:{hi}]"))
                    elif op.startswith("STORE"):
                        self.emit(f"{obj.text}[{lo}:{hi}] = {pop().text}", ind)
                    else:
                        self.emit(f"del {obj.text}[{lo}:{hi}]", ind)
                elif op == "STORE_MAP":                         # ≤ 3.4: {k: v} built one pair at a time
                    key, val = pop(), pop()
                    if stack and stack[-1].items is not None:
                        stack[-1].items.append(f"{key.text}: {val.text}")
                elif op == "UNARY_CONVERT":
                    stack.append(V(f"repr({pop().text})"))
                elif op == "DUP_TOPX":
                    stack.extend(stack[-arg:] if 0 < arg <= len(stack) else [])
                elif op == "STORE_ANNOTATION":
                    pop()
                elif op == "MAKE_FUNCTION":
                    code = pop()
                    if v < (3, 11) and code.kind != "code":     # qualname on top (≤ 3.10)
                        code = pop()
                    fn = {"code": code.py, "defaults": None, "kwdefaults": None}
                    if v < (3, 13):
                        if arg & 0x08:
                            pop()
                        if arg & 0x04:
                            pop()
                        if arg & 0x02:
                            fn["kwdefaults"] = pop()
                        if arg & 0x01:
                            fn["defaults"] = pop()
                    if getattr(code.py, "name", "") == "<lambda>":
                        stack.append(V(self.lambda_text(fn), extra=fn))
                    else:
                        stack.append(V(f"<function {getattr(code.py, 'name', '?')}>", kind="func", extra=fn))
                elif op == "SET_FUNCTION_ATTRIBUTE":
                    f = pop()
                    val = pop()
                    if isinstance(f.extra, dict) and arg in (1, 2):
                        f.extra["defaults" if arg == 1 else "kwdefaults"] = val
                        if f.kind != "func":
                            f = V(self.lambda_text(f.extra), extra=f.extra)
                    stack.append(f)
                elif op == "BINARY_OP":
                    b, a = pop(), pop()
                    sym = (self.tab.get("nb_ops") or [])[arg] if arg < len(self.tab.get("nb_ops") or []) else "?"
                    if sym == "[]":
                        stack.append(V(f"{a.text}[{b.text}]"))
                    else:
                        stack.append(V(f"({a.text} {sym.rstrip('=') if sym.endswith('=') and sym not in ('==',) else sym} {b.text})"))
                elif op.startswith(("BINARY_", "INPLACE_")) and op.split("_", 1)[1] in _BIN:
                    b, a = pop(), pop()
                    stack.append(V(f"({a.text} {_BIN[op.split('_', 1)[1]]} {b.text})"))
                elif op == "BINARY_SUBSCR":
                    b, a = pop(), pop()
                    stack.append(V(f"{a.text}[{b.text}]"))
                elif op == "BINARY_SLICE":
                    e, s, a = pop(), pop(), pop()
                    stack.append(V(f"{a.text}[{_sl(s)}:{_sl(e)}]"))
                elif op == "STORE_SLICE":
                    e, s, a, val = pop(), pop(), pop(), pop()
                    self.emit(f"{a.text}[{_sl(s)}:{_sl(e)}] = {val.text}", ind)
                elif op == "BUILD_SLICE":
                    parts = popn(arg)
                    stack.append(V(":".join(_sl(p) for p in parts)))
                elif op == "UNARY_NOT":
                    stack.append(V(f"(not {pop().text})"))
                elif op == "UNARY_NEGATIVE":
                    stack.append(V(f"(-{pop().text})"))
                elif op == "UNARY_INVERT":
                    stack.append(V(f"(~{pop().text})"))
                elif op == "UNARY_POSITIVE":
                    stack.append(V(f"(+{pop().text})"))
                elif op == "COMPARE_OP":
                    b, a = pop(), pop()
                    k = arg >> 5 if v >= (3, 13) else arg >> 4 if v >= (3, 12) else arg
                    sym = self.tab["cmp_op"][k] if 0 <= k < len(self.tab["cmp_op"]) else "?"
                    if sym == "exception match":
                        self.emit(f"except {b.text}:", ind)
                        stack.append(V("?"))
                    else:
                        stack.append(V(f"({a.text} {sym} {b.text})"))
                elif op in ("CHECK_EXC_MATCH", "CHECK_EG_MATCH", "JUMP_IF_NOT_EXC_MATCH"):
                    self.emit(f"except{'*' if op == 'CHECK_EG_MATCH' else ''} {pop().text}:", ind)
                    if op == "JUMP_IF_NOT_EXC_MATCH":
                        pop()
                    else:
                        stack.append(V("?"))
                elif op == "IS_OP":
                    b, a = pop(), pop()
                    same = v >= (3, 14) and a.text == b.text and a.text in ("any", "all", "tuple", "list", "set")
                    stack.append(V(f"({a.text} {'is not' if arg else 'is'} {b.text})"))
                elif op == "CONTAINS_OP":
                    b, a = pop(), pop()
                    stack.append(V(f"({a.text} {'not in' if arg else 'in'} {b.text})"))
                elif op in ("BUILD_TUPLE", "BUILD_LIST", "BUILD_SET"):
                    items = popn(arg)
                    t = ", ".join(i.text for i in items)
                    if op == "BUILD_TUPLE":
                        fixed = all(i.kind == "const" for i in items)
                        stack.append(V(f"({t}{',' if len(items) == 1 else ''})",
                                       tuple(i.py for i in items) if fixed else None, "const" if fixed else "expr",
                                       extra=[i.text for i in items]))
                    else:
                        stack.append(V("[]" if op == "BUILD_LIST" else "{}", kind=op, items=[i.text for i in items]))
                elif op in ("LIST_EXTEND", "SET_UPDATE", "LIST_APPEND", "SET_ADD", "DICT_UPDATE", "DICT_MERGE",
                            "MAP_ADD"):
                    item = pop()
                    if op == "MAP_ADD":                         # ≤ 3.7: the key on top; the value since then
                        key = pop()
                        item = V(f"{item.text}: {key.text}" if v < (3, 8) else f"{key.text}: {item.text}")
                    k = len(stack) - arg
                    if 0 <= k < len(stack) and stack[k].items is not None:
                        if op.endswith(("_APPEND", "_ADD")):
                            stack[k].items.append(item.text)
                        elif item.kind == "const" and isinstance(item.py, (tuple, list, frozenset, set)):
                            stack[k].items.extend(_lit(x) for x in item.py)
                        elif item.items is not None:
                            stack[k].items.extend(item.items)
                        else:
                            stack[k].items.append(("**" if op.startswith("DICT") else "*") + item.text)
                elif op == "LIST_TO_TUPLE":
                    x = pop()
                    stack.append(V(f"({x.text[1:-1]},)" if x.text.startswith("[") else f"tuple({x.text})", extra=x.items))
                elif op == "BUILD_MAP" and v < (3, 5):          # empty dict; STORE_MAP fills it
                    stack.append(V("{}", items=[]))
                elif op == "BUILD_MAP":
                    items = popn(2 * arg)
                    stack.append(V("{}", items=[f"{items[k].text}: {items[k + 1].text}" for k in range(0, len(items), 2)]))
                elif op == "BUILD_CONST_KEY_MAP":
                    keys = pop()
                    vals = popn(arg)
                    ks = list(keys.py) if isinstance(keys.py, tuple) else ["?"] * len(vals)
                    stack.append(V("{}", items=[f"{_lit(k)}: {x.text}" for k, x in zip(ks, vals)]))
                elif op == "FORMAT_VALUE":
                    spec = pop().text if arg & 4 else ""
                    x = pop()
                    conv = {1: "!s", 2: "!r", 3: "!a"}.get(arg & 3, "")
                    stack.append(V("{" + x.text + conv + (":" + spec.strip("'\"") if spec else "") + "}", kind="fpart"))
                elif op == "CONVERT_VALUE":
                    x = pop()
                    stack.append(V(x.text + {1: "!s", 2: "!r", 3: "!a"}.get(arg, ""), kind="fconv"))
                elif op == "FORMAT_SIMPLE":
                    stack.append(V("{" + pop().text + "}", kind="fpart"))
                elif op == "FORMAT_WITH_SPEC":
                    spec, x = pop(), pop()
                    stack.append(V("{" + x.text + ":" + str(spec.py if spec.py is not None else spec.text) + "}",
                                   kind="fpart"))
                elif op == "BUILD_STRING":
                    parts = popn(arg)
                    s = "".join(p.text if p.kind == "fpart" else str(p.py) if isinstance(p.py, str) else
                                "{" + p.text + "}" for p in parts)
                    stack.append(V("f" + repr(s)))
                elif op == "GET_ITER" or op == "GET_LEN":
                    x = pop()
                    stack.append(V(x.text if op == "GET_ITER" else f"len({x.text})", kind="iter"))
                    if op == "GET_LEN":
                        stack.insert(-1, x)
                elif op == "FOR_ITER":
                    src = stack[-1] if stack else V("?")
                    src.kind = "iter"
                    pending = ("for", src)
                    loops[jump_target(ins, ver) or 0] = len(stack)
                    stack.append(V("<item>"))
                elif op in ("END_FOR", "POP_ITER"):             # 3.12 / 3.14: the iterator goes with the loop
                    if (op == "POP_ITER" or v < (3, 13)) and stack and stack[-1].kind == "iter":
                        pop()
                elif op in ("GET_AWAITABLE", "GET_YIELD_FROM_ITER"):
                    x = pop()
                    stack.append(x if x.text[:1] in ("<", "?") else V(
                        ("await " if op == "GET_AWAITABLE" else "yield from ") + x.text, kind="call"))
                elif op == "YIELD_FROM":                        # ≤ 3.10: the value sent goes, the result stays
                    pop()
                elif op == "SEND":
                    sending = True
                elif op in ("JUMP_BACKWARD_NO_INTERRUPT", "END_SEND"):
                    if sending:
                        sending = False
                        pop()
                elif op == "GET_AITER":
                    stack.append(V(pop().text, kind="iter"))
                elif op == "GET_ANEXT":
                    pending = ("async for", stack[-1] if stack else V("?"))
                    stack.append(V("<item>"))
                elif op in ("BEFORE_WITH", "SETUP_WITH", "BEFORE_ASYNC_WITH"):
                    ctx = pop()
                    pending = ("async with" if "ASYNC" in op else "with", ctx)
                    stack.append(V("<with exit>", kind="null"))
                    stack.append(V("<with value>"))
                elif op == "POP_TOP":
                    x = pop()
                    if pending and pending[0].endswith("with") and x.text == "<with value>":
                        self.emit(f"{pending[0]} {pending[1].text}:", ind)
                        pending = None
                    elif x.kind == "call" or (x.kind == "expr" and x.text.startswith("(")):
                        self.emit(x.text, ind)
                elif op in ("RETURN_VALUE", "RETURN_CONST"):
                    x = const(arg) if op == "RETURN_CONST" else pop()
                    if not (x.py is None and x.kind == "const") and x.text not in ("locals()", "?"):
                        self.emit(f"return {x.text}", ind)
                    stack.clear()
                elif op == "YIELD_VALUE" and sending:
                    pass
                elif op == "YIELD_VALUE":
                    x = pop()
                    self.emit(f"yield {x.text}", ind)
                    stack.append(V("None"))
                elif op == "RAISE_VARARGS":
                    parts = popn(arg)
                    self.emit("raise" + (" " + parts[0].text if parts else "")
                              + (" from " + parts[1].text if len(parts) > 1 else ""), ind)
                elif "JUMP" in op and ("IF" in op):
                    cond = stack[-1] if op.startswith("JUMP_IF") and op.endswith("OR_POP") else pop()
                    if same:                                    # …and the call itself, whole, after it
                        same, skip_to = False, jump_target(ins, ver) or -1
                        continue
                    if 0 < len(stack) <= 200:
                        saved.setdefault(jump_target(ins, ver) or 0, list(stack))
                    neg = "FALSE" in op or ("NOT_NONE" not in op and "NONE" in op and False)
                    if "NOT_NONE" in op:
                        test = f"{cond.text} is None"
                    elif "NONE" in op:
                        test = f"{cond.text} is not None"
                    else:
                        test = cond.text if neg else f"not {cond.text}"
                    if cond.text != "?":
                        self.emit(f"if {test}:", ind)
                elif op in ("DUP_TOP", "COPY"):
                    k = 1 if op == "DUP_TOP" else arg
                    if 0 < k <= len(stack):
                        stack.append(stack[-k])
                elif op in ("ROT_TWO", "SWAP"):
                    k = 2 if op == "ROT_TWO" else arg
                    if 1 < k <= len(stack):
                        stack[-1], stack[-k] = stack[-k], stack[-1]
                elif op == "DUP_TOP_TWO":
                    stack.extend(stack[-2:])
                elif op in ("UNPACK_SEQUENCE", "UNPACK_EX"):
                    x = pop()
                    before, after = (arg & 0xFF, arg >> 8) if op == "UNPACK_EX" else (arg, -1)
                    n = before + 1 + after if op == "UNPACK_EX" else arg
                    grp = {"src": x, "n": min(n, 256), "names": [], "star": before if op == "UNPACK_EX" else -1}
                    stack.extend(V("<unpacked>", kind="unpack", extra=grp) for _ in range(grp["n"]))
                elif op in ("BUILD_TEMPLATE", "BUILD_INTERPOLATION"):   # 3.14 t-strings
                    parts = popn(2 if op == "BUILD_TEMPLATE" else 2 + (arg & 1))
                    stack.append(V(f"t{parts[0].text}" if op == "BUILD_TEMPLATE" else "{" + parts[0].text + "}",
                                   kind="expr" if op == "BUILD_TEMPLATE" else "fpart"))
                elif op == "LOAD_COMMON_CONSTANT":
                    common = ["AssertionError", "NotImplementedError", "tuple", "all", "any"]
                    stack.append(V(common[arg] if arg < len(common) else f"common_{arg}"))
                elif op in ("BUILD_TUPLE_UNPACK", "BUILD_TUPLE_UNPACK_WITH_CALL", "BUILD_LIST_UNPACK",
                            "BUILD_SET_UNPACK"):
                    items = popn(arg)
                    stack.append(V("(" + ", ".join("*" + i.text for i in items) + ",)"))
                elif op in ("BUILD_MAP_UNPACK", "BUILD_MAP_UNPACK_WITH_CALL"):
                    items = popn(arg)
                    stack.append(V("{" + ", ".join("**" + i.text for i in items) + "}"))
                elif op.startswith("MATCH_") or op in ("GET_LEN",):
                    stack.clear()
                elif op in ("ROT_THREE", "ROT_FOUR", "ROT_N"):
                    k = {"ROT_THREE": 3, "ROT_FOUR": 4}.get(op, arg)
                    if 1 < k <= len(stack):
                        stack[-k:] = [stack[-1]] + stack[-k:-1]
                elif op in _RESET:
                    for x in stack:                              # a call whose result was still to be used
                        if x.kind == "call":
                            self.emit(x.text, ind)
                    stack.clear()
                    pending = None
                else:
                    self.emit(f"# {op} {arg}", ind)
                    stack.clear()
            except IndexError:
                stack.clear()

    def signature(self, fn: dict[str, Any]) -> str:
        co = fn["code"]
        n = co.argcount + co.kwonly
        args = (co.localsplus if _vt(self.ver) >= (3, 11) else co.varnames)[:n + 2]
        star = args[n] if co.flags & 4 and n < len(args) else ""
        k2 = n + bool(co.flags & 4)
        dstar = args[k2] if co.flags & 8 and k2 < len(args) else ""
        defs, kwdefs = fn.get("defaults"), fn.get("kwdefaults")
        vals: list[str] = []
        if defs is not None:
            vals = [_lit(x) for x in defs.py] if isinstance(defs.py, tuple) else list(defs.extra or [])
        kwd = dict(x.partition(": ")[::2] for x in (kwdefs.items or [])) if kwdefs is not None else {}
        sig = []
        for k, a in enumerate(args[:co.argcount]):
            j = k - (co.argcount - len(vals))
            sig.append(f"{a}={vals[j]}" if 0 <= j < len(vals) else a)
        if star or co.kwonly:
            sig.append("*" + star)
        if co.kwonly:
            sig.extend(f"{a}={kwd[repr(a)]}" if repr(a) in kwd else a for a in args[co.argcount:n])
        if dstar:
            sig.append("**" + dstar)
        return ", ".join(sig)

    def body(self, co: Code) -> list[str]:
        """The statements of a lambda or a comprehension, apart."""
        sub: list[str] = []
        if self.depth < 20:
            _Sim(self.ver, sub, self.depth + 1, self.shown).run(co, 0)
        return [ln.strip() for ln in sub[:200]]

    def lambda_text(self, fn: dict[str, Any]) -> str:
        lines = self.body(fn["code"])
        text = lines[0].removeprefix("return ") if len(lines) == 1 else "; ".join(lines) or "None"
        sig = self.signature(fn)
        return f"(lambda{' ' + sig if sig else ''}: {text})"

    def comprehension(self, co: Any, src: str) -> str:
        """``<listcomp>`` & co. applied to ``src``, written the way they were."""
        if not isinstance(co, Code):
            return "?"
        lines = [re.sub(r"(?<![\w.)\]])\.0(?!\d)", lambda _m: src, ln) for ln in self.body(co)]
        item, loops, other = "", [], []
        for ln in lines:
            if ln.startswith("yield ") and not item:
                item = ln[6:]
            elif ln.startswith("return ") and ln[7:8] in "[{" and not item:
                item = ln[8:-1]
            elif re.match(r"(?:async )?for .*:$|if .*:$", ln):
                loops.append(ln[:-1])
            else:
                other.append(ln)
        op, cl = {"<listcomp>": "[]", "<setcomp>": "{}", "<dictcomp>": "{}"}.get(co.name, "()")
        return f"{op}{' '.join([item or '?', *loops, *other])}{cl}"

    def function(self, fn: dict[str, Any], target: str, ind: int) -> None:
        co = fn.get("code")
        if not isinstance(co, Code):
            self.emit(f"{target} = <function>", ind)
            return
        kind = "async def" if co.flags & 0x280 else "def"          # coroutine, async generator
        self.emit(f"{kind} {target}({self.signature(fn)}):", ind)
        if self.depth < 20:
            before = len(self.out)
            _Sim(self.ver, self.out, self.depth + 1, self.shown).run(co, ind + 1)
            if len(self.out) == before:
                self.emit("pass", ind + 1)


def _sl(v: V) -> str:
    return "" if v.py is None and v.kind == "const" else v.text


def _intrinsic(tab: dict[str, Any], arg: int) -> str:
    lst = tab.get("intrinsic1") or []
    return lst[arg] if 0 <= arg < len(lst) else ""


def pseudo_source(co: Code, ver: str) -> str:
    out: list[str] = [(f"# Reconstructed from CPython {ver} bytecode by DocuTraceX (pseudo-source: "
                       "statements in order, blocks flattened — not a decompilation)")]
    sim = _Sim(ver, out, 0)
    sim.run(co, 0, module=True)
    # whatever was not reached above (a class in an odd construction, a corrupted function) is still code
    seen: set[int] = set()
    todo = [co]
    while todo:
        c = todo.pop()
        if id(c) in seen or len(seen) > 20_000:
            continue
        seen.add(id(c))
        if id(c) not in sim.shown and c.name != "__annotate__":
            sim.emit(f"# (not placed above) {c.qualname or c.name}", 0)
            sim.function({"code": c}, re.sub(r"\W", "_", c.name), 0)
        todo += [k for k in reversed(c.consts) if isinstance(k, Code)]
    return "\n".join(out)


def strings(co: Code, limit: int = 5000) -> list[str]:
    """Every string / bytes constant, recursively."""
    out: list[str] = []
    seen: set[int] = set()

    def walk(c: Code) -> None:
        if id(c) in seen or len(out) >= limit:
            return
        seen.add(id(c))
        for k in c.consts:
            if isinstance(k, str) and k.strip():
                out.append(k)
            elif isinstance(k, bytes) and k.strip():
                out.append(k.decode("latin-1"))
            elif isinstance(k, Code):
                walk(k)
            elif isinstance(k, (tuple, frozenset)):
                out.extend(x for x in k if isinstance(x, str) and x.strip())

    walk(co)
    return out


def decompile(blob: bytes) -> dict[str, Any]:
    """``{version, source, strings, error}`` for a ``.pyc`` image."""
    try:
        co, ver = load_pyc(blob)
    except Exception as exc:  # noqa: BLE001  (hostile input must never break the analysis)
        return {"version": pyc_version(blob), "source": "", "strings": [], "error": str(exc)[:200]}
    try:
        src = pseudo_source(co, ver)
    except Exception as exc:  # noqa: BLE001
        src, err = "", str(exc)[:200]
    else:
        err = ""
    return {"version": ver, "source": src, "strings": strings(co), "error": err}
