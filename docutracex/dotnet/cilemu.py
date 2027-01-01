"""A small CIL emulator for ConfuserEx's constants (and the assembly it embeds), as de4dot does.

ConfuserEx builds that mutate the constants protection — control flow flattened into a
``switch`` on a state number, the key derivation inlined into ``<Module>.cctor``, the ids
passed through ``br.s`` — defeat the pattern reader in ``confuser.py``. This module does
not read patterns: it **interprets the CIL** of the module initializer and of the getters
(``Get<T>(uint id)``) on a model of the runtime, so whatever arithmetic the protection uses,
the strings come out as the program would see them.

What is modelled: the evaluation stack, locals and arguments, integer / long arithmetic and
conversions, branches and ``switch``, arrays (``newarr`` / ``ldelem`` / ``stelem`` /
``ldelema`` / ``ldind`` / ``stind``), static fields, ``RuntimeHelpers.InitializeArray``
from the FieldRVA data, ``Buffer.BlockCopy``, ``Array.Copy`` / ``Reverse``,
``BitConverter``, ``Encoding.GetString``, ``String.Intern``, ``MemoryStream`` and calls into
the assembly's own methods. A method that decompresses LZMA (ConfuserEx's own decoder) is
answered with Python's ``lzma`` when its argument is an LZMA stream. ``Assembly.Load`` of a
byte array records the assembly (ConfuserEx's embedded resources / compressor payload).

Everything else of the platform — reflection, ``AppDomain``, ``Environment``, P/Invoke —
answers *unknown* (null / 0 for a branch): nothing touches the machine. ``Environment.FailFast``
stops. Budgets on steps, time, call depth and array sizes bound every run.
"""

from __future__ import annotations

import lzma
import re
import struct
import time
from typing import Any

MAX_STEPS = 30_000_000
MAX_SECONDS = 45.0
MAX_STRINGS_SECONDS = 180.0     # the strings of one assembly, all its decoders together
MAX_DEPTH = 48
MAX_ARRAY = 32 * 1024 * 1024
MAX_GETTER_STEPS = 300_000
MAX_INIT_STEPS = 3_000_000      # a class initializer (it may decode a resource table the first time)
MAX_SITES = 3000
MAX_ENDLESS = 4


class EmuError(Exception):
    pass


class _Stop(Exception):
    pass


class _Opaque:
    __slots__ = ()

    def __repr__(self) -> str:
        return "<unknown>"


OPQ = _Opaque()


class I8(int):
    """A 64-bit value on the stack (int32 values are plain ints)."""


class Arr:
    __slots__ = ("data", "kind", "t")

    def __init__(self, kind: str, n: int, t: str = "") -> None:
        self.t = t or {"u1": "System.Byte", "u2": "System.Char", "i4": "System.Int32", "u4": "System.UInt32", "i8": "System.Int64",
                       "u8": "System.UInt64", "i1": "System.SByte", "i2": "System.Int16", "r8": "System.Double",
                       "r4": "System.Single"}.get(kind, "System.Object")
        if n < 0 or n > MAX_ARRAY:
            raise EmuError(f"array of {n}")
        self.kind = kind
        self.data: Any = bytearray(n) if kind in ("u1", "i1") else [None if kind == "ref" else 0] * n


class Ref:
    __slots__ = ("box", "key")

    def __init__(self, box: Any, key: Any) -> None:
        self.box, self.key = box, key

    def get(self) -> Any:
        if isinstance(self.box, Arr):
            return _elem_get(self.box, self.key, self.box.kind)
        return self.box.get(self.key) if isinstance(self.box, dict) else self.box[self.key]

    def set(self, v: Any) -> None:
        if isinstance(self.box, Arr):
            _elem_set(self.box, self.key, v)
        else:
            self.box[self.key] = v


class Ptr:
    """An address inside an array (``fixed (byte* p = data)``): it moves in bytes and is read with any width."""
    __slots__ = ("arr", "off")

    def __init__(self, arr: Arr, off: int) -> None:
        self.arr, self.off = arr, off

    def read(self, kind: str) -> Any:
        n = _SIZE.get(kind, 8)
        raw = bytes(self.arr.data[self.off:self.off + n]) if self.arr.kind == "u1" else arr_bytes(self.arr)[self.off:self.off + n]
        if len(raw) < n or self.off < 0:
            raise EmuError("pointer out of the array")
        if kind in ("r4", "r8"):
            return struct.unpack("<f" if n == 4 else "<d", raw)[0]
        v = int.from_bytes(raw, "little", signed=kind[0] == "i")
        return _i8(v) if n == 8 else _i4(v)

    def write(self, v: Any, n: int) -> None:
        v = _num(v)
        if self.off < 0 or not isinstance(v, int):
            raise EmuError("pointer out of the array")
        raw = (v & (1 << 8 * n) - 1).to_bytes(n, "little")
        if self.arr.kind == "u1":
            if self.off + n > len(self.arr.data):
                raise EmuError("pointer out of the array")
            self.arr.data[self.off:self.off + n] = raw
        else:
            arr_set_bytes(self.arr, self.off, raw)


def _pointer(v: Any) -> Any:
    """An address of an element, when it is used as a number."""
    if isinstance(v, Ref) and isinstance(v.box, Arr) and isinstance(v.key, int):
        return Ptr(v.box, v.key * _SIZE.get(v.box.kind, 8))
    return v


class Obj:
    __slots__ = ("st", "type")

    def __init__(self, type_: str, **st: Any) -> None:
        self.type, self.st = type_, st


class _Boxed(int):
    """A boxed number: the same value, with the type it was boxed as (what ``isinst`` asks for)."""
    t = ""


class _Boxed8(I8):
    t = ""


_WIDE = ("System.Int64", "System.UInt64")
_NUMBERS = {"System.Byte", "System.SByte", "System.UInt16", "System.Int16", "System.Char", "System.UInt32", "System.Int32",
            "System.UInt64", "System.Int64", "System.Boolean", "System.IntPtr", "System.UIntPtr", "System.Single", "System.Double"}
# element types of a field signature that fit in a union (explicit layout): (size, signed, real)
_SIG_NUM = {0x02: (1, False), 0x03: (2, False), 0x04: (1, True), 0x05: (1, False), 0x06: (2, True), 0x07: (2, False),
            0x08: (4, True), 0x09: (4, False), 0x0A: (8, True), 0x0B: (8, False), 0x0C: (4, None), 0x0D: (8, None),
            0x18: (8, True), 0x19: (8, False)}

_SIG_NAMES = {0x01: "System.Void", 0x02: "System.Boolean", 0x03: "System.Char", 0x04: "System.SByte", 0x05: "System.Byte",
              0x06: "System.Int16", 0x07: "System.UInt16", 0x08: "System.Int32", 0x09: "System.UInt32", 0x0A: "System.Int64",
              0x0B: "System.UInt64", 0x0C: "System.Single", 0x0D: "System.Double", 0x0E: "System.String",
              0x18: "System.IntPtr", 0x19: "System.UIntPtr", 0x1C: "System.Object"}
_SIZE = {"u1": 1, "i1": 1, "u2": 2, "i2": 2, "u4": 4, "i4": 4, "u8": 8, "i8": 8, "r4": 4, "r8": 8}
_ELEM = {"System.Byte": "u1", "System.SByte": "i1", "System.UInt16": "u2", "System.Int16": "i2", "System.Char": "u2",
         "System.UInt32": "u4", "System.Int32": "i4", "System.UInt64": "u8", "System.Int64": "i8",
         "System.Boolean": "u1", "System.IntPtr": "i4", "System.UIntPtr": "u4"}
_LD = {"ldelem.u1": "u1", "ldelem.i1": "i1", "ldelem.u2": "u2", "ldelem.i2": "i2", "ldelem.u4": "u4",
       "ldelem.i4": "i4", "ldelem.i8": "i8", "ldelem.i": "i4", "ldelem.ref": "ref", "ldelem.r4": "r4",
       "ldelem.r8": "r8"}
_ST = {"stelem.i1": "i1", "stelem.i2": "i2", "stelem.i4": "i4", "stelem.i8": "i8", "stelem.i": "i4",
       "stelem.ref": "ref", "stelem.r4": "r4", "stelem.r8": "r8"}
_IND = {"ldind.u1": "u1", "ldind.i1": "i1", "ldind.u2": "u2", "ldind.i2": "i2", "ldind.u4": "u4", "ldind.i4": "i4",
        "ldind.i8": "i8", "ldind.i": "i4", "ldind.ref": "ref", "ldind.r4": "r4", "ldind.r8": "r8"}


def _i4(x: int) -> int:
    return ((int(x) + 0x80000000) & 0xFFFFFFFF) - 0x80000000


def _i8(x: int) -> I8:
    return I8(((int(x) + (1 << 63)) & 0xFFFFFFFFFFFFFFFF) - (1 << 63))


def _num(v: Any) -> Any:
    if v is None:
        return 0
    if isinstance(v, bool):
        return int(v)
    return v


def _load_as(v: Any, kind: str) -> Any:
    """A stored element / indirect value as it lands on the stack."""
    if kind == "ref" or v is None or v is OPQ or not isinstance(v, (int, float)):
        return v
    if kind == "u1":
        return v & 0xFF
    if kind == "i1":
        return ((v & 0xFF) ^ 0x80) - 0x80
    if kind == "u2":
        return v & 0xFFFF
    if kind == "i2":
        return ((v & 0xFFFF) ^ 0x8000) - 0x8000
    if kind in ("u4", "i4"):
        return _i4(v)
    if kind in ("u8", "i8"):
        return _i8(v)
    return float(v)


def _elem_get(a: Arr, i: Any, kind: str) -> Any:
    i = _num(i)
    if not isinstance(i, int):
        raise EmuError("index")
    v = a.data[i]
    return _load_as(v, kind if kind != "ref" else a.kind if a.kind != "ref" else "ref")


def _elem_set(a: Arr, i: Any, v: Any) -> None:
    i = _num(i)
    if not isinstance(i, int):
        raise EmuError("index")
    if a.kind in ("u1", "i1"):
        a.data[i] = (_num(v) if isinstance(_num(v), int) else 0) & 0xFF
    elif a.kind == "ref":
        a.data[i] = v
    elif a.kind in ("r4", "r8"):
        a.data[i] = float(_num(v)) if v is not OPQ else 0.0
    else:
        bits = _SIZE.get(a.kind, 4) * 8
        a.data[i] = (_num(v) & ((1 << bits) - 1)) if isinstance(_num(v), int) else 0


def arr_bytes(a: Arr) -> bytes:
    if a.kind in ("u1", "i1"):
        return bytes(a.data)
    if a.kind == "ref":
        raise EmuError("bytes of a reference array")
    n = _SIZE.get(a.kind, 4)
    if a.kind in ("r4", "r8"):
        return b"".join(struct.pack("<f" if n == 4 else "<d", x) for x in a.data)
    return b"".join(int(x).to_bytes(n, "little") for x in a.data)


def arr_set_bytes(a: Arr, off: int, b: bytes) -> None:
    if a.kind in ("u1", "i1"):
        a.data[off:off + len(b)] = b
        return
    whole = bytearray(arr_bytes(a))
    whole[off:off + len(b)] = b
    n = _SIZE.get(a.kind, 4)
    for i in range(len(a.data)):
        a.data[i] = int.from_bytes(whole[i * n:i * n + n], "little")


def _truthy(v: Any) -> bool:
    if v is OPQ or v is None:
        return False
    if type(v) in (_Boxed, _Boxed8):                     # a boxed zero is an object
        return True
    if isinstance(v, (int, float)):
        return v != 0
    return True


def _cmp(op: str, a: Any, b: Any) -> bool:
    if type(a) is int and type(b) is int:
        if op[-3:] == "_un":
            a, b, op = a & 0xFFFFFFFF, b & 0xFFFFFFFF, op[:-3]
        return (a == b if op == "eq" else a < b if op == "lt" else a > b if op == "gt" else a != b if op == "ne"
                else a >= b if op == "ge" else a <= b)
    if (a is None or b is None) and (type(a) in (_Boxed, _Boxed8) or type(b) in (_Boxed, _Boxed8)):
        return op in ("ne", "gt_un")
    a, b = _num(a), _num(b)
    if a is OPQ or b is OPQ:
        return False
    if op in ("eq",):
        if isinstance(a, (int, float)) and isinstance(b, (int, float)):
            return a == b
        if isinstance(a, str) and isinstance(b, str):
            return a == b
        return a is b
    if op == "ne":
        return not _cmp("eq", a, b)
    if not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
        # reference compared with null: cgt.un obj, null → obj != null
        if op == "gt_un":
            return a is not None and b is None
        return False
    if op.endswith("_un") and isinstance(a, int) and isinstance(b, int):
        mask = 0xFFFFFFFFFFFFFFFF if isinstance(a, I8) or isinstance(b, I8) else 0xFFFFFFFF
        a, b = a & mask, b & mask
    o = op.replace("_un", "")
    return {"gt": a > b, "lt": a < b, "ge": a >= b, "le": a <= b}[o]


def _arith(op: str, a: Any, b: Any) -> Any:
    if type(a) is int and type(b) is int:                # two int32: nearly all of them
        if op == "xor":
            return a ^ b
        if op == "and":
            return a & b
        if op == "or":
            return a | b
        if op in ("add", "sub", "mul"):
            v = a + b if op == "add" else a - b if op == "sub" else a * b
            return v if -0x80000000 <= v <= 0x7FFFFFFF else _i4(v)
    if isinstance(a, (Ptr, Ref)) or isinstance(b, (Ptr, Ref)):
        a, b = _pointer(a), _pointer(b)
        if isinstance(a, Ptr) and isinstance(b, Ptr):
            return _i8(a.off - b.off) if op == "sub" and a.arr is b.arr else OPQ
        if isinstance(b, Ptr) and op == "add":
            a, b = b, a
        if isinstance(a, Ptr) and isinstance(b, int) and op in ("add", "sub"):
            return Ptr(a.arr, a.off + (b if op == "add" else -b))
        return OPQ
    a, b = _num(a), _num(b)
    if a is OPQ or b is OPQ or not isinstance(a, (int, float)) or not isinstance(b, (int, float)):
        return OPQ
    if isinstance(a, float) or isinstance(b, float):
        if op == "add":
            return a + b
        if op == "sub":
            return a - b
        if op == "mul":
            return a * b
        if op in ("div", "div.un"):
            return a / b if b else OPQ
        if op in ("rem", "rem.un"):
            return a % b if b else OPQ
        return OPQ
    wide = isinstance(a, I8) or isinstance(b, I8)
    bits = 64 if wide else 32
    mask = (1 << bits) - 1
    wrap = _i8 if wide else _i4
    if op == "add":
        return wrap(a + b)
    if op == "sub":
        return wrap(a - b)
    if op == "mul":
        return wrap(a * b)
    if op == "and":
        return wrap(a & b)
    if op == "or":
        return wrap(a | b)
    if op == "xor":
        return wrap(a ^ b)
    if op == "shl":
        return wrap(a << (b & (bits - 1)))
    if op == "shr":
        return wrap(a >> (b & (bits - 1)))
    if op == "shr.un":
        return wrap((a & mask) >> (b & (bits - 1)))
    if op in ("div", "rem"):
        if b == 0:
            raise EmuError("division by zero")
        q = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)
        return wrap(q if op == "div" else a - q * b)
    if op in ("div.un", "rem.un"):
        ua, ub = a & mask, b & mask
        if ub == 0:
            raise EmuError("division by zero")
        return wrap(ua // ub if op == "div.un" else ua % ub)
    return OPQ


def _conv(op: str, v: Any) -> Any:
    if type(v) is int:
        if op == "conv.u1":
            return v & 0xFF
        if op in ("conv.i4", "conv.u4"):
            return _i4(v)
    if isinstance(v, (Ref, Ptr)):
        return _pointer(v)
    v = _num(v)
    if v is OPQ or not isinstance(v, (int, float)):
        return v if op in ("conv.i", "conv.u") else OPQ
    k = op.replace("conv.ovf.", "conv.").replace(".un", "")
    if isinstance(v, float) and k not in ("conv.r4", "conv.r8", "conv.r"):
        v = int(v)
    if k == "conv.i1":
        return ((v & 0xFF) ^ 0x80) - 0x80
    if k == "conv.u1":
        return v & 0xFF
    if k == "conv.i2":
        return ((v & 0xFFFF) ^ 0x8000) - 0x8000
    if k == "conv.u2":
        return v & 0xFFFF
    if k in ("conv.i4", "conv.u4", "conv.i", "conv.u"):
        return _i4(v)
    if k == "conv.i8":
        return _i8(v)
    if k == "conv.u8":
        return _i8(v if isinstance(v, I8) else v & 0xFFFFFFFF) if v >= 0 or isinstance(v, I8) else _i8(v & 0xFFFFFFFF)
    if k in ("conv.r4", "conv.r8", "conv.r"):
        return float(v if not op.endswith(".un") else (v & 0xFFFFFFFFFFFFFFFF if isinstance(v, I8) else v & 0xFFFFFFFF))
    return OPQ


def _cint(b: bytes, i: int) -> tuple[int, int]:
    """ECMA-335 compressed unsigned integer."""
    x = b[i]
    if not x & 0x80:
        return x, i + 1
    if not x & 0x40:
        return ((x & 0x3F) << 8) | b[i + 1], i + 2
    return ((x & 0x1F) << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3], i + 4


def sig_shape(sig: bytes) -> tuple[bool, int, bool]:
    """(has this, number of parameters, returns void) of a method signature blob."""
    if not sig:
        return False, 0, True
    flags = sig[0]
    i = 1
    if flags & 0x10:
        _, i = _cint(sig, i)
    n, i = _cint(sig, i)
    ret = sig[i] if i < len(sig) else 0x01
    return bool(flags & 0x20) and not flags & 0x40, n, ret == 0x01


_ROW = re.compile(r"#\d+$")                   # the row a repeated type name carries


class Emu:
    def __init__(self, pe: Any) -> None:
        from .cil import _name, _owners, _reader_class, static_fields
        self.pe = pe
        self._pre: dict[int, list[tuple[int, Any]]] = {}
        self.big_reads = 0                  # resources / streams of ≥ MIN_PACKED_ARRAY bytes read so far
        self.watch_pe = False               # look for a PE in the arguments and results of the own code
        self.pe_blobs: list[tuple[bytes, str]] = []
        self._targets: dict[tuple[int, int], tuple[str, Any]] = {}
        self.max_seconds = MAX_SECONDS
        self.endless: dict[int, int] = {}        # method -> times it used up the steps of the call (confuser_strings)
        self.t = pe.net.mdtables
        self.us = pe.net.user_strings
        self._one_name_each()
        self.owners = _owners(self.t)
        self.fields = static_fields(pe)
        self._reader = _reader_class(pe)
        self._name = _name
        self.statics: dict[Any, Any] = {}
        self.bodies: dict[int, Any] = {}
        self.def_rid = {id(m): i for i, m in enumerate(self.t.MethodDef or [], 1)}
        self.mref_rid = {id(m): i for i, m in enumerate(getattr(self.t, "MemberRef", None) or [], 1)}
        self.steps = 0
        self.t0 = time.monotonic()
        self.limit = MAX_STEPS
        self.init_steps = 0                 # a larger budget for class initializers
        self.assemblies: list[bytes] = []
        self.lzma_calls = 0
        self.unknown_calls: dict[str, int] = {}
        self.last_off = 0
        self.this_assembly = Obj("Assembly", name="(this module)")
        self.capture: list[tuple[int, int, Any, str]] | None = None
        self.frames: list[int] = []
        self._made: dict[int, Any] = {}              # what the code it builds at run time names
        self._callee: Any = None                     # the platform method being called (its signature tells overloads)
        self.built: dict[int, bytes] = {}            # that code, by method
        self.resolvers: list[Obj] = []               # its handlers of a resource / an assembly that is not found
        self.skip: set[int] = set()         # methods taken as done (a start-up routine that patches the process)
        self.streams: list[bytes] | None = None      # the arrays opened as a stream, when someone wants them

    def _one_name_each(self) -> None:
        """Types are known here by their name, and nested ones share it (``Enumerator``, or what an obfuscator leaves of
        them): the repeated ones get their row, ``name#51``."""
        seen: set[str] = set()
        for i, td in enumerate(self.t.TypeDef or [], 1):
            nm = f"{td.TypeNamespace}.{td.TypeName}"
            if nm in seen:
                td.TypeName = f"{td.TypeName}#{i}"
            seen.add(nm)

    # -- the assembly's own types: what a virtual machine written in it relies on ------------------
    def _model(self) -> None:
        """Parents, value types, unions (explicit layout) and virtual methods, by type name."""
        self._parent: dict[str, str] = {}
        self._values: set[str] = set()
        self._methods: dict[str, dict[tuple[str, bytes], int]] = {}
        self._short: dict[str, dict[tuple[str, int], int]] = {}
        self._field_owner: dict[int, str] = {}
        self._union: dict[int, tuple[int, int, Any]] = {}       # field → (offset, size, signed / None for a real)
        self._virtual: dict[int, tuple[str, bytes]] = {}
        frid = {id(f): i for i, f in enumerate(self.t.Field or [], 1)}
        layout = {}
        for r in getattr(self.t, "FieldLayout", None) or []:
            try:
                layout[id(r.Field.row)] = int(r.Offset)
            except AttributeError:
                continue
        for td in self.t.TypeDef or []:
            nm = f"{td.TypeNamespace}.{td.TypeName}".strip(".")
            up = getattr(td.Extends, "row", None) if td.Extends else None
            if up is not None and hasattr(up, "TypeName"):
                self._parent[nm] = f"{up.TypeNamespace}.{up.TypeName}".strip(".")
            if self._parent.get(nm) == "System.ValueType":
                self._values.add(nm)
            own, short = self._methods.setdefault(nm, {}), self._short.setdefault(nm, {})
            for mr in td.MethodList or []:
                rid = self.def_rid.get(id(mr.row))
                if rid and not mr.row.Flags.mdStatic:
                    sig = bytes(mr.row.Signature.value or b"")
                    key = (str(mr.row.Name), sig)
                    own[key] = rid
                    short[(str(mr.row.Name), sig_shape(sig)[1])] = rid
                    if mr.row.Flags.mdVirtual:
                        self._virtual[rid] = key
            for fr in td.FieldList or []:
                rid = frid.get(id(fr.row))
                if not rid:
                    continue
                self._field_owner[rid] = nm
                sig = bytes(fr.row.Signature.value or b"")
                if id(fr.row) in layout and len(sig) == 2 and sig[1] in _SIG_NUM:
                    self._union[rid] = (layout[id(fr.row)], *_SIG_NUM[sig[1]])

        self._impl: dict[tuple[str, Any], int] = {}              # explicit interface methods (names mean nothing)
        for r in getattr(self.t, "MethodImpl", None) or []:
            try:
                nm = f"{r.Class.row.TypeNamespace}.{r.Class.row.TypeName}".strip(".")
                body = self.def_rid.get(id(r.MethodBody.row))
                decl = r.MethodDeclaration.row
                d = self.def_rid.get(id(decl))
                if not d:
                    kind, tgt = self.method_target(type("T", (), {"table": 0x0A, "rid": self.mref_rid[id(decl)]})())
                    d = tgt if kind == "def" else tgt[0]                    # a generic interface of its own, or the platform's
                if body:
                    self._impl[(nm, d)] = body
            except (AttributeError, KeyError, TypeError, IndexError):
                continue

    def _known(self) -> None:
        if not hasattr(self, "_parent"):
            try:
                self._model()
            except Exception:  # noqa: BLE001  (damaged metadata: no hierarchy, as before)
                self._parent, self._values, self._methods, self._short = {}, set(), {}, {}
                self._field_owner, self._union, self._virtual, self._impl = {}, {}, {}, {}

    # -- types as reflection names them -----------------------------------------------------------
    def _coded_type(self, coded: int) -> str:
        tag, r = coded & 3, coded >> 2
        try:
            if tag == 2:
                sig = bytes(self.t.TypeSpec[r - 1].Signature.value or b"")
                return self.sig_type(sig, 0)[0]
            row = (self.t.TypeDef if tag == 0 else self.t.TypeRef)[r - 1]
            return f"{row.TypeNamespace}.{row.TypeName}".strip(".")
        except Exception:  # noqa: BLE001
            return "?"

    def sig_type(self, sig: bytes, i: int, depth: int = 0) -> tuple[str, int]:  # noqa: PLR0911
        """(type name, next offset) of the type at ``i`` of a signature: ``System.Byte[]``, ``System.Int32&``…"""
        if i >= len(sig) or depth > 12:
            return "?", i + 1
        e = sig[i]
        i += 1
        if e in _SIG_NAMES:
            return _SIG_NAMES[e], i
        if e in (0x0F, 0x10, 0x1D):
            nm, i = self.sig_type(sig, i, depth + 1)
            return nm + {0x0F: "*", 0x10: "&", 0x1D: "[]"}[e], i
        if e in (0x11, 0x12):
            coded, i = _cint(sig, i)
            return self._coded_type(coded), i
        if e in (0x13, 0x1E):
            n, i = _cint(sig, i)
            return f"!{n}", i
        if e == 0x15:                                    # List`1[…]: the open type is enough
            nm, i = self.sig_type(sig, i, depth + 1)
            n, i = _cint(sig, i)
            for _ in range(min(n, 16)):
                _x, i = self.sig_type(sig, i, depth + 1)
            return nm, i
        if e in (0x1F, 0x20):
            _c, i = _cint(sig, i)
            return self.sig_type(sig, i, depth + 1)
        if e == 0x45:
            return self.sig_type(sig, i, depth + 1)
        return "?", i

    def method_types(self, sig: bytes) -> tuple[str, list[str]]:
        """(return type, parameter types) of a method signature."""
        if not sig:
            return "?", []
        i = 1
        if sig[0] & 0x10:
            _g, i = _cint(sig, i)
        n, i = _cint(sig, i)
        ret, i = self.sig_type(sig, i)
        out = []
        for _ in range(min(n, 64)):
            nm, i = self.sig_type(sig, i)
            out.append(nm)
        return ret, out

    def target_types(self, target: Any) -> tuple[str, list[str], str]:
        """(return type, parameter types, declaring type) of what a MethodInfo points to."""
        kind, t = target or (None, None)
        try:
            if kind == "def":
                ret, ps = self.method_types(bytes(self.t.MethodDef[t - 1].Signature.value or b""))
                return ret, ps, self.owners.get(t, "?").split("::")[0]
            rid = getattr(self, "_ref_rid", {}).get(id(t))
            if kind == "ref" and rid:
                ret, ps = self.method_types(bytes(self.t.MemberRef[rid - 1].Signature.value or b""))
                return ret, ps, t[0].split("::")[0]
            if kind == "ref":
                return "?", ["?"] * t[2], t[0].split("::")[0]
        except (IndexError, AttributeError):
            pass
        return "?", [], "?"

    def type_of(self, v: Any) -> str:
        """``GetType()`` of a value, as far as it is known."""
        if isinstance(v, (_Boxed, _Boxed8)):
            return v.t
        if isinstance(v, Obj):
            self._known()
            return v.type if v.type in self._parent else {"Stream": "System.IO.MemoryStream", "Type": "System.RuntimeType",
                                                          "StringBuilder": "System.Text.StringBuilder"}.get(v.type, "?")
        if isinstance(v, Arr):
            return v.t + "[]"
        return ("System.String" if isinstance(v, str) else "System.Double" if isinstance(v, float) else "System.Int64"
                if isinstance(v, I8) else "System.Int32" if isinstance(v, int) else "?")

    def make_type(self, name: str) -> Obj:
        if not hasattr(self, "_type_rid"):
            self._type_rid = {f"{td.TypeNamespace}.{td.TypeName}".strip("."): i for i, td in enumerate(self.t.TypeDef or [], 1)}
        r = self._type_rid.get(name)
        return Obj("Type", name=name, table=0x02, rid=r) if r else Obj("Type", name=name)

    def is_enum(self, name: str) -> bool:
        self._known()
        return self._parent.get(name) == "System.Enum"

    def _value_types(self) -> set[str]:
        self._known()
        return self._values

    def _is_a(self, name: str, wanted: str) -> bool:
        for _ in range(32):
            if name == wanted:
                return True
            if name not in self._parent:
                return False
            name = self._parent[name]
        return False

    def override(self, rid: int, recv: Any) -> int:
        """The method a ``callvirt`` runs: the one of the object's own type, not of the declared one."""
        self._known()
        key = self._virtual.get(rid)
        if isinstance(recv, Ref):
            recv = recv.get()
        if key is None or not isinstance(recv, Obj):
            return rid
        name = recv.type
        for _ in range(32):
            got = self._impl.get((name, rid)) or self._methods.get(name, {}).get(key)
            if got:
                return got
            if name not in self._parent:
                return rid
            name = self._parent[name]
        return rid

    def own_method(self, name: str, a: list[Any]) -> int | None:
        """A platform's virtual method (``Object::ToString``) that the object's own type overrides."""
        self._known()
        recv = a[0].get() if isinstance(a[0], Ref) else a[0]
        if not isinstance(recv, Obj):
            return None
        t = recv.type
        while t in self._parent:
            if (t, name) in self._impl:
                return self._impl[(t, name)]
            got = self._short.get(t, {}).get((name.split("::")[-1], len(a) - 1))
            if got in self._virtual:
                return got
            t = self._parent[t]
        return None

    def copied(self, v: Any) -> Any:
        """A structure is stored by value."""
        if type(v) is not Obj:
            return v
        self._known()
        if v.type not in self._values:
            return v
        return self._copy(v)

    def _copy(self, v: Obj) -> Obj:
        o = Obj(v.type)
        o.st = {k: (bytearray(x) if isinstance(x, bytearray) else self.copied(x)) for k, x in v.st.items()}
        return o

    def _holder(self, o: Any, key: Any) -> Any:
        """The object that has the field: an object, or the structure an address points to."""
        if not isinstance(o, Ref):
            return o
        v = o.get()
        if isinstance(v, Obj):
            return v
        if v is None or v == 0:
            self._known()
            v = Obj(self._field_owner.get(key, "?") if isinstance(key, int) else "?")
            o.set(v)
        return v

    def get_field(self, o: Any, key: Any) -> Any:
        o = self._holder(o, key)
        if not isinstance(o, Obj):
            return OPQ
        self._known()
        u = self._union.get(key) if isinstance(key, int) else None
        if u is None:
            return o.st.get(("f", key), 0)
        off, size, signed = u
        raw = bytes(o.st.get("raw") or bytes(16))[off:off + size].ljust(size, b"\0")
        if signed is None:
            return struct.unpack("<f" if size == 4 else "<d", raw)[0]
        v = int.from_bytes(raw, "little", signed=signed)
        return _i8(v) if size == 8 else _i4(v)

    def set_field(self, o: Any, key: Any, v: Any) -> None:
        o = self._holder(o, key)
        if not isinstance(o, Obj):
            return
        self._known()
        u = self._union.get(key) if isinstance(key, int) else None
        if u is None:
            o.st[("f", key)] = self.copied(v)
            return
        off, size, signed = u
        raw = o.st.setdefault("raw", bytearray(16))
        v = _num(v)
        if not isinstance(v, (int, float)):
            v = 0
        raw[off:off + size] = (struct.pack("<f" if size == 4 else "<d", v) if signed is None
                               else (int(v) & (1 << 8 * size) - 1).to_bytes(size, "little"))

    def box(self, v: Any, tok: Any) -> Any:
        if isinstance(v, bool) or not isinstance(v, int):
            return self.copied(v)
        name = self.type_name(tok)
        if name == "?":
            return v
        b = (_Boxed8 if name in _WIDE or isinstance(v, I8) else _Boxed)(v)
        b.t = name
        return b

    def isinst(self, v: Any, tok: Any) -> Any:
        """The value when it is of that type, null when it is known not to be; what cannot be told stays."""
        if v is None or v is OPQ:
            return v
        name = self.type_name(tok)
        self._known()
        own = name in self._parent
        if isinstance(v, Obj):
            if v.type == "delegate":
                cls = v.st.get("cls") or "?"
                return v if cls in ("?", name) or name in ("System.Delegate", "System.MulticastDelegate") else None
            if own and v.type != "?":
                return v if self._is_a(v.type, name) else None
            return v if not name.startswith("System.") or name not in _NUMBERS | {"System.String"} else None
        if own:                                          # a number boxed as one of the assembly's enums
            return v if getattr(v, "t", "") == name else None if not isinstance(v, tuple) else v
        if isinstance(v, str):
            return v if name not in _NUMBERS else None
        if isinstance(v, Arr):
            return v if name not in _NUMBERS | {"System.String"} else None
        if isinstance(v, (int, float)):
            is_ = getattr(v, "t", "") or ("System.Double" if isinstance(v, float) else "System.Int64" if isinstance(v, I8)
                                          else "System.Int32")
            if name in _NUMBERS:
                return v if is_ == name else None
            return None if name == "System.String" else v
        return v

    # -- metadata ---------------------------------------------------------------------------
    def body(self, rid: int) -> Any:
        if rid in self.bodies:
            return self.bodies[rid]
        from dncil.cil.body import CilMethodBody
        m = self.t.MethodDef[rid - 1]
        _this, n, void = sig_shape(bytes(m.Signature.value or b""))
        static = bool(m.Flags.mdStatic)
        nargs = n + (0 if static else 1)
        if not m.Rva:                         # runtime-implemented (a delegate's .ctor / Invoke) or extern
            self.bodies[rid] = (None, None, nargs, void)
            return self.bodies[rid]
        b = CilMethodBody(self._reader(m.Rva))
        insns = list(b.instructions)
        idx = {ins.offset: n for n, ins in enumerate(insns)}
        self.bodies[rid] = (insns, idx, nargs, void)
        return self.bodies[rid]

    def method_name(self, rid: int) -> str:
        return self.owners.get(rid, f"#{rid}").split("::")[-1]

    def method_target(self, tok: Any) -> tuple[str, Any]:
        """('def', rid) for the assembly's own code, ('ref', (name, has_this, nparams, void))."""
        table, rid = getattr(tok, "table", None), getattr(tok, "rid", 0)
        key = (table, rid)
        got = self._targets.get(key)
        if got is None:
            got = self._targets[key] = self._method_target(table, rid)
        return got

    def _method_target(self, table: Any, rid: int) -> tuple[str, Any]:
        if table == 0x06:
            return "def", rid
        if table == 0x2B:
            row = self.t.MethodSpec[rid - 1]
            r = self.def_rid.get(id(row.Method.row))
            if r:
                return "def", r
            mr = self.mref_rid.get(id(row.Method.row))
            if mr:
                return self.method_target(type("T", (), {"table": 0x0A, "rid": mr})())
            return "ref", ("?", False, 0, True)
        if table == 0x0A:
            row = self.t.MemberRef[rid - 1]
            sig = bytes(row.Signature.value or b"")
            has_this, n, void = sig_shape(sig)
            name = self._name(0x0A, row)
            if name.startswith("?::"):
                name = self.typespec_name(row) + name[1:]
                own = self._generic_method(name, n, has_this)
                if own:                                   # a method of one of the assembly's own generic classes
                    return "def", own
            if name.startswith("System.Text.StringBuilder::") and n and _first_param(sig) == 0x03:
                name += "Char"                   # Append(char) / Insert(int, char): the value is a number here
            out = (name, has_this, n, void)
            self._ref_rid = getattr(self, "_ref_rid", {})
            self._ref_rid[id(out)] = rid                  # its signature, for reflection
            self._keep = getattr(self, "_keep", [])
            self._keep.append(out)
            return "ref", out
        return "ref", ("?", False, 0, True)

    def _generic_method(self, name: str, n: int, has_this: bool) -> int | None:
        typ, _, short = name.rpartition("::")
        self._known()
        if typ not in self._parent:
            return None
        if not hasattr(self, "_any_method"):
            self._any_method = {}
            for rid, nm in self.owners.items():
                m = self.t.MethodDef[rid - 1]
                self._any_method[(nm, sig_shape(bytes(m.Signature.value or b""))[1], not m.Flags.mdStatic)] = rid
        return self._any_method.get((f"{typ}::{short}", n, has_this))

    def typespec_name(self, memberref: Any) -> str:
        """The generic type a MemberRef's TypeSpec parent instantiates (``List`1``…)."""
        try:
            c = memberref.Class
            if c.table is None or c.table.name != "TypeSpec":
                return "?"
            sig = bytes(c.row.Signature.value if hasattr(c.row.Signature, "value") else c.row.Signature)
            i = 0
            if sig[i] == 0x15:                    # GENERICINST
                i += 2                           # CLASS / VALUETYPE
            coded, i = _cint(sig, i)
            tag, r = coded & 3, coded >> 2
            row = (self.t.TypeDef if tag == 0 else self.t.TypeRef)[r - 1]
            return f"{row.TypeNamespace}.{row.TypeName}".strip(".")
        except Exception:  # noqa: BLE001
            return "?"

    def type_name(self, tok: Any) -> str:
        table, rid = getattr(tok, "table", None), getattr(tok, "rid", 0)
        if table == 0x01 and isinstance(self._made.get(rid), str):
            return self._made[rid]
        try:
            if table in (0x01, 0x02):
                row = (self.t.TypeRef if table == 0x01 else self.t.TypeDef)[rid - 1]
                return f"{row.TypeNamespace}.{row.TypeName}".strip(".")
            if table == 0x1B:
                return self.sig_type(bytes(self.t.TypeSpec[rid - 1].Signature.value or b""), 0)[0]
        except (IndexError, AttributeError):
            pass
        return "?"

    def token_for(self, x: Any) -> Any:
        """``DynamicILInfo.GetTokenFor``: the number by which code built at run time names a method, a field, a type or
        a string. What the assembly defines keeps its own; the rest get one past the end of their table."""
        if isinstance(x, Obj):
            x = (("field", x.st.get("rid")) if x.type == "FieldInfo" else ("method", x.st.get("target")) if x.type == "MethodInfo"
                 else ("type", x.st.get("name"), x.st.get("table"), x.st.get("rid")) if x.type == "Type" else x)
        n = len(self._made) + 0x800000
        if isinstance(x, str):
            self._made[n] = x
            return _i4(0x70000000 | n)
        if isinstance(x, Arr):                                      # a signature: only its size matters, and nobody asks
            return 0x11000001
        if not isinstance(x, tuple) or len(x) < 2:
            return OPQ
        if x[0] == "field" and isinstance(x[1], int):
            return 0x04000000 | x[1]
        if x[0] == "method" and x[1]:
            if x[1][0] == "def":
                return 0x06000000 | x[1][1]
            self._made[n] = x[1]
            self._targets[(0x0A, n)] = x[1]
            return 0x0A000000 | n
        if x[0] == "type":
            if len(x) == 4 and x[2] and x[3]:
                return (x[2] << 24) | x[3]
            self._made[n] = str(x[1])
            return 0x01000000 | n
        return OPQ

    def new_method(self, code: bytes, dm: Obj) -> int:
        """Code the program builds at run time becomes one more method of it."""
        from dncil.cil.body import CilMethodBody
        raw = struct.pack("<HHII", 0x3003, 8, len(code), 0) + code

        class _Bytes(self._reader):  # type: ignore[name-defined]
            def __init__(self) -> None:
                self.off = 0

            def read(self, n: int) -> bytes:
                self.off += n
                return raw[self.off - n:self.off]

        insns = list(CilMethodBody(_Bytes()).instructions)
        rid = 0x400000 + len(self.built)
        self.built[rid] = code
        self.bodies[rid] = (insns, {ins.offset: n for n, ins in enumerate(insns)}, dm.st.get("nargs", 0), bool(dm.st.get("void")))
        self.owners[rid] = f"(built at run time)::m{len(self.built)}"
        return rid

    def ustring(self, tok: Any) -> str:
        if isinstance(self._made.get(tok.rid), str):
            return self._made[tok.rid]
        try:
            v = self.us.get(tok.rid)
            return str(v.value) if v is not None and v.value is not None else ""
        except Exception:  # noqa: BLE001
            return ""

    # -- execution ----------------------------------------------------------------------------
    def tick(self) -> None:
        self.steps += 1
        if self.steps > self.limit:
            raise EmuError("step budget")
        if not self.steps & 0xFFFF and time.monotonic() - self.t0 > self.max_seconds:
            raise EmuError("time budget")

    def _pe_seen(self, values: list[Any], rid: int, how: str) -> None:
        for x in values:
            if (isinstance(x, Arr) and x.kind in ("u1", "i1") and len(x.data) > 1024 and x.data[:2] == b"MZ"
                    and x.data.find(b"PE\x00\x00", 0, 1024) > 0):
                blob = bytes(x.data)
                if all(blob != b for b, _ in self.pe_blobs):
                    self.pe_blobs.append((blob, f"{how} {self.owners.get(rid, f'#{rid}')}"))

    def call_def(self, rid: int, args: list[Any], depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise EmuError("call depth")
        b = self.body(rid)
        if b is None:
            return OPQ
        insns, idx, nargs, void = b
        if insns is None:
            return self.runtime_method(rid, args, depth)
        if rid in self.skip:
            return None if void else OPQ
        if self.endless.get(rid, 0) > MAX_ENDLESS:
            raise EmuError(f"never ends @ method #{rid} IL_0000")       # what its steps would show, a while later
        if not hasattr(self, "_call_cctor"):
            self.ensure_type_init(-1)
        c = self._call_cctor.get(rid)
        if c and c not in self._cctor_done:
            self._init_class(c)
        # ConfuserEx's own LZMA decoder: answered natively when the argument is an LZMA stream
        if nargs == 1 and isinstance(args[0], Arr) and args[0].kind == "u1" and not void:
            out = _lzma(bytes(args[0].data))
            if out is not None:
                self.lzma_calls += 1
                a = Arr("u1", 0)
                a.data = bytearray(out)
                return a
        if self.watch_pe:
            self._pe_seen(args, rid, "handed to")
        try:
            r = self.run(insns, idx, args, void, depth)
            if self.watch_pe:
                self._pe_seen([r], rid, "returned by")
            # a decoder: integer arguments in, text out (a constants getter, reached directly, through a
            # proxy method or a delegate) — kept with the method that asked for it
            if self.capture is not None and isinstance(r, str) and r and args and r not in args and (
                    all(isinstance(x, int) and not isinstance(x, bool) for x in args)
                    or any(isinstance(x, str) or (isinstance(x, Arr) and x.kind == "u1") for x in args)):
                self.capture.append((self.frames[0] if self.frames else rid, rid, args[0], r))
            return r
        except EmuError as exc:
            if " @ " not in str(exc):
                raise EmuError(f"{exc} @ method #{rid} IL_{self.last_off - insns[0].offset:04x}") from None
            raise

    def runtime_method(self, rid: int, args: list[Any], depth: int) -> Any:
        """A delegate's runtime methods: ``.ctor(object, native int)`` keeps the target ``ldftn`` gave,
        ``Invoke`` calls it (ConfuserEx's reference proxies through delegates)."""
        name = self.method_name(rid)
        if name == ".ctor" and len(args) == 3 and isinstance(args[0], Obj):
            fn = args[2]
            args[0].st["target"] = fn.st.get("target") if isinstance(fn, Obj) else None
            args[0].st["bound"] = args[1]
            return None
        if name == "Invoke" and args and isinstance(args[0], Obj):
            return self.invoke(args[0].st.get("target"), args[0].st.get("bound"), list(args[1:]), depth,
                               args[0].st.get("virtual", True))
        return OPQ

    def invoke(self, target: Any, bound: Any, args: list[Any], depth: int, virtual: bool = True) -> Any:
        if not target:
            return OPQ
        kind, t = target
        if kind == "def":
            b = self.body(t)
            if b and b[2] == len(args) + 1 and bound is not None:
                args = [bound] + args
            if args and virtual:                         # a proxy of a callvirt: the object decides
                t = self.override(t, args[0])
            return self.call_def(t, args, depth + 1)
        name, has_this, _n, _void = t
        args = ([bound] if has_this and bound is not None else []) + args
        own = self.own_method(name, args) if virtual and has_this and args and type(args[0]) in (Obj, Ref) else None
        return self.call_def(own, args, depth + 1) if own else self.extern(name, args, False)

    def run(self, insns: list[Any], idx: dict[int, int], args: list[Any], void: bool, depth: int) -> Any:  # noqa: C901, PLR0912, PLR0915
        st: list[Any] = []
        loc: dict[int, Any] = {}
        args = list(args)
        pc = 0
        n = len(insns)
        push, pop = st.append, st.pop
        pre = self._pre.get(id(insns))
        if pre is None:
            pre = self._pre[id(insns)] = _predecode(insns, idx, self)
        while pc < n:
            self.steps += 1
            if self.steps > self.limit:
                raise EmuError("step budget")
            if not self.steps & 0xFFFF and time.monotonic() - self.t0 > self.max_seconds:
                raise EmuError("time budget")
            ins = insns[pc]
            k, x = pre[pc]
            self.last_off = ins.offset
            pc += 1
            # the hot opcodes, decoded once per method
            if k == _K_NOP:
                continue
            if k == _K_LDC:
                push(x)
                continue
            if k == _K_LDLOC:
                push(loc.get(x, 0))
                continue
            if k == _K_STLOC:
                v = pop()
                loc[x] = self.copied(v) if type(v) is Obj else v
                continue
            if k == _K_LDARG:
                push(args[x] if x < len(args) else 0)
                continue
            if k == _K_BR:
                pc = x
                continue
            if k == _K_BRBOOL:
                if _truthy(pop()) == x[1]:
                    pc = x[0]
                continue
            if k == _K_BCMP:
                b, a = pop(), pop()
                if _cmp(x[1], a, b):
                    pc = x[0]
                continue
            if k == _K_ARITH:
                b, a = pop(), pop()
                push(_arith(x, a, b))
                continue
            if k == _K_CONV:
                push(_conv(x, pop()))
                continue
            if k == _K_DUP:
                push(st[-1])
                continue
            if k == _K_POP:
                pop()
                continue
            if k == _K_LDELEM:
                i, a = pop(), pop()
                if not isinstance(a, Arr):
                    self.last_off = ins.offset
                    raise EmuError("ldelem")
                push(_elem_get(a, i, x))
                continue
            if k == _K_STELEM:
                v, i, a = pop(), pop(), pop()
                if not isinstance(a, Arr):
                    self.last_off = ins.offset
                    raise EmuError("stelem")
                _elem_set(a, i, self.copied(v))
                continue
            if k == _K_LDLEN:
                a = pop()
                if not isinstance(a, Arr):
                    self.last_off = ins.offset
                    raise EmuError("ldlen")
                push(len(a.data))
                continue
            if k == _K_LDFLD:
                push(self.get_field(pop(), x))
                continue
            if k == _K_LDLOCA:
                push(Ref(loc, x))
                continue
            if k == _K_CMP:
                b, a = pop(), pop()
                push(1 if _cmp(x, a, b) else 0)
                continue
            if k == _K_RET:
                return None if void else (pop() if st else OPQ)
            if k == _K_LDSFLD:
                push(self.load_static(x))
                continue
            if k == _K_STFLD:
                v, o = pop(), pop()
                self.set_field(o, x, v)
                continue
            if k == _K_SWITCH:
                v = _num(pop())
                if isinstance(v, int) and 0 <= (v & 0xFFFFFFFF) < len(x):
                    pc = x[v & 0xFFFFFFFF]
                continue
            if k == _K_LDNULL:
                push(None)
                continue
            if k == _K_CALL:
                op, arg = ins.opcode.name, ins.operand
                kind, tgt = self.method_target(arg)
                if kind == "def":
                    b = self.body(tgt)
                    nargs = b[2] if b else 0
                    cvoid = b[3] if b else True
                    if op == "newobj":
                        o = Obj(self.owners.get(tgt, "?").split("::")[0])
                        cargs = [pop() for _ in range(max(0, nargs - 1))][::-1]
                        self.call_def(tgt, [o] + cargs, depth + 1)
                        push(o)
                        continue
                    cargs = [pop() for _ in range(nargs)][::-1]
                    if op == "callvirt" and cargs:
                        tgt = self.override(tgt, cargs[0])
                    r = self.call_def(tgt, cargs, depth + 1)
                    if not cvoid:
                        push(r)
                    continue
                name, has_this, nparams, cvoid = tgt
                cnt = nparams + (1 if has_this and op != "newobj" else 0)
                cargs = [pop() for _ in range(cnt)][::-1]
                own = self.own_method(name, cargs) if op == "callvirt" and cargs and type(cargs[0]) in (Obj, Ref) else None
                self._callee = tgt
                r = self.call_def(own, cargs, depth + 1) if own else self.extern(name, cargs, op == "newobj")
                if op == "newobj" or not cvoid:
                    push(r)
                continue
            self.last_off = ins.offset
            op = ins.opcode.name
            arg = ins.operand
            if op == "nop" or op.startswith(("volatile.", "unaligned.", "readonly.", "constrained.", "tail.")):
                continue
            if op.startswith("ldc."):
                if op in ("ldc.i8",):
                    push(_i8(arg))
                elif op in ("ldc.r4", "ldc.r8"):
                    push(float(arg))
                else:
                    push(_i4(ins.get_ldc()))
                continue
            if op.startswith("ldloca"):
                push(Ref(loc, arg.index))
                continue
            if op.startswith("ldloc"):
                i = arg.index if hasattr(arg, "index") else int(op.rsplit(".", 1)[1])
                push(loc.get(i, 0))
                continue
            if op.startswith("stloc"):
                i = arg.index if hasattr(arg, "index") else int(op.rsplit(".", 1)[1])
                loc[i] = pop()
                continue
            if op.startswith("ldarga"):
                push(Ref(args, arg.index))
                continue
            if op.startswith("ldarg"):
                i = arg.index if hasattr(arg, "index") else int(op.rsplit(".", 1)[1])
                push(args[i] if i < len(args) else 0)
                continue
            if op.startswith("starg"):
                args[arg.index] = pop()
                continue
            if op.startswith("ldloca"):
                push(Ref(loc, arg.index))
                continue
            if op in ("br", "br.s", "leave", "leave.s"):
                pc = idx[arg]
                continue
            if op in ("brtrue", "brtrue.s", "brfalse", "brfalse.s"):
                v = _truthy(pop())
                if v == op.startswith("brtrue"):
                    pc = idx[arg]
                continue
            if op.startswith(("beq", "bne", "bge", "bgt", "ble", "blt")):
                b, a = pop(), pop()
                kind = op.split(".")[0][1:]
                kind = {"eq": "eq", "ne": "ne"}.get(kind, kind)
                if ".un" in op and kind not in ("eq", "ne"):
                    kind += "_un"
                if _cmp(kind, a, b):
                    pc = idx[arg]
                continue
            if op == "switch":
                v = _num(pop())
                if isinstance(v, int) and 0 <= (v & 0xFFFFFFFF) < len(arg):
                    pc = idx[arg[v & 0xFFFFFFFF]]
                continue
            if op in ("add", "sub", "mul", "div", "div.un", "rem", "rem.un", "and", "or", "xor", "shl", "shr",
                      "shr.un", "add.ovf", "add.ovf.un", "sub.ovf", "sub.ovf.un", "mul.ovf", "mul.ovf.un"):
                b, a = pop(), pop()
                push(_arith(op.replace(".ovf.un", "").replace(".ovf", ""), a, b))
                continue
            if op == "neg":
                v = _num(pop())
                push(OPQ if not isinstance(v, (int, float)) else (-v if isinstance(v, float) else
                                                                   (_i8(-v) if isinstance(v, I8) else _i4(-v))))
                continue
            if op == "not":
                v = _num(pop())
                push(OPQ if not isinstance(v, int) else (_i8(~v) if isinstance(v, I8) else _i4(~v)))
                continue
            if op.startswith("conv."):
                push(_conv(op, pop()))
                continue
            if op in ("ceq", "cgt", "cgt.un", "clt", "clt.un"):
                b, a = pop(), pop()
                push(1 if _cmp({"ceq": "eq", "cgt": "gt", "cgt.un": "gt_un", "clt": "lt", "clt.un": "lt_un"}[op],
                               a, b) else 0)
                continue
            if op == "dup":
                push(st[-1])
                continue
            if op == "pop":
                pop()
                continue
            if op == "ldstr":
                push(self.ustring(arg))
                continue
            if op == "newarr":
                cnt = _num(pop())
                if not isinstance(cnt, int):
                    raise EmuError("array size")
                push(Arr(_ELEM.get(self.type_name(arg), "ref"), cnt, self.type_name(arg).strip("?")))
                continue
            if op == "ldlen":
                a = pop()
                if not isinstance(a, Arr):
                    raise EmuError("ldlen")
                push(len(a.data))
                continue
            if op in _LD or op == "ldelem":
                i, a = pop(), pop()
                if not isinstance(a, Arr):
                    raise EmuError("ldelem")
                kind = _LD.get(op) or _ELEM.get(self.type_name(arg), "ref")
                push(_elem_get(a, i, kind))
                continue
            if op in _ST or op == "stelem":
                v, i, a = pop(), pop(), pop()
                if not isinstance(a, Arr):
                    raise EmuError("stelem")
                _elem_set(a, i, self.copied(v))
                continue
            if op == "ldelema":
                i, a = pop(), pop()
                if not isinstance(a, Arr):
                    raise EmuError("ldelema")
                push(Ref(a, _num(i)))
                continue
            if op in _IND:
                r = pop()
                if isinstance(r, Ptr):
                    push(r.read("i8" if op == "ldind.i" else _IND[op]))
                    continue
                if not isinstance(r, Ref):
                    raise EmuError("ldind")
                push(_load_as(r.get(), _IND[op]))
                continue
            if op == "localloc":
                push(Ptr(Arr("u1", max(0, _num(pop()))), 0))
                continue
            if op == "ldobj":                            # a value type through its address (byte, int…)
                r = pop()
                if isinstance(r, Ptr):
                    push(r.read(_ELEM.get(self.type_name(arg), "i8")))
                    continue
                if not isinstance(r, Ref):
                    raise EmuError("ldobj")
                push(r.get())
                continue
            if op == "stobj":
                v, r = pop(), pop()
                if isinstance(r, Ptr):
                    r.write(v, _SIZE.get(_ELEM.get(self.type_name(arg), "i8"), 8))
                    continue
                if not isinstance(r, Ref):
                    raise EmuError("stobj")
                r.set(self.copied(v))
                continue
            if op.startswith("stind."):
                v, r = pop(), pop()
                if isinstance(r, Ptr):
                    r.write(v, {"stind.i1": 1, "stind.i2": 2, "stind.i4": 4}.get(op, 8))
                    continue
                if not isinstance(r, Ref):
                    raise EmuError("stind")
                r.set(v)
                continue
            if op == "stsfld":
                self.statics[self.field_key(arg)] = self.copied(pop())
                continue
            if op == "ldsflda":
                push(Ref(self.statics, self.field_key(arg)))
                continue
            if op == "ldflda":
                o = self._holder(pop(), self.field_key(arg))
                push(Ref(o.st, ("f", self.field_key(arg))) if isinstance(o, Obj) else OPQ)
                continue
            if op == "ldtoken":
                tb = getattr(arg, "table", None)
                push(("field", arg.rid) if tb == 0x04 else ("type", self.type_name(arg), tb, arg.rid)
                     if tb in (0x01, 0x02, 0x1B) else ("method", self.method_target(arg)) if tb in (0x06, 0x0A, 0x2B)
                     else OPQ)
                continue
            if op in ("ldftn", "ldvirtftn"):
                if op == "ldvirtftn":
                    pop()
                push(Obj("fn", target=self.method_target(arg)))
                continue
            if op == "box":
                push(self.box(pop(), arg))
                continue
            if op == "isinst":
                push(self.isinst(pop(), arg))
                continue
            if op == "unbox.any":
                v = pop()
                push(int(v) if type(v) is _Boxed else I8(v) if type(v) is _Boxed8 else v)
                continue
            if op == "unbox":                             # an address: read with ldobj / ldind
                push(Ref({0: pop()}, 0))
                continue
            if op == "castclass":
                continue                      # values are untyped here
            if op in ("throw", "rethrow"):
                raise EmuError("throw")
            if op in ("endfinally", "endfault", "endfilter"):
                continue
            if op in ("initobj",):
                r = pop()
                if isinstance(r, Ref):
                    r.set(Obj(self.type_name(arg)) if self.type_name(arg) in self._value_types() else 0)
                continue
            if op in ("sizeof",):
                push(4)
                continue
            if op in ("cpblk", "initblk", "jmp", "calli", "mkrefany", "refanyval", "refanytype",
                      "arglist", "ckfinite", "break", "cpobj", "ldelem.any"):
                raise EmuError(f"unsupported {op}")
            raise EmuError(f"unsupported {op}")
        return None if void else OPQ

    def field_key(self, tok: Any) -> Any:
        tb = getattr(tok, "table", None)
        if tb == 0x04:
            return tok.rid
        if tb == 0x0A:
            try:
                row = self.t.MemberRef[tok.rid - 1]
                nm = self._name(0x0A, row)
                if nm.startswith("?::"):                  # a field of one of the assembly's own generic classes
                    self._known()
                    if not hasattr(self, "_field_rid"):
                        self._field_rid = {(o, str(self.t.Field[r - 1].Name)): r for r, o in self._field_owner.items()}
                    typ = self.typespec_name(row)
                    return self._field_rid.get((typ, nm[3:]), f"ref:{typ}::{nm[3:]}")
                return "ref:" + nm
            except (IndexError, AttributeError):
                return "ref:?"
        return f"?{tb}:{getattr(tok, 'rid', 0)}"

    def _type_maps(self) -> None:
        """Field rid → its type's ``.cctor`` (a class initializer runs before its statics are read)."""
        self._field_cctor: dict[int, int] = {}
        self._call_cctor: dict[int, int] = {}            # method → class initializer that has to run before it
        frid = {id(f): i for i, f in enumerate(self.t.Field or [], 1)}
        mrid = {id(m): i for i, m in enumerate(self.t.MethodDef or [], 1)}
        for td in self.t.TypeDef or []:
            cctor = next((mrid.get(id(mr.row)) for mr in td.MethodList or [] if str(mr.row.Name) == ".cctor"), None)
            if not cctor:
                continue
            for fr in td.FieldList or []:
                r = frid.get(id(fr.row))
                if r:
                    self._field_cctor[r] = cctor
            if not getattr(td.Flags, "tdBeforeFieldInit", True):       # C# with an explicit static constructor
                for mr in td.MethodList or []:
                    r = mrid.get(id(mr.row))
                    if r and r != cctor and (mr.row.Flags.mdStatic or str(mr.row.Name) == ".ctor"):
                        self._call_cctor[r] = cctor
        self._cctor_done: set[int] = set()

    def ensure_type_init(self, field_rid: int) -> None:
        if not hasattr(self, "_field_cctor"):
            try:
                self._type_maps()
            except Exception:  # noqa: BLE001
                self._field_cctor, self._call_cctor, self._cctor_done = {}, {}, set()
        self._init_class(self._field_cctor.get(field_rid))

    def _init_class(self, c: int | None) -> None:
        if c and c not in self._cctor_done:
            self._cctor_done.add(c)
            saved = self.steps, self.limit, self.t0
            self.steps, self.limit, self.t0 = 0, max(MAX_INIT_STEPS, self.init_steps), time.monotonic()
            try:
                self.call_def(c, [], 1)
            except (EmuError, _Stop, Exception):  # noqa: BLE001
                pass
            self.steps, self.limit, self.t0 = saved

    def load_static(self, tok: Any) -> Any:
        k = self.field_key(tok)
        if isinstance(k, int) and k not in self.statics:
            self.ensure_type_init(k)
        if k in self.statics:
            return self.statics[k]
        if isinstance(k, str) and k.endswith("BitConverter::IsLittleEndian"):
            return 1
        if isinstance(k, str) and k.endswith(("System.IntPtr::Zero", "System.UIntPtr::Zero")):
            return 0
        if isinstance(k, str) and k.endswith("System.Type::EmptyTypes"):
            return Arr("ref", 0, "System.Type")
        if isinstance(k, str) and k.endswith("System.String::Empty"):
            return ""
        if isinstance(k, str) and "Emit.OpCodes::" in k:
            return ("opcode", k.rsplit("::", 1)[1])
        if isinstance(k, str):
            return OPQ
        return 0 if isinstance(k, int) else OPQ

    # -- the platform ---------------------------------------------------------------------------
    def extern(self, name: str, a: list[Any], new: bool) -> Any:
        out = self._extern(name, a, new)
        if (isinstance(out, Arr) and out.kind in ("u1", "i1") and len(out.data) >= MIN_PACKED_ARRAY
                and name.endswith(_BIG_READS)):
            self.big_reads += 1
        return out

    def _extern(self, name: str, a: list[Any], new: bool) -> Any:  # noqa: C901, PLR0911, PLR0912
        short = name.split("::")[-1]
        typ = name.split("::")[0]
        if a and isinstance(a[0], Ref) and short != ".ctor" and typ in _VALUE_TYPES:
            a = [a[0].get()] + list(a[1:])              # an instance call on a value type, through its address
        if new and short == ".ctor" and len(a) == 2 and isinstance(a[1], Obj) and a[1].type == "fn":
            return Obj("delegate", target=a[1].st.get("target"), bound=a[0], cls=typ)     # Func<…> / Action<…>
        if name.endswith("RuntimeHelpers::InitializeArray"):
            arr, fld = a
            if isinstance(arr, Arr) and isinstance(fld, tuple) and fld[0] == "field" and fld[1] in self.fields:
                raw = self.fields[fld[1]]
                if arr.kind in ("u1", "i1"):
                    arr.data[:len(raw)] = raw[:len(arr.data)]
                elif arr.kind != "ref":
                    arr_set_bytes(arr, 0, raw[:len(arr.data) * _SIZE.get(arr.kind, 4)])
            return None
        if name == "System.Type::GetTypeFromHandle":
            if isinstance(a[0], tuple) and a[0][0] == "type":
                return Obj("Type", name=a[0][1], table=a[0][2], rid=a[0][3])
            return Obj("Type", name="?")
        if typ in ("System.Type", "System.Reflection.TypeInfo") and a and isinstance(a[0], Obj) and a[0].type == "Type":
            got = self.type_call(short, a)
            if got is not _NOPE:
                return got
        if typ == "System.Resources.ResourceManager":
            if new:
                return Obj("ResMgr", base=a[0] if a and isinstance(a[0], str) else "")
            rm = a[0] if a else None
            if isinstance(rm, Obj) and rm.type == "ResMgr" and short in ("GetObject", "GetString", "GetStream"):
                from .resources import is_resources
                from .resources import parse as parse_res
                raw = self.resources().get(f"{rm.st['base']}.resources", b"")
                if not is_resources(raw):
                    return None
                for e in parse_res(raw).get("entries") or []:
                    if e.get("name") != a[1]:
                        continue
                    if e.get("type") == "string":
                        return e.get("value")
                    blob = e.get("_data")
                    if blob is None:
                        return None
                    if short == "GetStream":
                        return Obj("Stream", data=bytearray(blob), pos=0)
                    out = Arr("u1", 0)
                    out.data = bytearray(blob)
                    return out
                return None
            return OPQ
        if name == "System.Reflection.MemberInfo::get_MetadataToken" and a and isinstance(a[0], Obj):
            st = a[0].st
            if a[0].type == "Type" and st.get("rid"):
                return (st.get("table", 2) << 24) | st["rid"]
            tgt = st.get("target")
            if a[0].type == "MethodInfo" and tgt and tgt[0] == "def":
                return 0x06000000 | tgt[1]
        if typ == "System.Diagnostics.StackFrame":            # who called: the module itself
            return Obj("StackFrame") if new else Obj("MethodInfo", target=None) if short == "GetMethod" else OPQ
        if typ == "System.Diagnostics.StackTrace":
            return Obj("StackTrace") if new else Obj("StackFrame") if short == "GetFrame" else OPQ
        if short in ("get_CurrentManagedThreadId", "get_ManagedThreadId"):
            return 1
        if typ == "System.Reflection.ParameterInfo" and short == "get_ParameterType":
            return self.make_type(a[0].st.get("type", "?") if a and isinstance(a[0], Obj) else "?")
        if short == "GetType" and typ == "System.Object" and a:
            return self.make_type(self.type_of(a[0]))
        if typ == "System.Reflection.Module" and short == "ResolveType" and len(a) > 1 and isinstance(_num(a[1]), int):
            tok = _num(a[1])
            return self.make_type(self.type_name(type("T", (), {"table": tok >> 24 & 0xFF, "rid": tok & 0xFFFFFF})()))
        if typ == "System.Reflection.Module" and short == "ResolveString" and len(a) > 1 and isinstance(_num(a[1]), int):
            return self.ustring(type("T", (), {"rid": _num(a[1]) & 0xFFFFFF})())
        if name == "System.Activator::CreateInstance" and a and isinstance(a[0], Obj) and a[0].type == "Type":
            return self.create(a[0].st.get("name", "?"), list(a[1].data) if len(a) > 1 and isinstance(a[1], Arr) else [])
        if name == "System.Array::CreateInstance" and len(a) == 2 and isinstance(a[0], Obj) and isinstance(_num(a[1]), int):
            return Arr(_ELEM.get(a[0].st.get("name", "?"), "ref"), _num(a[1]), a[0].st.get("name", "").strip("?"))
        if name == "System.Enum::ToObject" and len(a) == 2:
            v = a[1]
            if isinstance(v, int) and isinstance(a[0], Obj):
                b = (_Boxed8 if isinstance(v, I8) else _Boxed)(v)
                b.t = a[0].st.get("name", "?")
                return b
            return v
        if typ == "System.Array" and a and isinstance(a[0], Arr) and short in ("GetValue", "SetValue"):
            if short == "GetValue":
                return self.box_as(_elem_get(a[0], a[1], "ref"), a[0].t)
            _elem_set(a[0], a[2], a[1])
            return None
        if short in ("get_MethodHandle", "get_FieldHandle", "get_TypeHandle") and a and isinstance(a[0], Obj):
            st = a[0].st
            return (("method", st.get("target")) if a[0].type == "MethodInfo" else ("field", st.get("rid")) if a[0].type == "FieldInfo"
                    else ("type", st.get("name"), st.get("table"), st.get("rid")) if a[0].type == "Type" else OPQ)
        if typ.startswith("System.Reflection.") and a and isinstance(a[0], Obj) and a[0].type in ("FieldInfo", "MethodInfo"):
            got = self.member_call(short, a)
            if got is not _NOPE:
                return got
        if name == "System.Reflection.Module::get_Assembly":
            return self.this_assembly
        if short in ("GetModules", "GetLoadedModules") and typ == "System.Reflection.Assembly":
            out = Arr("ref", 1)
            out.data = [Obj("Module")]
            return out
        if typ in ("System.Threading.ReaderWriterLock", "System.Threading.ReaderWriterLockSlim", "System.GC"):
            return Obj(typ) if new else None                 # one thread, nothing to wait for
        if short in ("DefineDynamicAssembly", "DefineDynamicModule"):
            return Obj("Assembly", name="(dynamic)") if short.endswith("Assembly") else Obj("Module")
        if typ == "System.Reflection.Emit.DynamicMethod" and new:
            kinds = next((x for x in a if isinstance(x, Arr)), None)
            ret = next((x for x in a if isinstance(x, Obj) and x.type == "Type"), None)
            return Obj("DynMethod", target=None, nargs=len(kinds.data) if kinds else 0,
                       void=ret is None or ret.st.get("name") == "System.Void")
        if typ == "System.Reflection.Emit.DynamicILInfo" and a and isinstance(a[0], Obj) and a[0].type == "ILInfo":
            if short == "GetTokenFor":
                return self.token_for(a[1])
            if short == "SetCode" and isinstance(a[1], Arr) and a[1].kind == "u1":
                a[0].st["dm"].st["target"] = ("def", self.new_method(bytes(a[1].data), a[0].st["dm"]))
            return None
        if typ == "System.Reflection.Emit.DynamicMethod" and a and isinstance(a[0], Obj) and a[0].type == "DynMethod":
            if short == "GetILGenerator":
                return Obj("ILGen", dm=a[0])
            if short == "GetDynamicILInfo":
                return Obj("ILInfo", dm=a[0])
            if short == "CreateDelegate":
                return Obj("delegate", target=a[0].st["target"], bound=a[2] if len(a) > 2 else None,
                           virtual=a[0].st.get("virtual", True))
            return None
        if name == "System.Type::GetType" and len(a) == 1 and isinstance(a[0], str) and a[0].startswith("System."):
            return self.make_type(a[0].split(",")[0])
        if name == "System.Reflection.MemberInfo::get_Name" and a and isinstance(a[0], Obj) and a[0].type == "Type":
            return self.type_call(short, a)
        if name == "System.Guid::NewGuid":           # any will do: what is asked for is that it is new
            return Obj("System.Guid", n=self.steps)
        if name in ("System.Guid::ToString", "System.Object::ToString") and a and isinstance(a[0], (Obj, Ref)):
            g = a[0].get() if isinstance(a[0], Ref) else a[0]
            if isinstance(g, Obj) and g.type == "System.Guid" and "n" in g.st:
                return f"{g.st['n']:08x}-0000-4000-8000-000000000000"
        if typ == "System.Reflection.Emit.ILGenerator" and a and isinstance(a[0], Obj) and a[0].type == "ILGen":
            mi = next((x for x in a[1:] if isinstance(x, Obj) and x.type == "MethodInfo"), None)
            if short == "Emit" and mi is not None:
                a[0].st["dm"].st["target"] = mi.st["target"]          # the call the stub makes
                a[0].st["dm"].st["virtual"] = ("opcode", "Call") not in a[1:]
            return None
        if typ == "System.Text.Encoding" and short in ("get_UTF8", "get_ASCII", "get_Unicode", "get_Default",
                                                       "get_BigEndianUnicode", "get_UTF32"):
            return Obj("Encoding", codec={"get_UTF8": "utf-8", "get_ASCII": "ascii", "get_Unicode": "utf-16-le",
                                          "get_BigEndianUnicode": "utf-16-be", "get_UTF32": "utf-32-le",
                                          "get_Default": "cp1252"}[short])
        if typ.startswith("System.Text.") and short == "GetString":
            enc = a[0].st.get("codec", "utf-8") if isinstance(a[0], Obj) else "utf-8"
            data = a[1]
            if not isinstance(data, Arr) or data.kind not in ("u1", "i1"):
                return OPQ
            raw = bytes(data.data)
            if len(a) >= 4:
                raw = raw[_num(a[2]):_num(a[2]) + _num(a[3])]
            return raw.decode(enc, "replace")
        if typ.startswith("System.Text.") and short == "GetBytes" and isinstance(a[-1], str):
            enc = a[0].st.get("codec", "utf-8") if isinstance(a[0], Obj) else "utf-8"
            out = Arr("u1", 0)
            out.data = bytearray(a[-1].encode(enc, "replace"))
            return out
        if typ == "System.String":
            return self.string_call(short, a)
        if name == "System.Buffer::BlockCopy":
            src, so, dst, do, cnt = a
            if isinstance(src, Arr) and isinstance(dst, Arr):
                b = arr_bytes(src)[_num(so):_num(so) + _num(cnt)]
                arr_set_bytes(dst, _num(do), b)
            return None
        if name == "System.Array::Reverse" and isinstance(a[0], Arr):
            if len(a) == 1:
                a[0].data.reverse()
            else:
                i, c = _num(a[1]), _num(a[2])
                a[0].data[i:i + c] = a[0].data[i:i + c][::-1]
            return None
        if name == "System.Array::Copy":
            if len(a) == 3:
                src, dst, cnt = a
                so = do = 0
            else:
                src, so, dst, do, cnt = a
            if isinstance(src, Arr) and isinstance(dst, Arr):
                dst.data[_num(do):_num(do) + _num(cnt)] = src.data[_num(so):_num(so) + _num(cnt)]
            return None
        if name == "System.Array::Resize" and len(a) == 2 and isinstance(a[0], Ref) and isinstance(_num(a[1]), int):
            old_arr, n = a[0].get(), _num(a[1])
            kind = old_arr.kind if isinstance(old_arr, Arr) else "ref"
            out = Arr(kind, n)
            if isinstance(old_arr, Arr):
                keep = old_arr.data[:n]
                out.data[:len(keep)] = keep
            a[0].set(out)
            return None
        if typ == "System.BitConverter" and short == "GetBytes" and len(a) == 1:
            v = a[0]
            if isinstance(v, bool):
                raw = bytes([int(v)])
            elif isinstance(v, int):
                raw = struct.pack("<q" if isinstance(v, I8) or not -(1 << 31) <= v < (1 << 31) else "<i", v)
            elif isinstance(v, float):
                raw = struct.pack("<d", v)
            else:
                return OPQ
            out = Arr("u1", len(raw))
            out.data[:] = raw
            return out
        if name == "System.Array::get_LongLength" and isinstance(a[0], Arr):
            return _i8(len(a[0].data))
        if name in ("System.Array::get_Length",) and isinstance(a[0], Arr):
            return len(a[0].data)
        if typ == "System.BitConverter" and short.startswith("To") and isinstance(a[0], Arr):
            fmt = {"ToInt32": "<i", "ToUInt32": "<I", "ToInt16": "<h", "ToUInt16": "<H", "ToInt64": "<q",
                   "ToUInt64": "<Q"}.get(short)
            if fmt:
                v = struct.unpack_from(fmt, arr_bytes(a[0]), _num(a[1]))[0]
                return _i8(v) if fmt[-1] in "qQ" else _i4(v)
            return OPQ
        if typ == "System.Convert" and short in _CONVERT_INT and len(a) == 1:
            v, bits, signed = a[0], *_CONVERT_INT[short]
            if isinstance(v, str):
                try:
                    v = int(v.strip(), 10)
                except ValueError:
                    return OPQ
            v = _num(v)
            if isinstance(v, float):
                v = int(round(v))
            if not isinstance(v, int):
                return OPQ
            lo, hi = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, (1 << bits) - 1)
            if not lo <= v <= hi:
                raise EmuError(f"Convert.{short}: overflow")
            return v
        if typ == "System.Math" and short == "Sign" and len(a) == 1 and isinstance(_num(a[0]), (int, float)):
            v = _num(a[0])
            return (v > 0) - (v < 0)
        if typ == "System.DateTime" or typ == "System.TimeSpan":
            got = self.time_call(typ, short, a, new)
            if got is not _NOPE:
                return got
        if typ == "System.Math" and short in ("Min", "Max", "Abs"):
            vs = [_num(x) for x in a]
            if any(not isinstance(v, (int, float)) for v in vs):
                return OPQ
            return {"Min": min, "Max": max}.get(short, lambda v: abs(v))(*vs)
        if typ in ("System.Collections.Generic.List`1", "System.Collections.ArrayList"):
            return self.list_call(short, a, new)
        if typ in ("System.Collections.Generic.Dictionary`2", "System.Collections.Hashtable",
                   "System.Collections.SortedList", "System.Collections.Concurrent.ConcurrentDictionary`2"):
            return self.dict_call(short, a, new)
        if typ == "System.Threading.Monitor":
            return None
        if short in ("add_ResourceResolve", "add_AssemblyResolve") and isinstance(a[-1], Obj):
            self.resolvers.append(a[-1])
            return None
        if name == "System.ResolveEventArgs::get_Name" and a and isinstance(a[0], Obj) and "name" in a[0].st:
            return a[0].st["name"]
        if typ == "System.Reflection.Assembly" and short in ("GetManifestResourceStream", "GetManifestResourceNames"):
            res = self.resources()
            if short == "GetManifestResourceNames":
                out = Arr("ref", 0)
                out.data = list(res)
                return out
            name = a[-1] if a and isinstance(a[-1], str) else None
            if name and name not in res:
                self._resolve(name)
                res = self.resources()
            if name is None or name not in res:
                return None
            return Obj("Stream", data=bytearray(res[name]), pos=0)
        crypto = self.crypto_call(typ, short, a, new)
        if crypto is not _NOPE:
            return crypto
        if typ in ("System.IO.BinaryReader", "System.IO.BinaryWriter", "System.IO.StreamReader") and a:
            if new:                               # a reader over a stream: the stream itself
                return a[0] if isinstance(a[0], Obj) and a[0].type in ("Stream", "CryptoStream") else OPQ
            s0 = a[0]
            if isinstance(s0, Obj) and s0.type not in ("Stream", "CryptoStream"):       # a class that extends BinaryReader
                if short == ".ctor":
                    s0.st["base"] = a[1] if len(a) > 1 else None
                    return None
                s0 = s0.st.get("base") or s0
                a = [s0, *a[1:]]
            if short == "get_BaseStream":
                return s0
            if short == "Write" and typ.endswith("Writer") and isinstance(s0, Obj) and s0.type == "Stream" and len(a) == 2:
                kind = (self.target_types(("ref", self._callee))[1] or ["?"])[0]       # which overload: how many bytes
                v = a[1]
                if isinstance(v, Arr):
                    raw = arr_bytes(v)
                elif isinstance(v, str):
                    raw = v.encode()
                    n, head = len(raw), bytearray()
                    while n >= 0x80:
                        head.append(n & 0x7F | 0x80)
                        n >>= 7
                    raw = bytes([*head, n]) + raw
                elif isinstance(_num(v), int) and kind in _NUMBERS:
                    n = _SIZE.get(_ELEM.get(kind, "i4"), 4)
                    raw = (_num(v) & (1 << 8 * n) - 1).to_bytes(n, "little")
                elif isinstance(_num(v), float):
                    raw = struct.pack("<f" if kind == "System.Single" else "<d", _num(v))
                else:
                    raise EmuError("BinaryWriter.Write of an unknown value")
                d, pos = s0.st["data"], s0.st["pos"]
                d[pos:pos + len(raw)] = raw
                s0.st["pos"] = pos + len(raw)
                return None
            if short == "ReadBytes" and isinstance(s0, Obj) and s0.type == "Stream":
                d, pos = s0.st["data"], s0.st["pos"]
                chunk = bytes(d[pos:pos + max(0, _num(a[1]))])
                s0.st["pos"] = pos + len(chunk)
                out = Arr("u1", 0)
                out.data = bytearray(chunk)
                return out
            fmt = {"ReadInt32": "<i", "ReadUInt32": "<I", "ReadInt16": "<h", "ReadUInt16": "<H", "ReadInt64": "<q",
                   "ReadUInt64": "<Q", "ReadByte": "<B", "ReadBoolean": "<?", "ReadChar": "<B"}.get(short)
            if fmt and isinstance(s0, Obj) and s0.type == "Stream":
                d, pos = s0.st["data"], s0.st["pos"]
                n = struct.calcsize(fmt)
                if pos + n > len(d):
                    raise EmuError("end of stream")
                v = struct.unpack_from(fmt, bytes(d[pos:pos + n]))[0]
                s0.st["pos"] = pos + n
                return _i8(v) if fmt[-1] in "qQ" else int(v) if fmt[-1] == "?" else _i4(v)
            if short in ("ReadString", "Read7BitEncodedInt") and isinstance(s0, Obj) and s0.type == "Stream":
                d, pos, v, sh = s0.st["data"], s0.st["pos"], 0, 0
                while pos < len(d) and sh < 35:
                    b = d[pos]
                    pos, v, sh = pos + 1, v | (b & 0x7F) << sh, sh + 7
                    if not b & 0x80:
                        break
                if short != "ReadString":
                    s0.st["pos"] = pos
                    return _i4(v)
                s0.st["pos"] = pos + v
                return bytes(d[pos:pos + v]).decode("utf-8", "replace")
            if short == "ReadToEnd" and isinstance(s0, Obj) and s0.type == "Stream":
                d, pos = s0.st["data"], s0.st["pos"]
                s0.st["pos"] = len(d)
                return bytes(d[pos:]).decode("utf-8", "replace")
            if short in ("Close", "Dispose"):
                return None
        if typ in ("System.IO.Compression.DeflateStream", "System.IO.Compression.GZipStream"):
            if not new:
                return self.stream_call(short, a, False)
            src = a[0] if a else None
            if not isinstance(src, Obj) or "data" not in src.st or len(a) < 2 or _num(a[1]) != 0:
                return OPQ                                # compressing, or something that is not here
            raw = _expanded(bytes(src.st["data"][src.st["pos"]:]))
            if raw is None:
                raise EmuError("throw (compressed data)")
            src.st["pos"] = len(src.st["data"])
            return Obj("Stream", data=bytearray(raw), pos=0)
        if typ in ("System.IO.MemoryStream", "System.IO.Stream", "System.IO.BinaryReader"):
            if new and self.streams is not None and len(self.streams) < 16:
                self.streams += [bytes(x.data) for x in a if isinstance(x, Arr) and x.kind == "u1" and 64 <= len(x.data) <= 1 << 24]
            return self.stream_call(short, a, new)
        if name == "System.Reflection.Assembly::Load" and a and isinstance(a[0], Arr) and a[0].kind == "u1":
            if bytes(a[0].data) not in self.assemblies:
                self.assemblies.append(bytes(a[0].data))
                self._adopt(self.assemblies[-1])
            return Obj("Assembly")
        if name in ("System.Reflection.Assembly::GetCallingAssembly", "System.Reflection.Assembly::GetExecutingAssembly",
                    "System.Reflection.Assembly::GetEntryAssembly"):
            return self.this_assembly                  # ConfuserEx's getters check the caller is the module itself
        if short in ("GetRuntimeTypeHandleFromMetadataToken", "ResolveTypeHandle") and typ == "System.ModuleHandle":
            tok = _num(a[-1])
            if isinstance(tok, int) and tok >> 24 in (0x01, 0x02, 0x1B):
                t = type("T", (), {"table": tok >> 24, "rid": tok & 0xFFFFFF})()
                return ("type", self.type_name(t), t.table, t.rid)
            return OPQ
        if short in ("GetRuntimeFieldHandleFromMetadataToken", "ResolveFieldHandle") and typ == "System.ModuleHandle":
            tok = _num(a[-1])
            return ("field", tok & 0xFFFFFF) if isinstance(tok, int) else OPQ
        got = self.runtime_call(typ, short, a, new)
        if got is not _NOPE:
            return got
        if name == "System.Nullable::GetUnderlyingType":
            return None
        if short in ("Equals", "op_Equality", "op_Inequality", "ReferenceEquals") and len(a) == 2 and (typ in (
                "System.Object", "System.Type") or typ.startswith("System.Reflection.")):
            same = a[0] is a[1] or (isinstance(a[0], (int, str)) and a[0] == a[1])
            if all(isinstance(x, Obj) and x.type == "Type" for x in a):
                same = same or a[0].st.get("name") == a[1].st.get("name") not in ("?", None)
            elif all(isinstance(x, Obj) and x.type in ("MethodInfo", "FieldInfo") for x in a):
                same = same or a[0].type == a[1].type and a[0].st == a[1].st
            return int(same) if short != "op_Inequality" else int(not same)
        if short in ("ResolveMethod", "ResolveField", "ResolveMember") and typ == "System.Reflection.Module":
            tok = _num(a[1]) if len(a) > 1 else 0
            if isinstance(tok, int):
                tb, r = (tok >> 24) & 0xFF, tok & 0xFFFFFF
                if tb == 0x06:
                    return Obj("MethodInfo", target=("def", r))
                if tb == 0x0A:
                    return Obj("MethodInfo", target=self.method_target(type("T", (), {"table": 0x0A, "rid": r})()))
                if tb == 0x04:
                    return Obj("FieldInfo", rid=r)
            return OPQ
        if name == "System.Reflection.FieldInfo::GetFieldFromHandle" and isinstance(a[0], tuple):
            return Obj("FieldInfo", rid=a[0][1])
        if short == "get_Name" and a and isinstance(a[0], Obj) and a[0].type == "FieldInfo":
            try:
                return str(self.t.Field[a[0].st["rid"] - 1].Name)
            except (IndexError, AttributeError):
                return OPQ
        if short == "SetValue" and a and isinstance(a[0], Obj) and a[0].type == "FieldInfo" and len(a) >= 3:
            self.statics[a[0].st["rid"]] = a[2]
            return None
        if short == "GetValue" and a and isinstance(a[0], Obj) and a[0].type == "FieldInfo":
            return self.statics.get(a[0].st["rid"], OPQ)
        if name == "System.Delegate::CreateDelegate":
            mi = next((x for x in a if isinstance(x, Obj) and x.type == "MethodInfo"), None)
            return Obj("delegate", target=mi.st["target"], bound=None) if mi else OPQ
        if short in ("Invoke", "DynamicInvoke") and a and isinstance(a[0], Obj) and a[0].type in ("MethodInfo", "delegate"):
            rest = a[1:]
            if a[0].type == "MethodInfo" and len(rest) in (1, 2, 5) and a[0].st.get("target"):    # MethodBase.Invoke(obj, …, object[], …)
                arr = next((x for x in rest[1:] if isinstance(x, Arr)), rest[0] if len(rest) == 1 else None)
                params = list(arr.data) if isinstance(arr, Arr) else []
                target = a[0].st["target"]
                _ret, kinds, owner = self.target_types(target)
                params = [Ref(arr, n) if n < len(kinds) and kinds[n].endswith("&") and not isinstance(v, Ref) else v
                          for n, v in enumerate(params)]
                if len(rest) == 1 or (target[0] == "def" and self.owners.get(target[1], "").endswith("::.ctor") and rest[0] is None):
                    if target[0] == "def":                          # ConstructorInfo.Invoke(object[])
                        o = Obj(owner)
                        self.call_def(target[1], [o, *params], 1)
                        return o
                    return self.extern(target[1][0], params, True)
                return self.box_as(self.invoke(target, rest[0], params, 1), _ret)
            params = list(rest[0].data) if len(rest) == 1 and isinstance(rest[0], Arr) else list(rest)
            return self.invoke(a[0].st["target"], a[0].st.get("bound"), params, 1)
        if name == "System.Convert::FromBase64String" and a and isinstance(a[0], str):
            import base64 as _b64
            try:
                raw = _b64.b64decode(a[0] + "=" * (-len(a[0]) % 4))
            except ValueError:
                return OPQ
            out = Arr("u1", 0)
            out.data = bytearray(raw)
            return out
        if name == "System.Reflection.Assembly::GetName" and a and a[0] is self.this_assembly:
            return Obj("AssemblyName")
        if short == "get_EntryPoint" and typ == "System.Reflection.Assembly":
            tok = int(getattr(self.pe.net.struct, "EntryPointTokenOrRva", 0) or 0)
            return Obj("MethodInfo", target=("def", tok & 0xFFFFFF)) if tok >> 24 == 0x06 else None
        if typ == "System.Reflection.AssemblyName" and a and isinstance(a[0], Obj) and a[0].type == "AssemblyName":
            row = (self.t.Assembly or [None])[0] if getattr(self.t, "Assembly", None) else None
            if short in ("GetPublicKeyToken", "GetPublicKey"):
                pk = bytes(getattr(getattr(row, "PublicKey", None), "value", None) or b"")
                out = Arr("u1", 0)
                if pk and short == "GetPublicKeyToken":
                    import hashlib
                    pk = hashlib.sha1(pk).digest()[-8:][::-1]  # noqa: S324  (how .NET names a key)
                out.data = bytearray(pk)
                return out
            if short in ("get_Name", "get_FullName"):
                return str(getattr(row, "Name", "") or "")
        if name == "System.Environment::FailFast":
            raise _Stop("FailFast")
        if name == "System.Object::.ctor":
            return None
        if typ == "System.Text.StringBuilder" or (short == "ToString" and a and isinstance(a[0], Obj)
                                                  and a[0].type == "StringBuilder"):
            got = self.builder_call(short, a, new)
            if got is not _NOPE:
                return got
        self.unknown_calls[name] = self.unknown_calls.get(name, 0) + 1
        return Obj(typ) if new else OPQ

    def runtime_call(self, typ: str, short: str, a: list[Any], new: bool) -> Any:  # noqa: C901, PLR0911, PLR0912
        """Pointers, handles, interlocked operations and the methods of the plain numbers."""
        if typ == "System.Threading.Interlocked" and a and isinstance(a[0], Ref):
            old = a[0].get()
            if short == "CompareExchange" and len(a) == 3:
                if _cmp("eq", old, a[2]):
                    a[0].set(a[1])
                return old
            if short == "Exchange" and len(a) == 2:
                a[0].set(a[1])
                return old
            if short in ("Increment", "Decrement") and isinstance(_num(old), int):
                v = _arith("add", _num(old), 1 if short == "Increment" else -1)
                a[0].set(v)
                return v
            return _NOPE
        if typ == "System.Runtime.InteropServices.GCHandle":
            handles = self.__dict__.setdefault("_handles", {})
            if short == "Alloc" and a:
                h = Obj("GCHandle", target=a[0], id=0x10000 + 8 * len(handles))
                handles[h.st["id"]] = h
                return h
            if short in ("ToIntPtr", "op_Explicit") and a and isinstance(a[0], Obj) and a[0].type == "GCHandle":
                return a[0].st["id"]
            if short in ("FromIntPtr", "op_Explicit") and a and isinstance(_num(a[0]), int):
                return handles.get(_num(a[0]), OPQ)
            h = a[0].get() if a and isinstance(a[0], Ref) else a[0] if a else None
            if isinstance(h, Obj) and h.type == "GCHandle":
                if short == "get_Target":
                    return h.st["target"]
                if short == "set_Target":
                    h.st["target"] = a[1]
                return 1 if short == "get_IsAllocated" else None
            return _NOPE
        if typ in ("System.IntPtr", "System.UIntPtr"):
            if short == "get_Size":
                return 8
            if short == ".ctor":
                v = _i8(_num(a[-1])) if isinstance(_num(a[-1]), int) else _pointer(a[-1])
                if not new and a and isinstance(a[0], Ref):
                    a[0].set(v)
                    return None
                return v
            if short in ("op_Explicit", "ToInt64", "ToInt32", "ToPointer", "ToUInt64", "ToUInt32") and len(a) == 1:
                v = _num(a[0].get() if isinstance(a[0], Ref) and not isinstance(a[0].box, Arr) else a[0])
                return v if not isinstance(v, int) else _i4(v) if short.endswith("32") else _i8(v)
            if short in ("op_Equality", "op_Inequality") and len(a) == 2:
                return int(_cmp("eq" if short == "op_Equality" else "ne", a[0], a[1]))
            if short in ("op_Addition", "Add", "op_Subtraction", "Subtract") and len(a) == 2:
                return _arith("add" if "Add" in short else "sub", _i8(_num(a[0])), _i8(_num(a[1])))
        if typ == "System.Runtime.InteropServices.Marshal" and a:
            got = self.marshal(short, a)
            if got is not _NOPE:
                return got
        if typ in _NUMBERS and a:
            v = _num(a[0].get() if isinstance(a[0], Ref) else a[0])
            if short in ("CompareTo", "Equals") and len(a) == 2 and isinstance(v, (int, float)):
                w = _num(a[1])
                if not isinstance(w, (int, float)):
                    return 0 if short == "Equals" else 1
                return int(v == w) if short == "Equals" else (v > w) - (v < w)
            if short == "GetHashCode" and isinstance(v, int):
                return _i4(v ^ v >> 32) if isinstance(v, I8) else _i4(v)
            if short == "ToString" and len(a) == 1 and isinstance(v, int):
                return chr(v & 0xFFFF) if typ == "System.Char" else ("True" if v else "False") if typ == "System.Boolean" else str(v)
        if typ == "System.Array" and short == "Clear" and a and isinstance(a[0], Arr):
            at, n = (_num(a[1]), _num(a[2])) if len(a) == 3 else (0, len(a[0].data))
            for i in range(at, min(at + n, len(a[0].data))):
                a[0].data[i] = None if a[0].kind == "ref" else 0
            return None
        if short == "GetEnumerator" and a:
            v = a[0].get() if isinstance(a[0], Ref) else a[0]
            items = self._listed(v)
            return Obj("Enumerator", items=items, pos=-1) if items is not None else _NOPE
        if a and short in ("MoveNext", "get_Current", "Dispose", "Reset"):
            v = a[0].get() if isinstance(a[0], Ref) else a[0]
            if isinstance(v, Obj) and v.type == "Enumerator":
                if short == "MoveNext":
                    v.st["pos"] += 1
                    return int(v.st["pos"] < len(v.st["items"]))
                if short == "get_Current":
                    return v.st["items"][v.st["pos"]]
                return None
            return None if short == "Dispose" else _NOPE
        if typ.startswith("System.Collections.") and a:
            v = a[0].get() if isinstance(a[0], Ref) else a[0]
            if isinstance(v, Arr):
                if short in ("get_Count", "get_Length"):
                    return len(v.data)
                if short == "get_Item":
                    return _elem_get(v, a[1], "ref")
                if short == "set_Item":
                    _elem_set(v, a[1], a[2])
                    return None
                if short == "CopyTo" and isinstance(a[1], Arr):
                    at = _num(a[2])
                    a[1].data[at:at + len(v.data)] = v.data
                    return None
                if short == "get_IsReadOnly":
                    return 1
            if isinstance(v, Obj) and v.type == "List" and not typ.endswith(("List`1", "ArrayList")):
                return self.list_call(short, [v, *a[1:]], False)
            if isinstance(v, Obj) and v.type == "Dict" and "I" in typ.rsplit(".", 1)[-1][:1]:
                return self.dict_call(short, [v, *a[1:]], False)
        if typ == "System.Lazy`1":
            if new:
                return Obj("Lazy", fn=next((x for x in a if isinstance(x, Obj) and x.type == "delegate"), None), has=False, v=None)
            z = a[0] if a else None
            if isinstance(z, Obj) and z.type == "Lazy" and short == "get_Value":
                if not z.st["has"] and z.st["fn"] is not None:
                    z.st["v"] = self.invoke(z.st["fn"].st.get("target"), z.st["fn"].st.get("bound"), [], 2)
                    z.st["has"] = True
                return z.st["v"]
            return _NOPE
        if typ == "System.Linq.Enumerable" and a:
            return self.linq(short, a)
        if typ == "System.Reflection.Assembly" and short in ("get_Location", "get_CodeBase"):
            return ""
        if short == "MakeByRefType" and a and isinstance(a[0], Obj) and a[0].type == "Type":
            return self.make_type(str(a[0].st.get("name", "?")) + "&")
        return _NOPE

    def marshal(self, short: str, a: list[Any]) -> Any:  # noqa: PLR0911
        """``Marshal`` over addresses of its own arrays and blocks."""
        if short in ("AllocCoTaskMem", "AllocHGlobal") and isinstance(_num(a[0]), int):
            return Ptr(Arr("u1", max(0, _num(a[0]))), 0)
        if short in ("FreeCoTaskMem", "FreeHGlobal"):
            return None
        if short == "UnsafeAddrOfPinnedArrayElement" and isinstance(a[0], Arr):
            return Ptr(a[0], _num(a[1]) * _SIZE.get(a[0].kind, 8))
        p = _pointer(a[0])
        width = {"Byte": 1, "Int16": 2, "Int32": 4, "Int64": 8, "IntPtr": 8}.get(short.replace("Read", "").replace("Write", ""))
        if isinstance(p, Ptr) and width and short.startswith(("Read", "Write")):
            has_off = len(a) == (2 if short.startswith("Read") else 3)
            q = Ptr(p.arr, p.off + (_num(a[1]) if has_off else 0))
            if short.startswith("Read"):
                return q.read({1: "u1", 2: "i2", 4: "i4", 8: "i8"}[width])
            q.write(a[-1], width)
            return None
        if short == "Copy" and len(a) == 4:
            src, dst = _pointer(a[0]), _pointer(a[1])
            if isinstance(src, Arr) and isinstance(_pointer(a[2]), Ptr):             # Copy(array, start, address, count)
                q, w = _pointer(a[2]), _SIZE.get(src.kind, 1)
                raw = arr_bytes(src)[_num(a[1]) * w:(_num(a[1]) + _num(a[3])) * w]
                arr_set_bytes(q.arr, q.off, raw)
                return None
            if isinstance(src, Ptr) and isinstance(dst, Arr):                        # Copy(address, array, start, count)
                w = _SIZE.get(dst.kind, 1)
                raw = arr_bytes(src.arr)[src.off:src.off + _num(a[3]) * w]
                arr_set_bytes(dst, _num(a[2]) * w, raw)
                return None
        return _NOPE

    def _listed(self, v: Any) -> list[Any] | None:
        """The items of an array, a list or what LINQ gave; None for anything else."""
        if isinstance(v, Arr):
            return list(v.data) if v.kind == "u1" else [_load_as(x, v.kind) for x in v.data]
        if isinstance(v, Obj) and v.type in ("List", "Enumerator"):
            return list(v.st["items"])
        if isinstance(v, str):
            return [ord(c) for c in v]
        if isinstance(v, Obj):                            # an iterator of its own: walked
            self._known()
            it = self.own_method("System.Collections.IEnumerable::GetEnumerator", [v])
            e = self.call_def(it, [v], 2) if it else v
            out: list[Any] = []
            for _ in range(100_000):
                step = self.own_method("System.Collections.IEnumerator::MoveNext", [e]) if isinstance(e, Obj) else None
                if not step:
                    return out if out else None
                if not _truthy(self.call_def(step, [e], 2)):
                    return out
                cur = self.own_method("System.Collections.IEnumerator::get_Current", [e])
                out.append(self.call_def(cur, [e], 2) if cur else OPQ)
        return None

    def linq(self, short: str, a: list[Any]) -> Any:  # noqa: PLR0911
        items = self._listed(a[0])
        if items is None:
            return _NOPE
        kind, name = (a[0].kind, a[0].t) if isinstance(a[0], Arr) else ("ref", "")

        def fn(*xs: Any) -> Any:
            f = a[-1]
            return self.invoke(f.st.get("target"), f.st.get("bound"), list(xs), 2) if isinstance(f, Obj) else OPQ
        if short == "ToArray":
            if not name:
                kinds = {type(x) for x in items}
                kind = "i4" if items and kinds == {int} else "ref"
            out = Arr(kind, len(items), name)
            if kind == "u1" and len(items) > 4096:                          # a whole program, in one go
                try:
                    out.data[:] = bytes(items)
                    return out
                except (TypeError, ValueError):
                    pass
            for i, x in enumerate(items):
                _elem_set(out, i, x)
            return out
        if short in ("ToList", "AsEnumerable", "Cast", "OfType"):
            return Obj("List", items=items)
        if short == "Select":
            return Obj("List", items=[fn(x) for x in items])
        if short == "Where":
            return Obj("List", items=[x for x in items if _truthy(fn(x))])
        if short in ("First", "FirstOrDefault", "Last", "LastOrDefault"):
            if len(a) > 1:
                items = [x for x in items if _truthy(fn(x))]
            return (items[0] if short.startswith("First") else items[-1]) if items else None
        if short == "Any":
            return int(bool(items) if len(a) == 1 else any(_truthy(fn(x)) for x in items))
        if short == "All":
            return int(all(_truthy(fn(x)) for x in items))
        if short == "Count":
            return len(items) if len(a) == 1 else sum(_truthy(fn(x)) for x in items)
        if short in ("Skip", "Take"):
            n = max(0, _num(a[1]))
            return Obj("List", items=items[n:] if short == "Skip" else items[:n])
        if short in ("Concat", "SequenceEqual"):
            other = self._listed(a[1])
            if other is None:
                return _NOPE
            return Obj("List", items=items + other) if short == "Concat" else int(items == other)
        if short == "Reverse":
            return Obj("List", items=items[::-1])
        if short in ("Max", "Min", "Sum") and len(a) == 1 and all(isinstance(x, (int, float)) for x in items):
            return {"Max": max, "Min": min, "Sum": sum}[short](items) if items else 0
        return _NOPE

    def box_as(self, v: Any, name: str) -> Any:
        if isinstance(v, int) and not isinstance(v, (bool, _Boxed, _Boxed8)) and (name in _NUMBERS or self.is_enum(name)):
            b = (_Boxed8 if isinstance(v, I8) else _Boxed)(v)
            b.t = name
            return b
        return v

    def create(self, name: str, args: list[Any]) -> Any:
        """``Activator.CreateInstance``: one of the assembly's own classes, or a plain value."""
        self._known()
        if name in _NUMBERS or self.is_enum(name):
            return self.box_as(I8(0) if name in _WIDE else 0, name)
        o = Obj(name)
        rid = self._short.get(name, {}).get((".ctor", len(args)))
        if rid:
            self.call_def(rid, [o, *args], 1)
        return o

    def builder_call(self, short: str, a: list[Any], new: bool) -> Any:  # noqa: PLR0911
        """``StringBuilder``: the text is kept as a list of pieces."""
        if new:
            return Obj("StringBuilder", parts=[a[0]] if a and isinstance(a[0], str) else [])
        sb = a[0] if a else None
        if not isinstance(sb, Obj) or sb.type != "StringBuilder":
            return _NOPE
        parts = sb.st["parts"]

        def text(v: Any) -> str | None:
            if isinstance(v, str):
                return v
            if isinstance(v, bool):
                return "True" if v else "False"
            if isinstance(v, int):
                return str(v)
            if isinstance(v, Arr) and v.kind in ("u2", "char"):
                return "".join(chr(_num(c) & 0xFFFF) for c in v.data)
            return None
        if short in ("Append", "AppendChar", "AppendLine"):
            v = a[1] if len(a) > 1 else ""
            t = chr(_num(v) & 0xFFFF) if short == "AppendChar" else text(v)
            if t is None:
                return _NOPE
            if short == "AppendChar" and len(a) > 2:
                t *= _num(a[2])
            parts.append(t + ("\r\n" if short == "AppendLine" else ""))
            return sb
        if short == "ToString":
            return "".join(parts)
        if short == "get_Length":
            return sum(len(x) for x in parts)
        if short == "Clear":
            parts.clear()
            return sb
        if short in ("Insert", "InsertChar") and len(a) > 2:
            t = chr(_num(a[2]) & 0xFFFF) if short == "InsertChar" else text(a[2])
            if t is None:
                return _NOPE
            cur = "".join(parts)
            i = _num(a[1])
            sb.st["parts"] = [cur[:i] + t + cur[i:]]
            return sb
        if short == "get_Chars":
            return ord("".join(parts)[_num(a[1])])
        return _NOPE

    def time_call(self, typ: str, short: str, a: list[Any], new: bool) -> Any:
        """DateTime / TimeSpan as days since 0001-01-01 (a kill date compares the clock with a fixed day:
        the clock answers the analysis time)."""
        import datetime as _dt
        if typ == "System.DateTime":
            if short in ("get_Now", "get_UtcNow", "get_Today"):
                return Obj("DateTime", t=_dt.datetime.now())
            if new and len(a) >= 3 and all(isinstance(_num(x), int) for x in a[:3]):
                try:
                    return Obj("DateTime", t=_dt.datetime(*[_num(x) for x in a[:6]]))
                except (ValueError, TypeError):
                    return OPQ
            if short == "op_Subtraction" and all(isinstance(x, Obj) and x.type == "DateTime" for x in a):
                return Obj("TimeSpan", d=a[0].st["t"] - a[1].st["t"])
            if short in ("op_GreaterThan", "op_LessThan", "op_GreaterThanOrEqual", "op_LessThanOrEqual") and all(
                    isinstance(x, Obj) and x.type == "DateTime" for x in a):
                x, y = a[0].st["t"], a[1].st["t"]
                return int({"op_GreaterThan": x > y, "op_LessThan": x < y,
                            "op_GreaterThanOrEqual": x >= y, "op_LessThanOrEqual": x <= y}[short])
            if short in ("get_Year", "get_Month", "get_Day") and a and isinstance(a[0], Obj) and a[0].type == "DateTime":
                return getattr(a[0].st["t"], short[4:].lower())
        if typ == "System.TimeSpan" and a and isinstance(a[0], Obj) and a[0].type == "TimeSpan":
            d = a[0].st["d"]
            if short == "get_Days":
                return d.days
            if short == "get_TotalDays":
                return d.total_seconds() / 86400
            if short == "get_TotalSeconds":
                return d.total_seconds()
        return _NOPE

    def string_call(self, short: str, a: list[Any]) -> Any:
        s = a[0] if a else None
        if short == "Intern" or short == "IsInterned":
            return s
        if short == "get_Length" and isinstance(s, str):
            return len(s)
        if short == "get_Chars" and isinstance(s, str):
            return ord(s[_num(a[1])])
        if short == "Concat":
            parts = a[0].data if len(a) == 1 and isinstance(a[0], Arr) else a
            if all(isinstance(p, str) or p is None for p in parts):
                return "".join(p or "" for p in parts)
            return OPQ
        if short == "Equals" and len(a) == 3 and all(isinstance(x, str) or x is None for x in a[:2]):   # with a StringComparison
            return int(a[0] == a[1] or (_num(a[2]) in (1, 3, 5) and None not in a[:2] and a[0].lower() == a[1].lower()))
        if short in ("op_Equality", "Equals") and len(a) == 2:
            return 1 if isinstance(a[0], str) and a[0] == a[1] else 0
        if short == "op_Inequality" and len(a) == 2:
            return 0 if isinstance(a[0], str) and a[0] == a[1] else 1
        if short == "Substring" and isinstance(s, str):
            i = _num(a[1])
            return s[i:i + _num(a[2])] if len(a) > 2 else s[i:]
        if short == "Split" and isinstance(s, str) and len(a) >= 2:
            seps_v, opts = a[1], (a[2] if len(a) > 2 and isinstance(a[2], int) else 0)
            if len(a) > 2 and isinstance(a[2], int) and len(a) == 4:   # Split(seps, count, options)
                opts = a[3] if isinstance(a[3], int) else 0
            if isinstance(seps_v, int):
                seps = [chr(seps_v & 0xFFFF)]
            elif isinstance(seps_v, str):
                seps = [seps_v]
            elif isinstance(seps_v, Arr):
                seps = [chr(x & 0xFFFF) if isinstance(x, int) else x for x in seps_v.data]
                if any(not isinstance(x, str) for x in seps):
                    return OPQ
            elif seps_v is None:
                seps = []
            else:
                return OPQ
            seps = [x for x in seps if x] or [" ", "\t", "\n", "\r"]
            parts = re.split("|".join(re.escape(x) for x in sorted(seps, key=len, reverse=True)), s)
            if opts & 1:
                parts = [x for x in parts if x]
            out = Arr("ref", 0)
            out.data = parts
            return out
        if short == "Replace" and isinstance(s, str) and len(a) == 3:
            x, y = a[1], a[2]
            if isinstance(x, int) and isinstance(y, int):                  # Replace(char, char)
                return s.replace(chr(x & 0xFFFF), chr(y & 0xFFFF))
            if isinstance(x, str) and (isinstance(y, str) or y is None):
                return s.replace(x, y or "") if x else s
            return OPQ
        if short in ("ToUpper", "ToLower", "ToUpperInvariant", "ToLowerInvariant", "Trim") and isinstance(s, str):
            return s.upper() if "Upper" in short else s.lower() if "Lower" in short else s.strip()
        if short in ("IndexOf", "LastIndexOf", "Contains") and isinstance(s, str) and len(a) > 1 and (isinstance(a[1], int) or isinstance(a[1], str) and a[1]):
            what = chr(a[1] & 0xFFFF) if isinstance(a[1], int) else a[1]
            at = _num(a[2]) if len(a) > 2 and not isinstance(a[2], _Boxed) else None
            if short == "Contains":
                return int(what in s)
            if short == "LastIndexOf":
                return s.rfind(what) if at is None else s.rfind(what, 0, at + 1)
            # (text, StringComparison) and (text, start): a comparison is a number under 6, like a start
            return s.find(what, at if at is not None and (isinstance(a[1], int) or len(a) > 3) else 0)
        if short in ("Contains", "StartsWith", "EndsWith", "IndexOf") and isinstance(s, str) and isinstance(a[1], str):
            if short == "IndexOf":
                return s.find(a[1])
            return int({"Contains": a[1] in s, "StartsWith": s.startswith(a[1]), "EndsWith": s.endswith(a[1])}[short])
        if short == "IsNullOrEmpty":
            return int(not s)
        if short == "ToCharArray" and isinstance(s, str):
            out = Arr("u2", len(s))
            out.data = [ord(c) for c in s]
            return out
        if short == ".ctor" and a and isinstance(a[0], Arr) and a[0].kind in ("u2", "i2"):
            chars = a[0].data[_num(a[1]):_num(a[1]) + _num(a[2])] if len(a) == 3 else a[0].data
            return "".join(chr(c & 0xFFFF) for c in chars)
        if short == ".ctor" and len(a) == 2 and isinstance(_num(a[0]), int) and isinstance(_num(a[1]), int):
            return chr(_num(a[0]) & 0xFFFF) * min(_num(a[1]), MAX_ARRAY)          # new string(char, count)
        return OPQ

    def type_call(self, short: str, a: list[Any]) -> Any:
        ty = a[0].st
        if short in ("GetFields", "GetMethods") and ty.get("table") == 0x02:
            td = self.t.TypeDef[ty["rid"] - 1]
            out = Arr("ref", 0)
            if short == "GetFields":
                frid = getattr(self, "_frid", None) or {id(f): i for i, f in enumerate(self.t.Field or [], 1)}
                self._frid = frid
                out.data = [Obj("FieldInfo", rid=frid[id(fr.row)]) for fr in td.FieldList or [] if id(fr.row) in frid]
            else:
                mrid = {id(m): i for i, m in enumerate(self.t.MethodDef or [], 1)}
                out.data = [Obj("MethodInfo", target=("def", mrid[id(mr.row)])) for mr in td.MethodList or []
                            if id(mr.row) in mrid]
            return out
        if short == "get_Module":
            return Obj("Module")
        if short == "get_Assembly":
            return self.this_assembly
        if short == "GetConstructor":
            kinds = next((x for x in a[1:] if isinstance(x, Arr)), None)
            n = len(kinds.data) if kinds else 0
            if ty.get("table") == 0x02:
                for mr in self.t.TypeDef[ty["rid"] - 1].MethodList or []:
                    if str(mr.row.Name) == ".ctor" and sig_shape(bytes(mr.row.Signature.value or b""))[1] == n:
                        return Obj("MethodInfo", target=("def", self.def_rid[id(mr.row)]))
                return None
            return Obj("MethodInfo", target=("ref", (f"{ty.get('name', '?')}::.ctor", True, n, True)))
        if short == "GetMethod" and len(a) > 1 and isinstance(a[1], str):
            if ty.get("table") == 0x02:
                for mr in self.t.TypeDef[ty["rid"] - 1].MethodList or []:
                    if str(mr.row.Name) == a[1] and id(mr.row) in self.def_rid:
                        return Obj("MethodInfo", target=("def", self.def_rid[id(mr.row)]))
                return None
            kinds = next((x for x in a[2:] if isinstance(x, Arr)), None)
            return Obj("MethodInfo", target=("ref", (f"{ty.get('name', '?')}::{a[1]}", False, len(kinds.data) if kinds else 0, False)))
        if short == "get_Name":
            return _ROW.sub("", str(ty.get("name", "?"))).rsplit(".", 1)[-1]
        if short == "get_FullName":
            return _ROW.sub("", str(ty.get("name", "?")))
        if short in ("GetGenericArguments", "GetInterfaces"):
            return Arr("ref", 0)
        nm = str(ty.get("name", "?"))
        self._known()
        if short == "get_IsValueType":
            return int(nm in _NUMBERS or nm in self._values or self.is_enum(nm))
        if short == "get_IsEnum":
            return int(self.is_enum(nm))
        if short == "get_IsPrimitive":
            return int(nm in _NUMBERS)
        if short == "get_IsByRef":
            return int(nm.endswith("&"))
        if short == "get_IsPointer":
            return int(nm.endswith("*"))
        if short == "get_IsArray":
            return int(nm.endswith("]"))
        if short in ("get_IsGenericType", "get_IsGenericTypeDefinition", "get_ContainsGenericParameters", "get_IsGenericParameter",
                     "get_IsInterface"):
            return 0
        if short == "GetElementType":
            return self.make_type(nm[:-2] if nm.endswith("[]") else nm[:-1]) if nm[-1:] in "&*]" else None
        if short == "get_BaseType":
            up = self._parent.get(nm)
            return self.make_type(up) if up else None
        if short in ("IsAssignableFrom", "IsSubclassOf") and isinstance(a[1], Obj) and a[1].type == "Type":
            other = str(a[1].st.get("name", "?"))
            up, down = (nm, other) if short == "IsAssignableFrom" else (other, nm)
            return int(up == "System.Object" or self._is_a(down, up)) if short == "IsAssignableFrom" or up != down else 0
        if short == "IsInstanceOfType":
            return int(self._is_a(self.type_of(a[1]), nm) or nm == "System.Object")
        return _NOPE

    def member_call(self, short: str, a: list[Any]) -> Any:
        m = a[0]
        if m.type == "FieldInfo":
            rid = m.st["rid"]
            if short == "get_MetadataToken":
                return _i4(0x04000000 | rid)
            if short == "get_FieldType":
                try:
                    return self.make_type(self.sig_type(bytes(self.t.Field[rid - 1].Signature.value or b""), 1)[0])
                except (IndexError, AttributeError):
                    return Obj("Type", name="?")
            if short == "get_IsStatic":
                return int(bool(self.t.Field[rid - 1].Flags.fdStatic))
            if short == "get_DeclaringType":
                self._known()
                return self.make_type(self._field_owner.get(rid, "?"))
            if short == "get_Name":
                try:
                    return str(self.t.Field[rid - 1].Name)
                except (IndexError, AttributeError):
                    return OPQ
            if short == "SetValue" and len(a) >= 3:
                if isinstance(a[1], (Obj, Ref)):
                    self.set_field(a[1], rid, a[2])
                else:
                    self.statics[rid] = a[2]
                return None
            if short == "GetValue":
                if len(a) > 1 and isinstance(a[1], (Obj, Ref)):
                    return self.get_field(a[1], rid)
                return self.load_static(type("T", (), {"table": 0x04, "rid": rid})())
            return _NOPE
        kind, t = m.st.get("target") or (None, None)
        if short == "get_IsStatic":
            if kind == "def":
                return int(bool(self.t.MethodDef[t - 1].Flags.mdStatic))
            return int(not (kind == "ref" and t[1]))
        if short == "get_MetadataToken" and kind == "def":
            return _i4(0x06000000 | t)
        if short == "GetParameters" and kind in ("def", "ref"):
            out = Arr("ref", 0)
            out.data = [Obj("Param", type=nm) for nm in self.target_types((kind, t))[1]]
            return out
        if short == "get_DeclaringType":
            return self.make_type(self.target_types((kind, t))[2])
        if short == "get_ReturnType":
            return self.make_type(self.target_types((kind, t))[0])
        if short == "get_IsConstructor" and kind in ("def", "ref"):
            return int((self.owners.get(t, "") if kind == "def" else t[0]).endswith("::.ctor"))
        if short == "get_IsVirtual" and kind == "def":
            return int(bool(self.t.MethodDef[t - 1].Flags.mdVirtual))
        if short == "get_Name" and kind in ("def", "ref"):
            return (self.owners.get(t, "?") if kind == "def" else t[0]).split("::")[-1]
        return _NOPE

    def resources(self) -> dict[str, bytes]:
        """The assembly's embedded managed resources by name (``GetManifestResourceStream``)."""
        if getattr(self, "_res", None) is not None:
            return self._res
        self._res = {}
        try:
            n = self.pe.net
            rva = int(getattr(n.struct, "ResourcesRva", 0) or 0)
            for m in self.t.ManifestResource or []:
                if m.Implementation or not rva:
                    continue
                at = rva + int(m.Offset or 0)
                ln = int.from_bytes(self.pe.get_data(at, 4), "little")
                if 0 < ln <= MAX_ARRAY:
                    self._res[str(m.Name)] = bytes(self.pe.get_data(at + 4, ln))
        except Exception:  # noqa: BLE001
            pass
        return self._res

    def _resolve(self, name: str) -> None:
        """A resource the assembly does not have: its own handler is asked, once, as the runtime does."""
        todo, self.resolvers = self.resolvers, []
        for d in todo:
            if d.type == "delegate" and d.st.get("target"):
                self.invoke(d.st["target"], d.st.get("bound"), [None, Obj("System.ResolveEventArgs", name=name)], 1)

    def _adopt(self, data: bytes) -> None:
        """An assembly it loads that has only resources (what ``ResourceResolve`` / ``AssemblyResolve`` hand back): they
        are found from now on where the program looks for them."""
        import dnfile
        if data[:2] != b"MZ" or len(self.assemblies) > 8:
            return
        try:
            pe = dnfile.dnPE(data=data)
            inner = Emu(pe)
            if len(inner.t.MethodDef or []) == 0:
                res = self.resources()
                for name, raw in inner.resources().items():
                    res.setdefault(name, raw)
            pe.close()
        except Exception:  # noqa: BLE001  (not an assembly)
            return

    def dict_call(self, short: str, a: list[Any], new: bool) -> Any:
        if new:
            return Obj("Dict", items={})
        d = a[0] if a else None
        if not isinstance(d, Obj) or d.type != "Dict":
            return OPQ
        items = d.st["items"]

        def key(k: Any) -> Any:
            return k if isinstance(k, (int, str, float)) or k is None else id(k)
        if short in ("Add", "set_Item", "TryAdd"):
            items[key(a[1])] = a[2]
            return 1 if short == "TryAdd" else None
        if short == "get_Item":
            return items.get(key(a[1]), None)
        if short in ("ContainsKey", "Contains"):
            return int(key(a[1]) in items)
        if short == "TryGetValue":
            k = key(a[1])
            if isinstance(a[2], Ref):
                a[2].set(items.get(k))
            return int(k in items)
        if short == "Remove":
            return int(items.pop(key(a[1]), _NOPE) is not _NOPE)
        if short == "get_Count":
            return len(items)
        if short == "Clear":
            items.clear()
            return None
        return OPQ

    def crypto_call(self, typ: str, short: str, a: list[Any], new: bool) -> Any:  # noqa: C901, PLR0911, PLR0912
        """The framework's symmetric ciphers, hashes and key derivation, done with Python's own: AES /
        Rijndael / DES / TripleDES / RC2 (key, IV, mode, padding, ``TransformFinalBlock``,
        ``CryptoStream``), MD5 / SHA-1 / SHA-256 / SHA-512, ``Rfc2898DeriveBytes``, ``PasswordDeriveBytes``."""
        import hashlib as _hl
        algos = {"Aes": "aes", "AesManaged": "aes", "AesCryptoServiceProvider": "aes", "AesCng": "aes",
                 "Rijndael": "aes", "RijndaelManaged": "aes", "DES": "des", "DESCryptoServiceProvider": "des",
                 "TripleDES": "3des", "TripleDESCryptoServiceProvider": "3des", "TripleDESCng": "3des"}
        hashes = {"MD5": "md5", "MD5CryptoServiceProvider": "md5", "SHA1": "sha1", "SHA1Managed": "sha1",
                  "SHA1CryptoServiceProvider": "sha1", "SHA256": "sha256", "SHA256Managed": "sha256",
                  "SHA256CryptoServiceProvider": "sha256", "SHA512": "sha512", "SHA512Managed": "sha512"}
        cls = typ.rsplit(".", 1)[-1]
        if not typ.startswith("System.Security.Cryptography"):
            return _NOPE
        if cls in algos and (new or short == "Create"):
            alg = algos[cls]
            return Obj("Cipher", alg=alg, key=b"", iv=b"\x00" * (8 if alg in ("des", "3des") else 16), mode=1, pad=2)
        if cls in hashes and (new or short == "Create"):
            return Obj("Hash", alg=hashes[cls])
        obj = a[0] if a else None
        if isinstance(obj, Obj) and obj.type == "Hash" and short == "ComputeHash":
            data = a[1]
            if not isinstance(data, Arr):
                return OPQ
            raw = arr_bytes(data)
            if len(a) == 4:
                raw = raw[_num(a[2]):_num(a[2]) + _num(a[3])]
            out = Arr("u1", 0)
            out.data = bytearray(_hl.new(obj.st["alg"], raw).digest())
            return out
        if cls in ("Rfc2898DeriveBytes", "PasswordDeriveBytes") and new:
            pwd = a[0]
            pw = pwd.encode() if isinstance(pwd, str) else arr_bytes(pwd) if isinstance(pwd, Arr) else b""
            salt = arr_bytes(a[1]) if len(a) > 1 and isinstance(a[1], Arr) else b""
            it = _num(a[2]) if len(a) > 2 and isinstance(_num(a[2]), int) else (1000 if cls.startswith("Rfc") else 100)
            return Obj("Derive", kind=cls, pw=pw, salt=salt, it=max(1, min(it, 1_000_000)), taken=0)
        if isinstance(obj, Obj) and obj.type == "Derive" and short == "GetBytes":
            n = _num(a[1])
            st = obj.st
            if st["kind"] == "Rfc2898DeriveBytes":
                full = _hl.pbkdf2_hmac("sha1", st["pw"], st["salt"], st["it"], st["taken"] + n)
            else:                                 # PasswordDeriveBytes (PBKDF1-like, SHA-1; the first 20 bytes)
                h = st["pw"] + st["salt"]
                for _ in range(st["it"]):
                    h = _hl.sha1(h).digest()
                full = h * ((st["taken"] + n) // len(h) + 1)
            out = Arr("u1", 0)
            out.data = bytearray(full[st["taken"]:st["taken"] + n])
            st["taken"] += n
            return out
        if isinstance(obj, Obj) and obj.type == "Cipher":
            st = obj.st
            if short == "set_Key":
                st["key"] = arr_bytes(a[1]) if isinstance(a[1], Arr) else b""
                return None
            if short == "set_IV":
                st["iv"] = arr_bytes(a[1]) if isinstance(a[1], Arr) else b""
                return None
            if short == "set_Mode":
                st["mode"] = _num(a[1])
                return None
            if short == "set_Padding":
                st["pad"] = _num(a[1])
                return None
            if short in ("get_Key", "get_IV"):
                out = Arr("u1", 0)
                out.data = bytearray(st["key" if short == "get_Key" else "iv"])
                return out
            if short in ("set_KeySize", "set_BlockSize", "set_FeedbackSize", "Clear", "Dispose"):
                return None
            if short in ("CreateDecryptor", "CreateEncryptor"):
                key = arr_bytes(a[1]) if len(a) > 2 and isinstance(a[1], Arr) else st["key"]
                iv = arr_bytes(a[2]) if len(a) > 2 and isinstance(a[2], Arr) else st["iv"]
                return Obj("Transform", alg=st["alg"], key=key, iv=iv, mode=st["mode"], pad=st["pad"],
                           dec=short == "CreateDecryptor")
        if isinstance(obj, Obj) and obj.type == "Transform" and short == "TransformFinalBlock":
            raw = arr_bytes(a[1])[_num(a[2]):_num(a[2]) + _num(a[3])]
            out = Arr("u1", 0)
            out.data = bytearray(_cipher(obj.st, raw))
            return out
        if cls == "CryptoStream" and new:
            return Obj("CryptoStream", inner=a[0], tf=a[1], mode=_num(a[2]), buf=bytearray(), out=None, pos=0)
        if isinstance(obj, Obj) and obj.type == "CryptoStream":
            st = obj.st
            tf = st["tf"].st if isinstance(st["tf"], Obj) else None
            if short == "Write" and tf is not None:
                st["buf"] += arr_bytes(a[1])[_num(a[2]):_num(a[2]) + _num(a[3])]
                return None
            if short in ("FlushFinalBlock", "Close", "Dispose", "Flush") and tf is not None and st["mode"] == 1:
                if st["out"] is None:
                    st["out"] = _cipher(tf, bytes(st["buf"]))
                    inner = st["inner"]
                    if isinstance(inner, Obj) and inner.type == "Stream":
                        d, pos = inner.st["data"], inner.st["pos"]
                        d[pos:pos + len(st["out"])] = st["out"]
                        inner.st["pos"] = pos + len(st["out"])
                return None
            if short in ("Read", "ReadByte") and tf is not None and st["mode"] == 0:
                if st["out"] is None:
                    inner = st["inner"]
                    src = bytes(inner.st["data"][inner.st["pos"]:]) if isinstance(inner, Obj) and inner.type == "Stream" else b""
                    st["out"] = _cipher(tf, src)
                    st["pos"] = 0
                if short == "ReadByte":
                    if st["pos"] >= len(st["out"]):
                        return -1
                    st["pos"] += 1
                    return st["out"][st["pos"] - 1]
                buf, off, cnt = a[1], _num(a[2]), _num(a[3])
                chunk = st["out"][st["pos"]:st["pos"] + cnt]
                if isinstance(buf, Arr):
                    arr_set_bytes(buf, off, chunk)
                st["pos"] += len(chunk)
                return len(chunk)
            if short == "CopyTo" and len(a) > 1 and isinstance(a[1], Obj) and a[1].type == "Stream":
                self.crypto_call(typ, "Read", [obj, Arr("u1", 0), 0, 0], False)
                rest = st["out"][st["pos"]:]
                d = a[1].st["data"]
                p0 = a[1].st["pos"]
                d[p0:p0 + len(rest)] = rest
                a[1].st["pos"] = p0 + len(rest)
                return None
            return None
        return _NOPE

    def list_call(self, short: str, a: list[Any], new: bool) -> Any:
        if new:
            return Obj("List", items=(self._listed(a[0]) or []) if a and isinstance(a[0], (Arr, Obj)) else [])
        lst = a[0] if a else None
        if not isinstance(lst, Obj) or lst.type != "List":
            return OPQ
        items = lst.st["items"]
        if short == "Add":
            if len(items) >= MAX_ARRAY:
                raise EmuError("list size")
            items.append(self.copied(a[1]))
            return None
        if short == "RemoveAt":
            i = _num(a[1])
            if not isinstance(i, int) or not 0 <= i < len(items):
                raise EmuError("throw (index of a list)")
            del items[i]
            return None
        if short == "RemoveRange":
            del items[_num(a[1]):_num(a[1]) + _num(a[2])]
            return None
        if short == "Insert":
            items.insert(_num(a[1]), self.copied(a[2]))
            return None
        if short in ("Contains", "IndexOf", "Remove"):
            i = next((n for n, x in enumerate(items) if x is a[1] or (isinstance(x, (int, str)) and x == a[1])), -1)
            if short == "Remove" and i >= 0:
                del items[i]
            return i if short == "IndexOf" else int(i >= 0)
        if short == "Reverse" and len(a) == 1:
            items.reverse()
            return None
        if short == "Sort":
            fn = a[1] if len(a) > 1 and isinstance(a[1], Obj) else None
            if len(items) > 1 and fn is not None and fn.st.get("target"):
                from functools import cmp_to_key
                items.sort(key=cmp_to_key(lambda x, y: _num(self.invoke(fn.st["target"], fn.st.get("bound"), [x, y], 1)) or 0))
            elif all(isinstance(x, (int, float)) for x in items) or all(isinstance(x, str) for x in items):
                items.sort()
            return None
        if short == "AddRange":
            items.extend(self._listed(a[1]) or [])
            return None
        if short == "CopyTo" and isinstance(a[1], Arr):
            at = _num(a[2]) if len(a) > 2 else 0
            for i, x in enumerate(items):
                _elem_set(a[1], at + i, x)
            return None
        if short == "ForEach" and isinstance(a[1], Obj):
            for x in list(items):
                self.invoke(a[1].st.get("target"), a[1].st.get("bound"), [x], 2)
            return None
        if short == "get_Count":
            return len(items)
        if short == "get_Item":
            return items[_num(a[1])]
        if short == "set_Item":
            items[_num(a[1])] = a[2]
            return None
        if short == "Clear":
            items.clear()
            return None
        if short == "ToArray":
            if all(isinstance(x, int) and 0 <= x < 256 for x in items):
                out = Arr("u1", 0)
                out.data = bytearray(items)
            else:
                out = Arr("ref", 0)
                out.data = list(items)
            return out
        return OPQ

    def stream_call(self, short: str, a: list[Any], new: bool) -> Any:
        if new:
            data = bytearray(bytes(a[0].data)) if a and isinstance(a[0], Arr) else bytearray()
            return Obj("Stream", data=data, pos=0)
        s = a[0] if a else None
        if isinstance(s, Obj) and s.type == "CryptoStream":
            return self.crypto_call("System.Security.Cryptography.CryptoStream", short, a, False)
        if not isinstance(s, Obj) or s.type != "Stream":
            return OPQ
        d, pos = s.st["data"], s.st["pos"]
        if short == "Read":
            buf, off, cnt = a[1], _num(a[2]), _num(a[3])
            chunk = bytes(d[pos:pos + cnt])
            if isinstance(buf, Arr):
                arr_set_bytes(buf, off, chunk)
            s.st["pos"] = pos + len(chunk)
            return len(chunk)
        if short == "ReadByte":
            if pos >= len(d):
                return -1
            s.st["pos"] = pos + 1
            return d[pos]
        if short == "Write":
            buf, off, cnt = a[1], _num(a[2]), _num(a[3])
            if isinstance(buf, Arr):
                chunk = arr_bytes(buf)[off:off + cnt]
                d[pos:pos + len(chunk)] = chunk
                s.st["pos"] = pos + len(chunk)
            return None
        if short == "WriteByte":
            d[pos:pos + 1] = bytes([_num(a[1]) & 0xFF])
            s.st["pos"] = pos + 1
            return None
        if short == "CopyTo" and len(a) > 1 and isinstance(a[1], Obj) and a[1].type == "Stream":
            to = a[1].st
            to["data"][to["pos"]:] = d[pos:]
            to["pos"], s.st["pos"] = len(to["data"]), len(d)
            return None
        if short == "get_Length":
            return _i8(len(d))
        if short == "get_Position":
            return _i8(pos)
        if short == "set_Position":
            s.st["pos"] = int(_num(a[1]))
            return None
        if short == "Seek":
            off, origin = int(_num(a[1])), _num(a[2])
            s.st["pos"] = off if origin == 0 else pos + off if origin == 1 else len(d) + off
            return _i8(s.st["pos"])
        if short == "ToArray":
            out = Arr("u1", 0)
            out.data = bytearray(d)
            return out
        return None


_NOPE = object()


def _expanded(raw: bytes) -> bytes | None:
    """Deflate, with or without the GZip / zlib wrapping, up to the size limit of an array."""
    import zlib
    for wbits in (-15, 31, 15):
        try:
            out = zlib.decompressobj(wbits).decompress(raw, MAX_ARRAY)
        except zlib.error:
            continue
        if out:
            return out
    return None


def _cipher(st: dict[str, Any], raw: bytes) -> bytes:
    """One ICryptoTransform: CipherMode 1 CBC / 2 ECB / 4 CFB; PaddingMode 1 None / 2 PKCS7 / 3 Zeros."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    try:
        from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
    except ImportError:
        TripleDES = algorithms.TripleDES  # noqa: N806
    alg, key, iv = st["alg"], st["key"], st["iv"]
    if alg == "aes":
        algo, block = algorithms.AES(key), 16
    elif alg == "3des":
        algo, block = TripleDES(key), 8
    else:
        algo, block = TripleDES(key * 3 if len(key) == 8 else key), 8         # single DES = 3DES with K1=K2=K3
    iv = (iv or b"\x00" * block)[:block].ljust(block, b"\x00")
    if st["mode"] == 4:
        try:
            from cryptography.hazmat.decrepit.ciphers.modes import CFB
        except ImportError:
            CFB = modes.CFB  # noqa: N806
        mode = CFB(iv)
    else:
        mode = modes.ECB() if st["mode"] == 2 else modes.CBC(iv)
    if not st.get("dec", True):
        if st["pad"] == 2:
            k = block - len(raw) % block
            raw += bytes([k]) * k
        c = Cipher(algo, mode).encryptor()
        return c.update(raw) + c.finalize()
    if len(raw) % block and st["mode"] != 4:
        raise EmuError("ciphertext size")
    c = Cipher(algo, mode).decryptor()
    out = c.update(raw) + c.finalize()
    if st["pad"] == 2 and out and 0 < out[-1] <= block and out.endswith(bytes([out[-1]]) * out[-1]):
        out = out[:-out[-1]]
    return out


def _lzma(b: bytes) -> bytes | None:
    """An LZMA stream: the standard header (5 bytes of properties + a 64-bit size) or ConfuserEx's
    (properties + a 32-bit size)."""
    if len(b) < 9 or b[0] > 225:
        return None
    for head in (b[:13], b[:5] + b[5:9] + b"\x00" * 4):
        body = b[len(head) if head == b[:13] else 9:]
        size = int.from_bytes(head[5:13], "little")
        if size > MAX_ARRAY and size != 0xFFFFFFFFFFFFFFFF:
            continue
        try:
            out = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=512 * 1024 * 1024).decompress(head + body, max_length=MAX_ARRAY)
        except lzma.LZMAError:
            continue
        if out and (size == 0xFFFFFFFFFFFFFFFF or len(out) == size):
            return out
    return None


def _texty(v: str) -> bool:
    ok = sum(1 for c in v if 32 <= ord(c) < 127 or c in "\r\n\t")
    return ok >= 0.9 * len(v)


_VALUE_TYPES = {"System.TimeSpan", "System.DateTime", "System.Int32", "System.UInt32", "System.Int64",
                "System.UInt64", "System.Int16", "System.UInt16", "System.Byte", "System.SByte", "System.Char",
                "System.Boolean", "System.Double", "System.Single", "System.Guid", "System.Decimal"}
_CONVERT_INT = {"ToByte": (8, False), "ToSByte": (8, True), "ToInt16": (16, True), "ToUInt16": (16, False),
                "ToChar": (16, False), "ToInt32": (32, True), "ToUInt32": (32, False), "ToInt64": (64, True),
                "ToUInt64": (64, False)}


(_K_OTHER, _K_NOP, _K_LDC, _K_LDLOC, _K_STLOC, _K_LDARG, _K_BR, _K_BRBOOL, _K_BCMP, _K_ARITH, _K_CONV, _K_DUP,
 _K_POP, _K_LDELEM, _K_STELEM, _K_LDLEN, _K_CALL, _K_LDFLD, _K_STFLD, _K_LDSFLD, _K_LDLOCA, _K_CMP, _K_RET, _K_LDNULL,
 _K_SWITCH) = range(25)
_CMP_OPS = {"ceq": "eq", "cgt": "gt", "cgt.un": "gt_un", "clt": "lt", "clt.un": "lt_un"}
_ARITH = ("add", "sub", "mul", "div", "div.un", "rem", "rem.un", "and", "or", "xor", "shl", "shr", "shr.un",
          "add.ovf", "add.ovf.un", "sub.ovf", "sub.ovf.un", "mul.ovf", "mul.ovf.un")


def _predecode(insns: list[Any], idx: dict[int, int], emu: Any) -> list[tuple[int, Any]]:
    """(kind, operand) per instruction for the opcodes the interpreter runs most (constants, locals,
    arguments, branches, arithmetic); _K_OTHER for the rest, handled by name."""
    out: list[tuple[int, Any]] = []
    for ins in insns:
        op, arg = ins.opcode.name, ins.operand
        try:
            if op == "nop":
                out.append((_K_NOP, None))
            elif op.startswith("ldc.i4"):
                out.append((_K_LDC, _i4(ins.get_ldc())))
            elif op.startswith("ldloc") and not op.startswith("ldloca"):
                out.append((_K_LDLOC, arg.index if hasattr(arg, "index") else int(op.rsplit(".", 1)[1])))
            elif op.startswith("stloc"):
                out.append((_K_STLOC, arg.index if hasattr(arg, "index") else int(op.rsplit(".", 1)[1])))
            elif op.startswith("ldarg") and not op.startswith("ldarga"):
                out.append((_K_LDARG, arg.index if hasattr(arg, "index") else int(op.rsplit(".", 1)[1])))
            elif op in ("br", "br.s", "leave", "leave.s") and arg in idx:
                out.append((_K_BR, idx[arg]))
            elif op in ("brtrue", "brtrue.s", "brfalse", "brfalse.s") and arg in idx:
                out.append((_K_BRBOOL, (idx[arg], op.startswith("brtrue"))))
            elif op.startswith(("beq", "bne", "bge", "bgt", "ble", "blt")) and arg in idx:
                kind = op.split(".")[0][1:]
                if ".un" in op and kind not in ("eq", "ne"):
                    kind += "_un"
                out.append((_K_BCMP, (idx[arg], kind)))
            elif op in _ARITH:
                out.append((_K_ARITH, op.replace(".ovf.un", "").replace(".ovf", "")))
            elif op.startswith("conv."):
                out.append((_K_CONV, op))
            elif op == "dup":
                out.append((_K_DUP, None))
            elif op == "pop":
                out.append((_K_POP, None))
            elif op in _LD:
                out.append((_K_LDELEM, _LD[op]))
            elif op in _ST:
                out.append((_K_STELEM, None))
            elif op == "ldlen":
                out.append((_K_LDLEN, None))
            elif op in ("call", "callvirt", "newobj"):
                out.append((_K_CALL, None))
            elif op in ("ldfld", "stfld"):
                out.append((_K_LDFLD if op == "ldfld" else _K_STFLD, emu.field_key(arg)))
            elif op == "ldsfld":
                out.append((_K_LDSFLD, arg))
            elif op.startswith("ldloca"):
                out.append((_K_LDLOCA, arg.index))
            elif op in _CMP_OPS:
                out.append((_K_CMP, _CMP_OPS[op]))
            elif op == "ret":
                out.append((_K_RET, None))
            elif op == "ldnull":
                out.append((_K_LDNULL, None))
            elif op == "switch" and all(t in idx for t in arg):
                out.append((_K_SWITCH, [idx[t] for t in arg]))
            else:
                out.append((_K_OTHER, None))
        except (AttributeError, ValueError, TypeError):
            out.append((_K_OTHER, None))
    return out


def _ident(x: Any) -> str:
    if isinstance(x, tuple):
        return ", ".join(_ident(v) for v in x)
    if isinstance(x, int):
        return f"0x{x & 0xFFFFFFFF:08x}"
    if isinstance(x, str):
        return repr(x[:40])
    if isinstance(x, Arr) and x.kind == "u1":
        return bytes(x.data[:16]).hex() + ("…" if len(x.data) > 16 else "")
    return "?"


def _const_arg(emu: Emu, ins: Any) -> tuple[bool, Any]:
    """(True, value) for an instruction that pushes a constant (``ldc.i4*``, ``ldstr``)."""
    name = ins.opcode.name
    if name.startswith("ldc.i4"):
        return True, _i4(ins.get_ldc())
    if name == "ldstr":
        try:
            return True, emu.ustring(ins.operand)
        except Exception:  # noqa: BLE001
            return False, None
    return False, None


def _first_param(sig: bytes) -> int:
    """Element type of a method signature's first parameter (0 when it cannot be read)."""
    try:
        i = 1 + (1 if sig[0] & 0x10 else 0)          # calling convention, generic count
        _, i = _cint(sig, i)
        while sig[i] in (0x1F, 0x20):                 # custom modifiers
            _, i = _cint(sig, i + 1)
        rt = sig[i]
        i += 1
        if rt in (0x11, 0x12):
            _, i = _cint(sig, i)
        elif rt in (0x0F, 0x10, 0x1D):
            return 0
        return sig[i]
    except IndexError:
        return 0


def _sites(emu: Emu) -> dict[int, list[tuple[int, Any]]]:
    """getter rid → [(caller rid, id)]: ``ldc.i4 id`` (``br.s`` / ``nop`` between) ``call <one-arg static>``;
    or up to three constants (``ldstr "…"; ldc.i4 k``) right before a call of a static method that takes
    as many (an XOR decoder ``Decode(string, int)``) — the id is then the tuple of them."""
    out: dict[int, list[tuple[int, Any]]] = {}
    for rid in range(1, len(emu.t.MethodDef or []) + 1):
        try:
            b = emu.body(rid)
        except Exception:  # noqa: BLE001
            continue
        if not b or b[0] is None:
            continue
        insns, idx = b[0], b[1]
        for n, ins in enumerate(insns):
            if ins.opcode.name != "call":
                continue
            try:
                kind, tgt = emu.method_target(ins.operand)
            except Exception:  # noqa: BLE001
                continue
            if kind != "def" or tgt == rid:
                continue
            tb = emu.body(tgt)
            if not tb or tb[3] or not 1 <= tb[2] <= 3:
                continue
            args, j = [], n - 1
            while j >= 0 and len(args) < tb[2]:
                op = insns[j].opcode.name
                if op == "nop" or (op in ("br", "br.s") and idx.get(insns[j].operand) == j + 1):
                    j -= 1
                    continue
                ok, v = _const_arg(emu, insns[j])
                if not ok:
                    break
                args.insert(0, v)
                j -= 1
            if len(args) != tb[2]:
                continue
            if tb[2] == 1 and isinstance(args[0], int):
                out.setdefault(tgt, []).append((rid, args[0]))
            elif tb[2] > 1 or isinstance(args[0], str):
                out.setdefault(tgt, []).append((rid, tuple(args)))
    return out


MAX_DYN_STEPS = 200_000
MAX_WARMUP_STEPS = 10_000_000
MAX_DYN_SECONDS = 20.0


def _file_trials(blob: bytes, material: list[bytes]) -> tuple[bytes, list[str]] | None:
    """3DES / AES, CBC with each IV of the constants (or ECB), every key of the constants: the one whose
    plaintext starts with a file signature."""
    from .. import decrypted as dec
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:
            TripleDES = algorithms.TripleDES  # noqa: N806
    except Exception:  # noqa: BLE001
        return None
    keys = [k for k in material if len(k) in (16, 24, 32)][:8]
    ivs = [k for k in material if len(k) in (8, 16)][:8]
    for k in keys:
        algos = ([("3des", lambda x: TripleDES(x + x[:8] if len(x) == 16 else x), 8)] if len(k) in (16, 24) else []) + [("aes", algorithms.AES, 16)]
        for nm, algo, block in algos:
            if nm == "aes" and len(k) not in (16, 24, 32):
                continue
            for iv in [x for x in ivs if len(x) == block] + [None]:
                if len(blob) % block:
                    continue
                try:
                    c = Cipher(algo(k), modes.CBC(iv) if iv else modes.ECB())
                    head = c.decryptor().update(blob[:64])
                except Exception:  # noqa: BLE001
                    continue
                if head[:2] == b"MZ" or dec._strong_magic(head):
                    plain = Cipher(algo(k), modes.CBC(iv) if iv else modes.ECB()).decryptor().update(blob)
                    plain = dec._unpad(plain) or plain
                    bits = f"-{len(k) * 8}" if nm == "aes" else ""
                    mode = f"cbc, iv {iv.hex()}" if iv else "ecb"
                    return plain, [f"{nm}{bits}-{mode.split(',')[0]}(key {k[:8].hex()}…{', ' + mode.split(', ')[1] if iv else ''})"]
    return None


def _payloads(strings: list[str]) -> list[tuple[bytes, list[str]]]:
    """Files hidden in the recovered constants: a large base64 string that is itself a file, or one
    the other constants decrypt — base64 keys / IVs (8 / 16 / 24 / 32 bytes) and plain strings, tried
    with 3DES / AES / RC4 by the blind trials (the DarkCloud chain keeps its payload as base64 3DES
    with the key and IV next to it)."""
    import base64 as _b64

    from .. import decrypted as dec

    def b64(v: str) -> bytes | None:
        v = v.strip()
        if len(v) < 8 or len(v) % 4 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v):
            return None
        try:
            return _b64.b64decode(v)
        except ValueError:
            return None
    decoded = [(v, b64(v)) for v in strings]
    keys = {"arrays": [b for _v, b in decoded if b and len(b) in (8, 16, 24, 32)],
            "strings": [v.encode() for v, b in decoded if not b and 4 <= len(v) <= 64][:30]}
    out: list[tuple[bytes, list[str]]] = []
    for _v, b in decoded:
        if not b or len(b) < 256:
            continue
        if b[:2] == b"MZ" or dec._strong_magic(b[:64]):
            out.append((b, ["base64"]))
            continue
        got = _file_trials(b, keys["arrays"]) or dec._blind_ciphers(b, keys)
        if got:
            plain, steps = got
            out.append((plain, ["base64", *steps]))
    return out


_BIG_READS = ("ResourceManager::GetObject", "BinaryReader::ReadBytes", "MemoryStream::ToArray",
              "Convert::FromBase64String", "WebClient::DownloadData")
MAX_PAYLOAD_STEPS = 80_000_000
MAX_PAYLOAD_SECONDS = 120.0
MIN_PACKED_ARRAY = 16 * 1024


def packed_array(pe: Any) -> int:
    """Size of the largest static array (FieldRVA) that reads as encrypted (entropy ≥ 7.2): a packer's
    payload compiled into the assembly. 0 when there is none."""
    import math
    from .cil import static_fields
    best = 0
    for raw in static_fields(pe).values():
        if len(raw) < MIN_PACKED_ARRAY or len(raw) <= best:
            continue
        counts = [0] * 256
        for b in raw[:1 << 20]:
            counts[b] += 1
        n = min(len(raw), 1 << 20)
        if -sum(c / n * math.log2(c / n) for c in counts if c) >= 7.2:
            best = len(raw)
    return best


_CRYPTO_CALLS = re.compile(r"CreateDecryptor|TransformFinalBlock|CryptoStream|SymmetricAlgorithm|ComputeHash|Rijndael|Aes|DES")
MAX_UNPACKED = 64 * 1024 * 1024


def _gunzip(raw: bytes) -> bytes | None:
    import zlib
    try:
        d = zlib.decompressobj(31)
        out = d.decompress(raw, MAX_UNPACKED)
        return out if out and not d.unconsumed_tail else None
    except zlib.error:
        return None


def key_material(strings: list[str]) -> dict[str, list[bytes]]:
    """What may be a key among some strings: base64 of the size of one, or a password to hash."""
    import base64 as _b64
    keys: dict[str, list[bytes]] = {"arrays": [], "strings": []}
    for s in dict.fromkeys(x for x in strings if 4 <= len(x) <= 128):
        raw = b""
        if len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", s):
            try:
                raw = _b64.b64decode(s)
            except ValueError:
                raw = b""
        if len(raw) in (8, 16, 24, 32):
            keys["arrays"].append(raw)
        else:
            keys["strings"].append(s.encode())
    return {k: v[:12] for k, v in keys.items()}


def open_blob(raw: bytes, keys: dict[str, list[bytes]]) -> list[tuple[bytes, list[str]]]:
    """An encrypted payload opened with those keys: the cipher, the size some builders put first, GZip."""
    from .. import decrypted as dec
    got = _file_trials(raw, keys["arrays"]) or dec._blind_ciphers(raw, keys)
    if not got:
        return []
    plain, steps = got
    if dec.sized_gzip(plain):
        plain, steps = plain[4:], [*steps, "size prefix"]
    if plain[:3] == b"\x1f\x8b\x08":
        inner = _gunzip(plain)
        if inner:
            plain, steps = inner, [*steps, "gzip"]
    return [(plain, list(steps))] if plain[:2] == b"MZ" or dec._strong_magic(plain[:4096]) else []


def keyed_arrays(pe: Any, methods: list[dict[str, Any]]) -> list[tuple[bytes, list[str]]]:
    """The payload a loader keeps as an encrypted static array, opened with the key it keeps beside it: base64 keys
    and IVs, or a password it hashes (MD5 / SHA), among the strings of the methods that decrypt — AES, 3DES or RC4,
    then GZip. Only the ciphers are computed: none of the assembly's code runs. ``[(bytes, recipe)]``."""
    import math

    from .cil import static_fields
    fields = static_fields(pe)
    big = []
    for raw in fields.values():
        if len(raw) >= MIN_PACKED_ARRAY:
            head = raw[:1 << 18]
            n = len(head)
            if -sum(c / n * math.log2(c / n) for c in (head.count(bytes([b])) for b in range(256)) if c) >= 7.2:
                big.append(raw)
    if not big:
        return []
    crypto = [m for m in methods if _CRYPTO_CALLS.search(" ".join(m.get("calls") or []))]
    types = {str(m.get("method") or "").split("::")[0] for m in crypto}
    near = [m for m in methods if m not in crypto and str(m.get("method") or "").split("::")[0] in types]
    keys = key_material([s for m in crypto + near for s in m.get("_all_strings") or []])
    keys["arrays"] += [raw for raw in fields.values() if len(raw) in (8, 16, 24, 32)]
    keys["arrays"] += [bytes(a) for m in crypto + near for a in m.get("_arrays") or [] if len(a) in (8, 16, 24, 32)]
    keys = {k: list(dict.fromkeys(v))[:12] for k, v in keys.items()}
    if not keys["arrays"] and not keys["strings"]:
        return []
    out: list[tuple[bytes, list[str]]] = []
    for raw in sorted(big, key=len, reverse=True)[:4]:
        out += [(plain, ["static array", *steps]) for plain, steps in open_blob(raw, keys)]
    return out


def _unpacker_candidates(emu: Emu) -> list[int]:
    """Static methods without parameters that read static fields and call code of the assembly with them
    (``Decrypt(payload, key)``): where a packer opens its compiled-in payload."""
    out = []
    for rid in range(1, len(emu.t.MethodDef or []) + 1):
        m = emu.t.MethodDef[rid - 1]
        if not m.Flags.mdStatic or emu.owners.get(rid, "").endswith((".cctor", ".ctor")):
            continue
        try:
            b = emu.body(rid)
        except Exception:  # noqa: BLE001
            continue
        if not b or b[0] is None or b[2] > 1:            # no parameters, or Main(string[] args)
            continue
        names = [i.opcode.name for i in b[0]]
        calls = 0
        for i in b[0]:
            if i.opcode.name == "call":
                try:
                    kind, tgt = emu.method_target(i.operand)
                except Exception:  # noqa: BLE001
                    continue
                tb = emu.body(tgt) if kind == "def" else None
                calls += bool(tb and tb[2] >= 2)
        if calls and names.count("ldsfld") >= 2:
            out.append(rid)
    return out


def unpack_payloads(data: bytes, max_seconds: float = MAX_PAYLOAD_SECONDS,
                    readers: list[int] | None = None) -> list[tuple[bytes, list[str]]]:
    """A packer whose payload is a static array of the assembly, decrypted in place by its own code (RC4 and
    variants, XOR…): each candidate method runs on a fresh emulator with a large budget, and a static
    byte array that comes out as a PE (it was not one before) is the payload. ``[(bytes, recipe)]``."""
    import dnfile
    try:
        pe = dnfile.dnPE(data=data)
    except Exception:  # noqa: BLE001
        return []
    out: list[tuple[bytes, list[str]]] = []
    try:
        if readers:
            cands = list(readers)[:4]
        elif packed_array(pe):
            cands = _unpacker_candidates(Emu(pe))[:4]
        else:
            return []
        t_all = time.monotonic()
        for rid in cands:
            left = max_seconds - (time.monotonic() - t_all)
            if left <= 5:
                break
            emu = Emu(pe)
            emu.max_seconds = left
            try:
                emu.ensure_type_init(-1)
            except Exception:  # noqa: BLE001
                pass
            emu.frames = [rid]
            emu.steps, emu.limit, emu.t0 = 0, MAX_PAYLOAD_STEPS, time.monotonic()
            emu.watch_pe = True
            try:
                emu.call_def(rid, [None] * emu.body(rid)[2], 0)
            except (EmuError, _Stop, Exception):  # noqa: BLE001
                pass
            name = emu.owners.get(rid, f"#{rid}")
            for blob, where in emu.pe_blobs:
                if all(blob != b for b, _ in out):
                    out.append((blob, [f"{name} (CIL emulation): a PE {where}"]))
            for blob in emu.assemblies:
                if blob[:2] == b"MZ" and all(blob != b for b, _ in out):
                    out.append((blob, [f"{name} (CIL emulation)", "Assembly.Load"]))
            raw_init = {bytes(v[:64]) for v in emu.fields.values()}
            for key, v in list(emu.statics.items()):
                if not isinstance(v, Arr) or v.kind not in ("u1", "i1") or len(v.data) < 1024:
                    continue
                blob = bytes(x & 0xFF for x in v.data)
                if blob[:2] != b"MZ" or blob[:64] in raw_init or any(blob == b for b, _ in out):
                    continue
                fname = ""
                try:
                    fname = str(emu.t.Field[key - 1].Name) if isinstance(key, int) else str(key)
                except (IndexError, AttributeError):
                    pass
                out.append((blob, [f"{name} decrypts the static array {fname or key} in place (CIL emulation)"]))
            if out:
                break
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
    return out


_ASKED = re.compile(r"([\w.\-]{3,80}), PublicKeyToken=(?:null|[0-9a-f]{16})\|")
MAX_RESOLVER_SECONDS = 90.0


def _ask_resolvers(emu: Emu, texts: list[str], stop: float) -> None:
    """The assemblies that the program brings inside and hands over when Windows asks for them (``AssemblyResolve``): the list of their names is
    one of its texts, ``name, PublicKeyToken=null|resource|…``. Its handler is asked for each; what it loads stays in ``emu.assemblies``."""
    names = list(dict.fromkeys(m[0][:-1] for t in texts if "PublicKeyToken=" in t for m in _ASKED.finditer(t[:20_000])))[:8]
    if not names:
        return
    handlers = []
    for rid, m in enumerate(emu.t.MethodDef or [], 1):
        try:
            ret, ps = emu.method_types(bytes(m.Signature.value or b""))
        except Exception:  # noqa: BLE001  (a signature that cannot be read is not one of them)
            continue
        if m.Rva and ret == "System.Reflection.Assembly" and ps == ["System.Object", "System.ResolveEventArgs"]:
            handlers.append((rid, m.Flags.mdStatic))
    emu.capture, emu.watch_pe = None, True
    try:
        for name in names:
            for rid, static in handlers[:4]:
                left = min(MAX_RESOLVER_SECONDS, stop - time.monotonic())
                if left <= 1:
                    return
                before = len(emu.assemblies)
                emu.frames, emu.steps, emu.limit, emu.t0, emu.max_seconds = [rid], 0, 400_000_000, time.monotonic(), left
                args = [None, Obj("System.ResolveEventArgs", name=name)]
                try:
                    emu.call_def(rid, args if static else [Obj(emu.owners.get(rid, "?").split("::")[0]), *args], 0)
                except (EmuError, _Stop, Exception):  # noqa: BLE001, S110  (what it gave before is kept)
                    pass
                if len(emu.assemblies) > before:
                    break
    finally:
        emu.watch_pe = False


def confuser_strings(data: bytes) -> dict[str, Any] | None:
    """Run ``<Module>.cctor``, every constants getter on its call sites, and then each method of the
    assembly, keeping what decoders return on the way (getters reached through proxy methods or
    delegates).

    ``{strings: [{caller, getter, id, output}], assemblies: [bytes], payloads: [(bytes, recipe)], how,
    error}`` or None when there is no module initializer."""
    import dnfile

    try:
        pe = dnfile.dnPE(data=data)
    except Exception:  # noqa: BLE001
        return None
    try:
        if not getattr(pe, "net", None) or not getattr(pe.net, "mdtables", None):
            return None
        emu = Emu(pe)
        stop = time.monotonic() + MAX_STRINGS_SECONDS

        def late() -> bool:
            emu.max_seconds = min(MAX_SECONDS, max(0.0, stop - time.monotonic()))
            return emu.max_seconds <= 0
        cctor = next((rid for rid, nm in emu.owners.items() if nm == "<Module>::.cctor"), None)
        sites = _sites(emu)
        getters = {g: s for g, s in sites.items() if len(s) >= 2}
        err = ""
        if cctor is not None:
            try:
                emu.ensure_type_init(-1)                 # builds the maps
                emu._cctor_done.add(cctor)
                emu.call_def(cctor, [], 0)
            except _Stop as exc:
                err = f"module initializer stopped at {exc}"
            except (EmuError, Exception) as exc:  # noqa: BLE001
                err = f"module initializer: {exc}"[:200]
        found: list[dict[str, Any]] = []
        seen: set[tuple[int, str, str]] = set()

        def keep(caller: int, g: int, ident: Any, v: str) -> None:
            k = (g, v)                      # the same text from the same decoder is one string
            if k in seen:
                return
            seen.add(k)
            found.append({"caller": emu.owners.get(caller, f"#{caller}"), "getter": emu.owners.get(g, f"#{g}"),
                          "id": _ident(ident), "output": v})
        tried: set[tuple[int, int]] = set()
        for g, ss in getters.items():
            warm = False
            endless = 0                          # calls in a row that used up their steps, the long first one included
            for caller, ident in ss[:MAX_SITES]:
                if (g, ident) in tried or late():
                    continue
                if endless > MAX_ENDLESS:        # not a decoder: it waits for something that is not here
                    break
                tried.add((g, ident))
                v = None
                # the first call may build the getter's pool (a type initializer decoding a large array):
                # when it runs out of budget, once more with the warm-up budget
                for budget in (MAX_GETTER_STEPS,) if warm else (MAX_GETTER_STEPS, MAX_WARMUP_STEPS):
                    emu.steps, emu.limit, emu.t0 = 0, budget, time.monotonic()
                    try:
                        v = emu.call_def(g, list(ident) if isinstance(ident, tuple) else [ident], 0)
                        endless = 0
                        break
                    except (EmuError, _Stop, Exception) as exc:  # noqa: BLE001
                        v = None
                        endless = endless + 1 if "budget" in str(exc) else 0
                warm = True
                if isinstance(v, str) and v:
                    keep(caller, g, ident, v)
        # decoders that build their table on first use (a resource decrypted once): one warm-up call each with
        # a large budget, so the calls that follow find it ready
        for rid, m in enumerate(emu.t.MethodDef or [], 1):
            sig = bytes(m.Signature.value or b"") if getattr(m, "Signature", None) is not None else b""
            if m.Flags.mdStatic and sig[:2] == b"\x00\x01" and sig[2:4] in (b"\x0e\x08", b"\x0e\x09") and rid not in getters and not late():
                emu.steps, emu.limit, emu.t0 = 0, MAX_WARMUP_STEPS, time.monotonic()
                try:
                    emu.call_def(rid, [0], 0)
                except (EmuError, _Stop, Exception):  # noqa: BLE001
                    pass
        # every method once, its arguments zero: decoders called on the way are caught as they return
        n_static = len(found)
        t0 = time.monotonic()
        emu.capture = []
        readers: list[int] = []
        for rid in range(1, len(emu.t.MethodDef or []) + 1):
            if rid == cctor or rid in getters or time.monotonic() - t0 > MAX_DYN_SECONDS or late():
                continue
            try:
                b = emu.body(rid)
            except Exception:  # noqa: BLE001
                continue
            if not b or b[0] is None:
                continue
            emu.frames = [rid]
            emu.steps, emu.limit, emu.t0 = 0, MAX_DYN_STEPS, time.monotonic()
            reads = emu.big_reads
            m = emu.t.MethodDef[rid - 1]
            args = [0] * b[2]
            if not m.Flags.mdStatic and args:
                args[0] = Obj(emu.owners.get(rid, "?").split("::")[0])
            try:
                emu.call_def(rid, args, 0)
            except (EmuError, _Stop, Exception) as exc:  # noqa: BLE001
                if stuck := re.search(r"step budget @ method #(\d+)", str(exc)):
                    n = int(stuck[1])
                    emu.endless[n] = emu.endless.get(n, 0) + 1
            if emu.big_reads > reads and m.Flags.mdStatic and b[2] <= 1 and len(readers) < 6:
                readers.append(rid)                 # reads a large resource: where a payload may be opened
            for caller, g, ident, v in emu.capture:
                if caller != g:
                    keep(caller, g, ident, v)
            emu.capture = []
        emu.capture = None
        # a decoder's intermediate result that the next one takes as input is not a string of the program;
        # nor is text that does not read as text
        inputs = {x["id"] for x in found}
        chained = [x["output"] for x in found if repr(x["output"][:40]) in inputs]
        found = [x for x in found if repr(x["output"][:40]) not in inputs and _texty(x["output"])]
        n_dyn = max(0, len(found) - n_static)
        payloads = _payloads([x["output"] for x in found])
        if not emu.assemblies:
            _ask_resolvers(emu, [x["output"] for x in found], stop + 60)
        if not found and not emu.assemblies:
            return {"strings": [], "assemblies": [], "payloads": [], "how": "", "readers": readers,
                    "error": err or "no getter returned a string"}
        how = ("CIL emulation of <Module>.cctor and the constants getters (control flow followed as the "
               "program runs it" + (", LZMA answered natively" if emu.lzma_calls else "")
               + (f", {n_dyn} reached through proxies / delegates" if n_dyn else "") + ")")
        return {"strings": found, "assemblies": emu.assemblies, "payloads": payloads, "how": how, "error": err,
                "inputs": chained[:2000],         # what the next decoder took (a family extractor may want it)
                "unknown_calls": sorted(emu.unknown_calls)[:40], "readers": readers}
    finally:
        try:
            pe.close()
        except Exception:  # noqa: BLE001
            pass
