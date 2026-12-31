"""What PowerShell 5–7 scripts build besides plain values, for :class:`ps_eval.Interp`.

Classes and enums (``class A : B { … }``), the C# classes ``Add-Type`` compiles (read by :mod:`csharp`, followed with
the same evaluator), ``[powershell]::Create()`` and its runspaces, ``[xml]`` documents, ``Select-String``. The mixin
only computes: what it runs or loads goes to the sinks like any other call of the script.
"""

from __future__ import annotations

import math
import re
import sys
from typing import Any

from . import arith
from . import csharp
from . import transforms as T
from .ps_parse import parse
from .value import Value

MAX_XML = 4_000_000
MAX_MATCHES = 200_000
MAX_CLASSES = 1000
FAKE_HANDLE = 0x10000            # what a native call returns: not zero, so the loader goes on


def _e() -> Any:
    return sys.modules[__package__ + ".ps_eval"]


class PSClass:
    """A class of the script. A method is ``(name, params, body or None, static, base arguments, extern, C#, why)``."""

    def __init__(self, name: str, bases: list[str], cs: bool = False) -> None:
        self.name, self.bases, self.cs = name, bases, cs
        self.props: dict[str, tuple] = {}                   # lower name -> (name, type, default)
        self.statics: dict[str, Any] = {}
        self.static_types: dict[str, str | None] = {}
        self.methods: list[tuple] = []
        self.enum: dict[str, int] | None = None
        self._index: tuple[int, dict[str, list[tuple]]] = (0, {})

    def named(self, name: str) -> list[tuple]:
        """The methods of that name (looked up at every call: a loop makes millions)."""
        if self._index[0] != len(self.methods):
            found: dict[str, list[tuple]] = {}
            for m in self.methods:
                found.setdefault(m[0].lower(), []).append(m)
            self._index = (len(self.methods), found)
        return self._index[1].get(name.lower(), [])


class PSEnum(int):
    """A value of an enum the script defines: a number that prints as its name."""
    name: str = ""
    cls: str = ""


_COLLECTION = re.compile(r"collections\.(?:generic\.)?(?:list|stack|queue|hashset|dictionary|sorteddictionary|sortedlist)\b")
_LINQ = {"select", "where", "reverse", "skip", "take", "concat", "aggregate", "tolist", "toarray", "sum", "any", "all", "first",
         "firstordefault", "last", "lastordefault", "cast", "oftype", "elementat", "count", "zip", "selectmany", "orderby", "distinct",
         "sequenceequal", "asenumerable", "max", "min", "single"}


class Objects:
    # -- names of types ----------------------------------------------------------------------------
    def typename(self, name: str) -> str:
        """``[MemoryStream]`` under ``using namespace System.IO`` is ``[IO.MemoryStream]``."""
        if not self.usings or self.find_class(name):
            return name
        E = _e()
        if self.known_type(name):
            return name
        for ns in self.usings:
            if E.norm_type(f"{ns}.{name}") != E.norm_type(name) and self.known_type(f"{ns}.{name}"):
                return f"{ns}.{name}"
        return name

    @staticmethod
    def known_type(name: str) -> bool:
        E = _e()
        k = re.sub(r"\s+", "", name).lower().removeprefix("system.")
        return k in E._ACCEL or k in _OTHER_TYPES or bool(_COLLECTION.match(k))

    def find_class(self, name: str) -> PSClass | None:
        if not self.classes:
            return None
        n = str(name).strip().strip("[]").lower()
        c = self.classes.get(n)
        if c:
            return c
        last = re.split(r"[.+]", n)[-1]
        return self.classes.get(last) if last != n and _e().norm_type(n) == n.removeprefix("system.") else None

    def _keep_class(self, c: PSClass, space: str = "") -> None:
        if len(self.classes) >= MAX_CLASSES:
            raise _e().Limit("too many classes")
        self.classes[c.name.lower()] = c
        if space:
            self.classes[f"{space}.{c.name}".lower()] = c

    def lineage(self, c: PSClass | None) -> list[PSClass]:
        out: list[PSClass] = []
        while c and c not in out:
            out.append(c)
            c = next((b for b in (self.find_class(x) for x in c.bases) if b), None)
        return out

    # -- definitions ---------------------------------------------------------------------------------
    def define_class(self, st: tuple) -> None:
        c = PSClass(st[2], st[3])
        self._keep_class(c)
        for m in st[4]:
            if m[0] == "method":
                name = m[1] if m[1].lower() != c.name.lower() else ".cctor" if m[4] else ".ctor"
                c.methods.append((name, m[2], m[3], m[4], m[5], False, "", ""))
            elif not m[4]:
                c.props[m[1].lower()] = (m[1], m[2], m[3])
        for m in st[4]:
            if m[0] == "prop" and m[4]:
                c.static_types[m[1].lower()] = m[2]
                c.statics[m[1].lower()] = self._typed(m[2], self.rhs(m[3])) if m[3] is not None else self._zero(m[2])
        self._static_ctor(c)

    def define_enum(self, name: str, items: list, space: str = "") -> None:
        c = PSClass(name, [])
        c.enum = {}
        at = 0
        for item, val in items:
            if val is not None:
                try:
                    at = val if isinstance(val, int) else self.num(self.eval(val))
                except _e()._Throw:
                    pass
            c.enum[item] = at
            at += 1
        self._keep_class(c, space)

    def _static_ctor(self, c: PSClass) -> None:
        m = next((m for m in c.methods if m[0] == ".cctor"), None)
        if m:
            try:
                self._run_method(c, None, m, [])
            except _e()._Throw as t:
                self.errors.append(f"static constructor of {c.name}: {self.text(t.value)[:200]}")

    def define_csharp(self, code: str, line: int, space: str = "", cls: str = "") -> list[str]:
        """The classes of a C# source, ready to be called; their names."""
        if cls:                                              # -MemberDefinition: the inside of a class
            code = "using System;using System.Runtime.InteropServices;\npublic class " + cls + " {\n" + code + "\n}"
        try:
            reader = csharp.Reader(code, line or 1, lambda n: self.known_type(n) or bool(self.find_class(n)))
            found = reader.read()
        except (csharp.ParseError, RecursionError, IndexError) as exc:
            self.errors.append(f"C#: {exc}"[:300])
            return []
        for info in found.values():
            where = ".".join(x for x in (space, info.space) if x)
            if info.enum is not None:
                self.define_enum(info.name, info.enum, where)
                continue
            c = PSClass(info.name, [b for b in info.bases], cs=True)
            for m in info.methods:
                c.methods.append((m.name, m.params if m.body is not None else [(p[0], p[1], None, False) for p in m.params],
                                  m.body, m.static, m.base, m.extern, m.ret, m.why))
                if m.why:
                    self.errors.append(f"C# {info.name}.{m.name}: {m.why}"[:300])
            for name, (typ, static) in info.fields.items():
                if static:
                    c.static_types[name.lower()] = typ
                    c.statics[name.lower()] = self.cs_zero(typ)
                else:
                    c.props[name.lower()] = (name, typ, info.inits.get(name))
            self._keep_class(c, where)
        for info in found.values():                          # once every class is there: one may use another
            c = self.classes[info.name.lower()]
            if info.enum is not None:
                continue
            for name, node in info.inits.items():
                if info.fields[name][1]:
                    try:
                        c.statics[name.lower()] = self.cs_as(info.fields[name][0], self.eval(node))
                    except _e()._Throw as t:
                        c.statics[name.lower()] = _e().Unk(f"the field {info.name}.{name}: {self.text(t.value)[:100]}")
            self._static_ctor(c)
        return list(found)

    # -- objects ----------------------------------------------------------------------------------------
    def _zero(self, typ: str | None) -> Any:
        k = _e().norm_type(typ or "")
        return {"int": 0, "long": 0, "byte": 0, "double": 0.0, "bool": False, "string": "", "char": "\0"}.get(k)

    def _typed(self, typ: str | None, v: Any) -> Any:
        E = _e()
        if not typ or v is None or isinstance(v, E.Unk):
            return v
        return self.cast(self.typename(typ), v)

    def new_instance(self, c: PSClass, args: list, line: int | None) -> Any:
        E = _e()
        o = E.Obj("instance", cls=c, net=None)
        chain = self.lineage(c)
        for k in reversed(chain):
            for low, (_, typ, default) in k.props.items():
                if k.cs:
                    o.props[low] = self.cs_zero(typ)
                else:
                    o.props[low] = self._zero(typ)
        self.scopes.append({"this": o})
        try:
            for k in reversed(chain):
                for low, (_, typ, default) in k.props.items():
                    if default is not None:
                        v = self.rhs(default) if not k.cs else self.eval(default)
                        o.props[low] = self.cs_as(typ, v) if k.cs else self._typed(typ, v)
        finally:
            self.scopes.pop()
        outside = next((b for k in chain for b in k.bases if not self.find_class(b)), None)
        if outside and not chain[-1].cs or outside and self.known_type(self.typename(outside)):
            o.net = self.new_object(self.typename(outside), [], None)          # class W : System.Net.WebClient
        self._construct(c, o, args)
        return o

    def _construct(self, c: PSClass, o: Any, args: list) -> None:
        chain = self.lineage(c)
        m = self._pick([c], ".ctor", args, False)
        if m is None:
            if len(chain) > 1:
                self._construct(chain[1], o, [] if c.named(".ctor") else args)
            return
        _, method = m
        if len(chain) > 1:
            base_args = []
            if method[4] is not None:
                self.scopes.append({**self._bind(method, args), "this": o})
                try:
                    base_args = [self.eval(a) for a in method[4]]
                finally:
                    self.scopes.pop()
            self._construct(chain[1], o, base_args)
        self._run_method(c, o, method, args)

    def _pick(self, chain: list[PSClass], name: str, args: list, static: bool | None) -> tuple[PSClass, tuple] | None:
        """The method called: by name, number of arguments and what they are."""
        E = _e()
        best, best_score = None, -1
        for c in chain:
            for m in c.named(name):
                if static is not None and m[3] != static:
                    continue
                required = sum(1 for p in m[1] if p[2] is None)
                score = 100 if required <= len(args) <= len(m[1]) else 0
                for p, a in zip(m[1], args):
                    t = E.norm_type(p[1] or "")
                    if t == "string" and isinstance(a, str) or t == "byte[]" and isinstance(a, (bytes, bytearray)) or \
                            t in ("int", "long", "byte") and isinstance(a, int) or t.endswith("[]") and isinstance(a, list):
                        score += 2
                    elif t == "string" and isinstance(a, (list, bytearray)):
                        score -= 1
                if score > best_score:
                    best, best_score = (c, m), score
            if best and best_score >= 100:
                break
        return best

    def _bind(self, m: tuple, args: list, cs: bool = False) -> dict[str, Any]:
        scope: dict[str, Any] = {}
        params = m[1]
        if params and len(args) > len(params) and str(params[-1][1]).endswith("[]"):      # params byte[] x
            args = [*args[:len(params) - 1], _e().PSList(args[len(params) - 1:])]
        for i, p in enumerate(params):
            v = args[i] if i < len(args) else self.eval(p[2]) if p[2] is not None else None
            if cs:
                v = self.cs_as(p[1], v)
            elif p[1] and v is not None:
                v = self._typed(p[1], v)
            scope[p[0].lower()] = v
        return scope

    def _run_method(self, c: PSClass, this: Any, m: tuple, args: list) -> Any:
        E = _e()
        self.call_depth += 1
        try:
            if self.call_depth > E.MAX_CALL_DEPTH:
                raise E._Throw("call depth")
            scope = self._bind(m, args, c.cs)
            scope["this"] = this
            inputs = [(p[0].split("'")[0], scope[p[0].lower()]) for p in m[1]]
            self.scopes.append(scope)
            result = None
            try:
                self.block(m[2])
            except E._Return as r:
                result = r.value
            finally:
                self.scopes.pop()
            if isinstance(result, E._Silent):
                result = result.value
            if c.cs:
                result = self.cs_as(m[6], result) if m[6] != "void" else None
            shown = {".ctor": f"new {c.name}", ".cctor": c.name}.get(m[0], f"{c.name}.{m[0]}")
            return self.named_result(shown, inputs, result)
        finally:
            self.call_depth -= 1

    def class_call(self, c: PSClass, this: Any, name: str, args: list, line: int | None) -> tuple[bool, Any]:
        """(whether the class has that method, what it returns)."""
        E = _e()
        found = self._pick(self.lineage(c), name, args, None if this is not None else True)
        if found is None:
            return False, None
        owner, m = found
        if m[5]:
            return True, self.native_call(owner, m, args, line)
        if m[2] is None:
            return True, E.Unk(f"what {owner.name}.{m[0]} does in C# ({m[7] or 'no body'})")
        if not owner.cs:
            return True, self._run_method(owner, this if not m[3] else None, m, args)
        try:
            return True, self._run_method(owner, this if not m[3] else None, m, args)
        except E._Throw as t:
            why = self.text(t.value.props.get("message") if isinstance(t.value, E.Obj) and "message" in t.value.props else t.value)[:160]
            self.errors.append(f"C# {owner.name}.{m[0]}: {why}")
            return True, E.Unk(f"what {owner.name}.{m[0]} returns in C# ({why})")

    def native_call(self, c: PSClass, m: tuple, args: list, line: int | None) -> Any:
        """A Windows API declared with DllImport: recorded, never called. Bytes handed to it are what gets injected."""
        E = _e()
        shown = []
        for a in args:
            if isinstance(a, (E.RBytes, bytearray)) and len(a) >= 64:
                self.sinks.load(self.to_value(a), f"{m[0]} (Windows API, from C#)", line=line)
                shown.append(f"{len(a)} bytes")
            elif isinstance(a, (str, int, float)) and not isinstance(a, bool):
                shown.append(str(a)[:80])
            else:
                shown.append(type(a).__name__ if a is not None else "null")
        self.sinks.step(line, f"calls the Windows API {m[0]}({', '.join(shown)})"[:300], Value.of(""))
        return True if m[6] == "bool" else None if m[6] == "void" else FAKE_HANDLE

    def class_static(self, c: PSClass, name: str) -> tuple[bool, Any]:
        n = name.lower()
        if c.enum is not None:
            for item, val in c.enum.items():
                if item.lower() == n:
                    return True, self.enum_value(c, val, item)
            return False, None
        for k in self.lineage(c):
            if n in k.statics:
                return True, k.statics[n]
        got = self._pick(self.lineage(c), f"get_{name}", [], True)
        return (True, self._run_method(got[0], None, got[1], [])) if got and got[1][2] is not None else (False, None)

    def set_static(self, c: PSClass, name: str, v: Any) -> None:
        n = name.lower()
        for k in self.lineage(c):
            if n in k.statics:
                k.statics[n] = v if k.cs else self._typed(k.static_types.get(n), v)
                return

    @staticmethod
    def enum_value(c: PSClass, val: int, name: str = "") -> PSEnum:
        v = PSEnum(val)
        v.name = name or next((k for k, x in (c.enum or {}).items() if x == val), str(val))
        v.cls = c.name
        return v

    def class_cast(self, c: PSClass, v: Any) -> Any:
        """``[A]@{ X = 1 }``, ``[K]'One'``, ``[K]2``."""
        E = _e()
        if c.enum is not None:
            if isinstance(v, str) and not v.strip().lstrip("-").isdigit():
                total, names = 0, [x.strip().lower() for x in v.split(",")]
                for item, val in c.enum.items():
                    if item.lower() in names:
                        total |= val
                return self.enum_value(c, total)
            return self.enum_value(c, self.num(v))
        if isinstance(v, dict):
            o = self.new_instance(c, [], None)
            for k, x in v.items():
                self.set_member(o, k, x)
            return o
        if isinstance(v, E.Obj) and v.kind == "instance":
            return v
        return self.new_instance(c, [v], None) if v is not None else None

    # -- C#: nodes of its own -----------------------------------------------------------------------------
    def cs_zero(self, typ: str) -> Any:
        E = _e()
        t = typ.lower()
        if t in csharp._RANGE:
            return 0
        return {"char": E.PSChar("\0"), "bool": False, "double": 0.0, "float": 0.0, "decimal": 0.0, "intptr": 0, "uintptr": 0}.get(t)

    def cs_as(self, typ: str | None, v: Any, explicit: bool = False) -> Any:
        """A value held by a variable of that type."""
        E = _e()
        if typ is None or isinstance(v, (E.Unk, bool)):
            return v
        if typ in csharp._RANGE or typ == "literal":
            if v is None:
                return 0
            if isinstance(v, float):
                return csharp.wrap(typ, int(v)) if math.isfinite(v) else 0
            if isinstance(v, str) and not isinstance(v, E.PSChar) and len(v) != 1:
                raise E._Throw(f"not a number: {v[:40]!r}")
            return csharp.wrap(typ, ord(v) if isinstance(v, str) else self.num(v))
        if typ == "char":
            return E.PSChar(v[:1] if isinstance(v, str) else chr(self.num(v) & 0xFFFF))
        if typ in ("double", "float", "decimal"):
            return float(self.num(v)) if not isinstance(v, float) else v
        if typ == "byte[]" and isinstance(v, list):
            return E.tag(E.RBytes(self.num(x) & 0xFF for x in v), E.rec(v))
        if typ == "char[]" and isinstance(v, str):
            return E.PSList(map(E.PSChar, v))
        if explicit and typ == "string":
            return self.text(v) if v is not None else None
        if explicit and (c := self.find_class(typ)) and c.enum is not None:
            return self.enum_value(c, self.num(v))
        return v

    def cs_eval(self, k: str, n: tuple) -> Any:  # noqa: C901
        E = _e()
        if k == "csbin":
            op = n[2]
            a = self.eval(n[3])
            if op in ("&&", "||"):
                left = self.truth(a)
                if left is not None and left is (op == "||"):
                    return left
                right = self.truth(self.eval(n[4]))
                if left is None or right is None:
                    return right if right is not None and right is (op == "||") else E.Unk("a condition in C#")
                return right
            return self.cs_binary(op, a, self.eval(n[4]), n[5])
        if k == "cschar":
            return E.PSChar(n[2])
        if k == "csindex":
            seq, idx = self.eval(n[2]), self.eval(n[3])
            if isinstance(seq, E.Unk) or isinstance(idx, E.Unk):
                return seq if isinstance(seq, E.Unk) else idx
            if isinstance(seq, (str, list, bytearray, bytes)):
                i = self.num(idx)
                if not 0 <= i < len(seq):
                    raise E._Throw("IndexOutOfRangeException")
                return E.PSChar(seq[i]) if isinstance(seq, str) else seq[i]
            if isinstance(seq, dict):
                got = seq.get(self._cs_key(idx), seq)
                if got is seq:
                    raise E._Throw("KeyNotFoundException")
                return got
            return self.index(seq, idx)
        if k == "csassign":
            v = self.cs_as(n[3], self.eval(n[4]))
            self.cs_store(n[2], v, n[1])
            return v
        if k == "csinc":
            cur = self.eval(n[3])
            if isinstance(cur, E.Unk):
                return cur
            new = self.cs_as(n[5], self.num(cur) + (1 if n[2] == "++" else -1))
            self.cs_store(n[3], new, n[1])
            return new if n[4] else cur
        if k == "csas":
            return self.cs_as(n[2], self.eval(n[3]), explicit=len(n) > 4)
        if k == "csun":
            v = self.eval(n[3])
            if isinstance(v, E.Unk):
                return v
            if n[2] == "!":
                t = self.truth(v)
                return E.Unk("a condition in C#") if t is None else not t
            if isinstance(v, float):
                return -v if n[2] == "-" else v
            x = self.num(v)
            return csharp.wrap(n[4] if n[4] not in ("byte", "ushort", "char", "short", "sbyte") else "int",
                               -x if n[2] == "-" else ~x if n[2] == "~" else x)
        if k == "csseq":
            v = self.eval(n[2])
            if isinstance(v, str):
                return E.PSList(map(E.PSChar, v))
            if isinstance(v, dict):
                return E.PSList([{"key": a, "value": b} for a, b in v.items()])
            return v
        if k == "csarray":
            items = [self.cs_as(n[2] if n[2] != "var" else None, self.eval(x)) for x in n[3]]
            if n[2] == "byte":
                return E.tag(E.RBytes(items), ("number array",)) if not any(isinstance(x, E.Unk) for x in items) else E.Unk("an array in C#")
            return E.PSList(items)
        if k == "csnewarr":
            size = self.num(self.eval(n[3]))
            if size < 0 or size > (T.MAX_OUT if n[2] == "byte" else E.MAX_ITEMS // 4):
                raise E.Limit("array too large")
            self.array_left -= size if n[2] == "byte" else size * 8
            if self.array_left < 0:
                raise E.Limit("too many arrays")
            return E.RBytes(size) if n[2] == "byte" else E.PSList([self.cs_zero(n[2])] * size)
        if k == "cszero":
            return self.cs_zero(n[2])
        if k == "cslambda":
            return E.ScriptBlock([("param", n[1], n[2]), *n[3]], "")
        if k == "csmake":
            o = self.eval(n[2])
            for name, *vals in n[3]:
                got = [self.eval(x) for x in vals]
                if name is not None:
                    self.set_member(o, name, got[0])
                elif isinstance(o, dict) and len(got) == 2:
                    o[self._cs_key(got[0])] = got[1]
                elif isinstance(o, list):
                    o.append(got[0])
            return o
        if k == "cscall":
            return self.cs_call(n)
        raise ValueError(f"cannot evaluate {k}")

    def _cs_key(self, v: Any) -> str:
        return self.text(v)

    def cs_store(self, ref: tuple, v: Any, line: int) -> None:
        E = _e()
        if ref[0] == "csindex":
            seq, idx = self.eval(ref[2]), self.eval(ref[3])
            if isinstance(seq, dict):
                seq[self._cs_key(idx)] = v
            elif isinstance(seq, (list, bytearray)):
                i = self.num(idx)
                if not 0 <= i < len(seq):
                    raise E._Throw("IndexOutOfRangeException")
                if isinstance(v, E.Unk) and isinstance(seq, bytearray):
                    raise E._Throw(v.why)
                seq[i] = self.num(v) & 0xFF if isinstance(seq, bytearray) else v
        elif ref[0] == "member":
            target = self.eval(ref[2])
            if isinstance(target, E.TypeRef):
                c = self.find_class(target.name)
                if c:
                    self.set_static(c, ref[3][2], v)
            else:
                self.set_member(target, ref[3][2], v)
        elif ref[0] == "var":
            self.set(ref[2], v)
        else:
            raise E._Throw("an assignment not followed in C#")

    def cs_binary(self, op: str, a: Any, b: Any, typ: str | None) -> Any:
        E = _e()
        if isinstance(a, E.Unk) or isinstance(b, E.Unk):
            return a if isinstance(a, E.Unk) else b
        texts = [x for x in (a, b) if isinstance(x, str) and not isinstance(x, E.PSChar)]
        if op in ("==", "!="):
            if texts or a is None or b is None:
                same = a is b or (isinstance(a, str) and isinstance(b, str) and str(a) == str(b))
            elif isinstance(a, (int, float, str)) and isinstance(b, (int, float, str)):
                same = self._cs_num(a) == self._cs_num(b)
            else:
                same = a is b
            return same if op == "==" else not same
        if op == "+" and (texts or typ == "string"):
            sa, sb = self.text(a), self.text(b)
            if len(sa) + len(sb) > T.MAX_OUT:
                raise E.Limit("value too large")
            r = E.rec(a) or E.rec(b)
            return E.tag(sa + sb, r) if r else sa + sb
        if isinstance(a, bool) and isinstance(b, bool) and op in ("&", "|", "^"):
            return {"&": a and b, "|": a or b, "^": a != b}[op]
        x, y = self._cs_num(a), self._cs_num(b)
        if op in ("<", ">", "<=", ">="):
            return {"<": x < y, ">": x > y, "<=": x <= y, ">=": x >= y}[op]
        if isinstance(x, float) or isinstance(y, float):
            if op in ("/", "%") and not y:
                return math.nan
            return {"+": x + y, "-": x - y, "*": x * y, "/": x / y if y else 0.0, "%": math.fmod(x, y) if y else 0.0}.get(op, 0.0)
        if op in ("/", "%"):
            if not y:
                raise E._Throw("DivideByZeroException")
            out = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1) if op == "/" else E._rem(x, y)
        elif op in ("<<", ">>"):
            bits = 64 if typ in ("long", "ulong") else 32
            y &= bits - 1
            out = x << y if op == "<<" else x >> y
        elif op == "*":
            out = arith.times(x, y)
        else:
            out = {"+": x + y, "-": x - y, "&": x & y, "|": x | y, "^": x ^ y}[op]
        return csharp.wrap(typ or ("int" if -(1 << 31) <= x < 1 << 31 and -(1 << 31) <= y < 1 << 31 else None), out)

    def _cs_num(self, v: Any) -> Any:
        return v if isinstance(v, (int, float)) and not isinstance(v, bool) else ord(v) if isinstance(v, str) and len(v) == 1 else self.num(v)

    def cs_call(self, n: tuple) -> Any:  # noqa: C901
        E = _e()
        target = self.eval(n[2])
        name = n[3][2]
        args = [self.eval(a) for a in n[4]]
        low = name.lower()
        if isinstance(target, E.TypeRef):
            t = target.name
            if low == "new" and (_COLLECTION.match(E.norm_type(t)) or re.match(r"(?i)(?:list|stack|queue|hashset|dictionary)\[", t)):
                return self.collection(t, args)
            if low in ("parse", "tryparse") and t.lower() in (*csharp._RANGE, "double", "float"):
                text = self.text(args[0]).strip()
                base = 16 if len(args) > 1 and re.search(r"(?i)hex|515|512", self.text(args[1])) else 10
                try:
                    return csharp.wrap(t.lower(), int(text, base))
                except ValueError as exc:
                    raise E._Throw(f"FormatException: {text[:40]!r}") from exc
            if t.lower() == "string" and low == "join" and len(args) == 2 and isinstance(args[1], str):
                return args[1]
            if E.norm_type(t) == "linq" and args and low not in ("range", "repeat"):
                got = self.linq(args[0], low, args[1:])
                if got is not NotImplemented:
                    return got
            if low in ("range", "repeat") and E.norm_type(t) == "linq" and len(args) == 2:
                count = self.num(args[1])
                if count > E.MAX_LOOP:
                    raise E.Limit("range too long")
                return E.PSList(range(self.num(args[0]), self.num(args[0]) + count)) if low == "range" else E.PSList([args[0]] * count)
            return self.call_static(target, name, args, n)
        if target is None:
            raise E._Throw(f"NullReferenceException ({name})")
        if low in _LINQ and isinstance(target, (list, bytearray, bytes)) or low in _LINQ - {"any", "count", "tolist"} and isinstance(target, str) \
                or low in ("add", "insert", "clear", "removeat", "removerange", "sort") and isinstance(target, list):
            got = self.linq(target, low, args)
            if got is not NotImplemented:
                return got
        if isinstance(target, str) and low in ("startswith", "endswith", "contains", "indexof", "equals") and args:
            what = self.text(args[0])
            whole = len(args) > 1 and "ignorecase" in self.text(args[-1]).lower()
            src = str(target)
            if whole:
                src, what = src.lower(), what.lower()
            if low == "indexof":
                return src.find(what, self.num(args[1])) if len(args) > 1 and isinstance(args[1], int) else src.find(what)
            return {"startswith": src.startswith(what), "endswith": src.endswith(what), "contains": what in src, "equals": src == what}[low]
        if isinstance(target, dict) and low in ("containskey", "add", "trygetvalue"):
            key = self._cs_key(args[0])
            if low == "add":
                target[key] = args[1]
                return None
            return key in target if low == "containskey" else target.get(key)
        if low == "equals" and args and not isinstance(target, E.Obj):
            return self.cs_binary("==", target, args[0], None)
        return self.call_method(target, name, args, n)

    def collection(self, tname: str, args: list) -> Any:
        """``List<byte>``, ``Stack``, ``Dictionary``…"""
        E = _e()
        low = tname.lower()
        head = low.split("[")[0].rsplit(".", 1)[-1]
        if head in ("dictionary", "sorteddictionary", "sortedlist"):
            return {}
        out = E.PSList(self.iterate(args[0]) if args and isinstance(args[0], (list, bytearray)) else [])
        m = re.search(r"\[([\w.]+)\]$", low)
        out.elem = {"uint8": "byte"}.get(e := m.group(1).removeprefix("system."), e) if m else ""
        out.head = head
        return out

    def linq(self, seq: Any, name: str, args: list) -> Any:  # noqa: C901
        """The LINQ and List<T> methods loaders use, over a list held here."""
        E = _e()
        fn = args[0] if args and isinstance(args[0], E.ScriptBlock) else None
        two = bool(fn) and fn.body and fn.body[0][0] == "param" and len(fn.body[0][2]) > 1
        items: Any = seq if isinstance(seq, list) else [E.PSChar(c) for c in seq] if isinstance(seq, str) else list(seq)
        is_bytes = isinstance(seq, (bytearray, bytes)) or getattr(seq, "elem", "") == "byte"

        def back(v: Any) -> Any:
            v = E.PSList(v)
            if len(v) > E.MAX_ITEMS:
                raise E.Limit("list too large")
            if is_bytes:
                v.elem = "byte"
            return E.tag(v, E.rec(seq))

        def call(x: Any, i: int) -> Any:
            return self.run_sb(fn, [x, i] if two else [x])
        if name == "add":
            if len(seq) >= E.MAX_ITEMS:
                raise E.Limit("list too large")
            seq.append(self.num(args[0]) & 0xFF if is_bytes else args[0])
            return None
        if name == "insert":
            seq.insert(self.num(args[0]), args[1])
            return None
        if name == "clear":
            seq.clear()
            return None
        if name == "removeat":
            del seq[self.num(args[0])]
            return None
        if name == "removerange":
            del seq[self.num(args[0]):self.num(args[0]) + self.num(args[1])]
            return None
        if name == "sort":
            return NotImplemented
        if name == "toarray":
            return E.tag(E.RBytes(self.num(x) & 0xFF for x in items), E.rec(seq)) if is_bytes else E.tag(E.PSList(items), E.rec(seq))
        if name in ("tolist", "asenumerable", "cast", "oftype"):
            return back(items)
        if name == "select" and fn:
            return E.tag(E.PSList(call(x, i) for i, x in enumerate(items)), E.rec(seq))
        if name == "selectmany" and fn:
            return E.PSList(y for i, x in enumerate(items) for y in self.iterate(call(x, i)))
        if name == "where" and fn:
            return back(x for i, x in enumerate(items) if self.truth(call(x, i)))
        if name == "reverse":
            if getattr(seq, "elem", None) is not None and getattr(seq, "head", "") == "list":     # List<T>.Reverse(): in place
                seq.reverse()
                return seq
            return E.tag(back(reversed(items)), E.rec(seq) + ("reverse",))
        if name in ("skip", "take"):
            k = max(0, self.num(args[0]))
            return back(items[k:] if name == "skip" else items[:k])
        if name == "concat":
            return back([*items, *self.iterate(args[0])])
        if name == "aggregate" and args and isinstance(args[-1], E.ScriptBlock):
            f = args[-1]
            acc, rest = (args[0], items) if len(args) > 1 else (items[0], items[1:])
            for x in rest:
                acc = self.run_sb(f, [acc, x])
            return acc
        if name in ("sum", "max", "min"):
            vals = [self._cs_num(call(x, i) if fn else x) for i, x in enumerate(items)]
            return {"sum": sum, "max": max, "min": min}[name](vals) if vals else 0
        if name in ("any", "all", "count"):
            hits = [bool(self.truth(call(x, i))) for i, x in enumerate(items)] if fn else [True] * len(items)
            return any(hits) if name == "any" else all(hits) if name == "all" else sum(hits)
        if name in ("first", "firstordefault", "last", "lastordefault", "single"):
            hits = [x for i, x in enumerate(items) if not fn or self.truth(call(x, i))]
            return hits[0 if not name.startswith("last") else -1] if hits else None
        if name == "elementat":
            return items[self.num(args[0])]
        if name == "zip" and len(args) > 1:
            return E.PSList(self.run_sb(args[1], [x, y]) for x, y in zip(items, self.iterate(args[0])))
        if name == "sequenceequal":
            return list(items) == list(self.iterate(args[0]))
        if name == "distinct":
            return back(dict.fromkeys(items))
        return NotImplemented

    # -- [powershell]::Create(), runspaces ---------------------------------------------------------------------
    def ps_method(self, o: Any, n: str, args: list, line: int | None) -> Any:
        """A PowerShell instance: the scripts and commands added to it run when it is invoked."""
        E = _e()
        steps = o.props.setdefault("", [])
        if n == "addscript":
            steps.append(["script", args[0] if args else "", [], {}])
        elif n in ("addcommand", "addstatement"):
            steps.append(["command" if n == "addcommand" else "end", args[0] if args else "", [], {}])
        elif n in ("addargument", "addparameter", "addparameters") and steps:
            last = steps[-1]
            if n == "addargument":
                last[2].append(args[0] if args else None)
            elif n == "addparameter" and args:
                last[3][self.text(args[0])] = args[1] if len(args) > 1 else True
            elif args and isinstance(args[0], dict):
                last[3].update(args[0])
            elif args:
                last[2] += self.iterate(args[0])
        elif n in ("invoke", "begininvoke", "invokeasync", "begininvokeasync"):
            out: Any = None
            todo, o.props[""] = list(steps), []
            for i, (kind, what, pos, named) in enumerate(todo):
                given = [("pos", a) for a in pos] + [("named", k, v) for k, v in named.items()]
                if kind == "end":
                    out = None
                elif isinstance(what, E.Unk) or kind == "script":
                    out = self.run_added(what, given, line)
                elif E.CMDLETS and self.resolve_name(self.text(what)) or self.text(what).lower() in self.functions:
                    out = self.invoke_command(self.text(what), given, line, None, out)
                else:
                    out = self.invoke_command(self.text(what), given, line, ("command", line, ("str", line, self.text(what)), [], None), out)
            o.props["result"] = out
            return E.Obj("asyncresult", props={"iscompleted": True, "result": out}) if n.startswith("begin") else out
        elif n == "endinvoke":
            return o.props.get("result")
        elif n in ("dispose", "stop", "close"):
            return None
        return o

    def run_added(self, what: Any, given: list, line: int | None) -> Any:
        E = _e()
        sink = "[powershell]::AddScript"
        if isinstance(what, E.ScriptBlock) and what.body is not None:
            body = what.body
        elif not given or isinstance(what, E.Unk):
            return self.run_code(what if not isinstance(what, E.ScriptBlock) else E.tag(what.text or "", what.recipe), sink, line)
        else:
            code = what.text or "" if isinstance(what, E.ScriptBlock) else self.text(what)
            self.sinks.exec_(self.to_value(E.tag(code, E.rec(what))), sink, line)
            body = parse(code)
        params = next((st[2] for st in body if st[0] == "param"), [])
        try:
            return self.invoke_body("AddScript", params, body, given, None)
        except (E._Break, E._Continue):
            return None

    # -- [xml] ------------------------------------------------------------------------------------------------
    def xml(self, v: Any) -> Any:
        E = _e()
        text = self.text(v) if not isinstance(v, (bytes, bytearray)) else bytes(v).decode("utf-8", "replace")
        if isinstance(v, E.Obj):
            return v
        if len(text) > MAX_XML:
            raise E.Limit("XML too large")
        try:
            from defusedxml.ElementTree import fromstring
            root = fromstring(re.sub(r"^\s*<\?xml[^>]*\?>", "", text.lstrip("\ufeff")))
        except Exception as exc:  # noqa: BLE001  (not XML, or with entities: refused)
            raise E._Throw(f"not XML: {type(exc).__name__}") from exc
        return E.Obj("xml", node=None, root=root, recipe=E.rec(v))

    def xml_member(self, o: Any, n: str) -> Any:
        E = _e()

        def tag_of(x: Any) -> str:
            return str(x.tag).rsplit("}", 1)[-1]

        def shown(x: Any) -> Any:
            if len(x) or x.attrib:
                return E.Obj("xml", node=x, root=o.root, recipe=o.recipe)
            return E.tag(x.text or "", o.recipe) if o.recipe else x.text or ""
        if o.node is None:
            return shown(o.root) if n == "documentelement" or tag_of(o.root).lower() == n else \
                E.PSList([shown(o.root)]) if n == "childnodes" else None
        x = o.node
        if n in ("#text", "innertext", "#cdata-section", "innerxml"):
            return E.tag("".join(x.itertext()), o.recipe)
        if n in ("name", "localname") and not any(tag_of(c).lower() == n for c in x) and n not in {k.lower() for k in x.attrib}:
            return tag_of(x)
        for k, val in x.attrib.items():
            if k.rsplit("}", 1)[-1].lower() == n:
                return E.tag(val, o.recipe) if o.recipe else val
        kids = [shown(c) for c in x if n == "childnodes" or tag_of(c).lower() == n]
        return kids[0] if len(kids) == 1 and n != "childnodes" else E.PSList(kids) if kids else None

    def xml_method(self, o: Any, n: str, args: list) -> Any:
        E = _e()
        if n in ("loadxml", "load"):
            if n == "load":
                return E.Unk("an XML file or page read by the script")
            got = self.xml(args[0])
            o.root, o.node = got.root, None
            return None
        path = [p for p in re.sub(r"\[.*?\]|@", "", self.text(args[0]) if args else "").split("/") if p]
        if n not in ("selectsinglenode", "selectnodes", "getelementsbytagname") or not path:
            return E.Unk(f"{n}() of an XML document")
        if self.text(args[0]).split("/")[-1].startswith("@"):
            return E.Unk("an attribute selected in an XML document")
        want = path[-1].split(":")[-1].lower()
        base = o.node if o.node is not None else o.root
        found = [E.Obj("xml", node=x, root=o.root, recipe=o.recipe) for x in base.iter()
                 if isinstance(x.tag, str) and x.tag.rsplit("}", 1)[-1].lower() == want]
        return (found[0] if found else None) if n == "selectsinglenode" else E.PSList(found)

    # -- matches ----------------------------------------------------------------------------------------------------
    @staticmethod
    def match_obj(m: re.Match) -> Any:
        """A ``Match`` as a script block given to ``-replace`` / ``[regex]::Replace`` receives it."""
        E = _e()
        groups = E.PSList([E.Obj("match", props={"value": g or "", "success": g is not None}) for g in (m.group(0), *m.groups())])
        return E.Obj("match", props={"value": m.group(0), "index": m.start(), "length": len(m.group(0)), "success": True, "groups": groups})

    def replace_by(self, pattern: str, block: Any, src: str, flags: int, dollar: bool) -> str:
        E = _e()
        size = [0]

        def one(m: re.Match) -> str:
            self.tick()
            got = self.match_obj(m)
            v = self.run_sb(block, [got], dollar_=got if dollar else None)
            if isinstance(v, E.Unk):
                raise E._Throw(v.why)
            text = self.text(v)
            size[0] += len(text)
            if size[0] > T.MAX_OUT:
                raise E.Limit("value too large")
            return text
        try:
            return re.sub(E._net_regex(pattern), one, src, flags=flags)
        except re.error as exc:
            raise E._Throw(f"pattern not understood: {exc}") from exc

    def select_string(self, named: dict, pos: list, piped: Any) -> Any:
        E = _e()
        pats = [self.text(p) for p in self.iterate(named.get("pattern", pos[0] if pos else ""))]
        src = named.get("inputobject", piped)
        if src is None or isinstance(src, E.Unk):
            return src if src is not None else E.Unk("a file searched on the victim's machine")
        out: list = []
        for i, item in enumerate(self.iterate(src), 1):
            text = self.text(item)
            hits: list = []
            for p in pats:
                try:
                    rx = re.compile(re.escape(p) if "simplematch" in named else E._net_regex(p), 0 if "casesensitive" in named else re.I)
                except re.error:
                    continue
                for m in rx.finditer(text):
                    hits.append(self.match_obj(m))
                    if "allmatches" not in named or len(hits) >= MAX_MATCHES:
                        break
            if hits:
                out.append(E.Obj("matchinfo", props={"line": text, "linenumber": i, "matches": E.PSList(hits), "pattern": pats[0]}))
        return out[0] if len(out) == 1 else E.PSList(out)


_OTHER_TYPES = {"net.sockets.tcpclient", "net.http.httpclienthandler", "net.webproxy", "net.networkcredential", "console", "object",
                "threading.thread", "threading.mutex", "random", "intptr", "uintptr", "exception", "datetime", "timespan", "enum",
                "io.directory", "io.fileinfo", "io.stream", "io.filestream", "io.binaryreader", "io.binarywriter", "io.streamwriter",
                "io.filemode", "io.fileaccess", "io.seekorigin", "io.searchoption", "security.cryptography.hashalgorithm",
                "security.cryptography.icryptotransform", "security.cryptography.symmetricalgorithm", "security.cryptography.hashalgorithmname",
                "text.regularexpressions.regexoptions", "text.regularexpressions.match", "diagnostics.processwindowstyle",
                "reflection.methodinfo", "globalization.numberstyles", "globalization.cultureinfo", "stringcomparison",
                "stringsplitoptions", "threading.tasks.task", "microsoft.win32.registry", "microsoft.win32.registrykey", "xml.xmldocument"}
