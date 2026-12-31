"""C# compiled by a script (``Add-Type``), read into the tree :mod:`ps_eval` evaluates.

A PowerShell loader hides its decryption in a small C# class: ``Add-Type -TypeDefinition $src; [Q]::Run($bytes)``.
The classes of that source are parsed here into the same nodes as a PowerShell class, plus a few of their own
(``cs…``) for what C# does differently — integers that wrap at the size of their type, integer division, ``char``
arithmetic, comparisons that mind the case. They are then followed by the PowerShell evaluator: same .NET calls, same
limits on steps, time and sizes. Nothing is compiled.

A method with something not understood here (``unsafe``, ``goto``…) is left out on its own: the others still work.
"""

from __future__ import annotations

import functools
import re
from typing import Any, Callable

from .ps_parse import ParseError

MAX_SOURCE = 400_000
MAX_CLASSES = 400
MAX_NEST = 120

_TOK = re.compile(r"""
    (?P<ws>\s+|//[^\n]*|/\*.*?(?:\*/|\Z)|(?<![^\n])[ \t]*\#[^\n]*)
  | (?P<verb>(?:\$@|@\$|@)"(?:[^"]|"")*")
  | (?P<istr>\$"(?:[^"\\]|\\.)*")
  | (?P<str>"(?:[^"\\\n]|\\.)*")
  | (?P<char>'(?:[^'\\\n]|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{1,4}|\\.)')
  | (?P<num>0[xX][0-9A-Fa-f_]+[uUlL]*|0[bB][01_]+[uUlL]*|\d[\d_]*(?:\.\d+)?(?:[eE][+-]?\d+)?[uUlLfFdDmM]*)
  | (?P<id>@?[A-Za-z_\u0080-\uffff][\w\u0080-\uffff]*)
  | (?P<op><<=|>>=|\?\?=|=>|\+\+|--|&&|\|\||==|!=|<=|>=|\+=|-=|\*=|/=|%=|\^=|&=|\|=|<<|>>|\?\?|\?\.|::|[-+*/%^&|~!<>=?:;,.(){}\[\]])
""", re.X | re.S)
_ESC = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "\\": "\\", "'": "'", '"': '"'}
_MODS = {"public", "private", "protected", "internal", "static", "readonly", "const", "sealed", "abstract", "virtual", "override",
         "extern", "unsafe", "volatile", "new", "partial", "async"}
PRIMS = {"byte", "sbyte", "short", "ushort", "int", "uint", "long", "ulong", "char", "bool", "string", "object", "double",
         "float", "decimal", "void", "var", "dynamic"}
_NOT_A_NAME = {"return", "throw", "new", "if", "else", "for", "foreach", "while", "do", "switch", "case", "default", "break",
               "continue", "try", "catch", "finally", "using", "lock", "goto", "in", "is", "as", "typeof", "sizeof", "yield",
               "await", "fixed", "unsafe", "checked", "unchecked", "ref", "out", "this", "base", "null", "true", "false"}
_RANGE = {"sbyte": (8, True), "short": (16, True), "int": (32, True), "long": (64, True), "byte": (8, False),
          "ushort": (16, False), "uint": (32, False), "ulong": (64, False)}
_ALIAS = {"int32": "int", "uint32": "uint", "int64": "long", "uint64": "ulong", "int16": "short", "uint16": "ushort", "sbyte": "sbyte",
          "byte": "byte", "char": "char", "boolean": "bool", "string": "string", "object": "object", "double": "double", "single": "float"}
_BINARY = [["??"], ["||"], ["&&"], ["|"], ["^"], ["&"], ["==", "!="], ["<", ">", "<=", ">=", "is", "as"], ["<<", ">>"], ["+", "-"],
           ["*", "/", "%"]]
_LEVEL = {op: i for i, ops in enumerate(_BINARY) for op in ops}
_ASSIGN = {"=", "+=", "-=", "*=", "/=", "%=", "^=", "&=", "|=", "<<=", ">>=", "??="}


def _unescape(s: str) -> str:
    def one(m: re.Match) -> str:
        t = m.group(0)[1:]
        return chr(int(t[1:], 16) & 0x10FFFF) if t[0] in "uxU" and len(t) > 1 else _ESC.get(t, t)
    return re.sub(r"\\(?:u[0-9A-Fa-f]{4}|U00[01][0-9A-Fa-f]{5}|x[0-9A-Fa-f]{1,4}|.)", one, s, flags=re.S)


def tokenize(code: str) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    i = 0
    while i < len(code):
        m = _TOK.match(code, i)
        if not m:
            raise ParseError(f"C#: unexpected {code[i]!r}")
        i = m.end()
        k, t = m.lastgroup, m.group(0)
        if k == "ws":
            continue
        if k == "verb":
            body = t[t.index('"') + 1:-1].replace('""', '"')
            out.append(("istr" if "$" in t[:2] else "str", body))
        elif k == "istr":
            out.append(("istr", _unescape(t[2:-1])))
        elif k == "str":
            out.append(("str", _unescape(t[1:-1])))
        elif k == "char":
            out.append(("char", _unescape(t[1:-1])))
        elif k == "num":
            out.append(("num", t.replace("_", "")))
        elif k == "id":
            out.append(("id", t.lstrip("@")))
        else:
            out.append(("op", t))
    out.append(("eof", None))
    return out


class Method:
    def __init__(self, name: str, params: list, static: bool, ret: str, extern: bool = False) -> None:
        self.name, self.params, self.static, self.ret, self.extern = name, params, static, ret, extern
        self.body: list | None = None
        self.base: list | None = None
        self.why = ""


class ClassInfo:
    def __init__(self, name: str, space: str, bases: list[str]) -> None:
        self.name, self.space, self.bases = name, space, bases
        self.fields: dict[str, tuple[str, bool]] = {}        # name -> (type, static)
        self.inits: dict[str, Any] = {}
        self.methods: list[Method] = []
        self.enum: list[tuple[str, Any]] | None = None

    @functools.cached_property
    def named(self) -> dict[str, Method]:
        """Asked only once the class is complete."""
        return {m.name: m for m in reversed(self.methods)}


class Reader:
    """The classes of a C# source. ``known(name)`` says whether the evaluator knows a .NET type of that name."""

    def __init__(self, code: str, line: int, known: Callable[[str], bool]) -> None:
        self.t = tokenize(code[:MAX_SOURCE])
        self.i = 0
        self.line = line
        self.known = known
        self.usings: list[str] = []
        self.classes: dict[str, ClassInfo] = {}
        self.todo: list[tuple] = []                          # (class, method or field name, start, end, how)
        self.cls: ClassInfo | None = None
        self.locals: list[dict[str, tuple[str, str]]] = []   # name -> (name in the tree, type)
        self.types: dict[int, str | None] = {}
        self.keep: list = []
        self.count = 0
        self.nest = 0
        self.spelled: dict[str, list[str]] = {}
        self.owners: dict[tuple, Any] | None = None          # once every member is known: whose a bare name is
        self.halved: list[int] = []                          # ">>" read as the end of two generic types

    # -- helpers ----------------------------------------------------------------------------
    def at(self, v: str, k: int = 0) -> bool:
        t = self.t[min(self.i + k, len(self.t) - 1)]
        return t[0] in ("op", "id") and t[1] == v

    def kind(self, k: int = 0) -> str:
        return self.t[min(self.i + k, len(self.t) - 1)][0]

    def accept(self, v: str) -> bool:
        if self.at(v):
            self.i += 1
            return True
        return False

    def eat(self, v: str) -> None:
        if not self.accept(v):
            raise ParseError(f"C#: expected {v}, found {self.t[min(self.i, len(self.t) - 1)][1]!r}")

    def ident(self) -> str:
        if self.kind() != "id":
            raise ParseError(f"C#: a name expected, found {self.t[min(self.i, len(self.t) - 1)][1]!r}")
        self.i += 1
        return self.t[self.i - 1][1]

    def skip(self, a: str, b: str) -> int:
        """Past the group that opens here; where it closes."""
        depth = 0
        while self.kind() != "eof":
            if self.at(a):
                depth += 1
            elif self.at(b):
                depth -= 1
                if depth == 0:
                    self.i += 1
                    return self.i - 1
            self.i += 1
        raise ParseError(f"C#: {a} without its {b}")

    def node(self, n: tuple, typ: str | None = None) -> tuple:
        self.types[id(n)] = typ
        self.keep.append(n)
        return n

    def ty(self, n: Any) -> str | None:
        return self.types.get(id(n))

    # -- types --------------------------------------------------------------------------------
    def type_(self, pointer: bool = False) -> str:
        """A type's name; ParseError when there is none here."""
        name = self.ident()
        if name in _NOT_A_NAME:
            raise ParseError(f"C#: {name} is not a type")
        while self.at(".") and self.kind(1) == "id":
            self.i += 1
            name += "." + self.ident()
        if self.at("<"):
            self.i += 1
            args = []
            while not self.accept(">"):
                if self.at(">>"):                             # List<List<int>>
                    self.t[self.i] = ("op", ">")
                    self.halved.append(self.i)
                    break
                args.append(self.type_())
                if not self.at(">") and not self.at(">>"):
                    self.eat(",")
            name += "[" + ",".join(args) + "]"
        if self.at("?") and (self.kind(1) == "id" and not self.at(":", 2) or self.at(")", 1)):
            self.i += 1
        while self.at("[") and (self.at("]", 1) or self.at(",", 1)):
            self.i += 1
            while self.accept(","):
                pass
            self.eat("]")
            name += "[]"
        while pointer and self.accept("*"):
            name += "*"
        return _ALIAS.get(name.lower().removeprefix("system."), name) if name not in PRIMS else name

    def back(self, save: int) -> None:
        """To where a guess began: it was not a type after all."""
        self.i = save
        while self.halved and self.halved[-1] >= save:
            self.t[self.halved.pop()] = ("op", ">>")

    def try_type(self) -> str | None:
        save = self.i
        try:
            return self.type_()
        except ParseError:
            self.back(save)
            return None

    def full(self, name: str) -> str:
        """A type as the evaluator knows it: by its own name, or by one of the ``using`` namespaces."""
        if name in self.classes or name.split(".")[-1] in self.classes or name in PRIMS or self.known(name):
            return name
        head, br, tail = name.partition("[")
        for ns in self.usings:
            if self.known(f"{ns}.{name}") or (br and self.known(f"{ns}.{head}{br}{tail}")):
                return f"{ns}.{name}"
        return name

    # -- the source's outline --------------------------------------------------------------------
    def read(self) -> dict[str, ClassInfo]:
        self.outline("")
        self.owners = {}
        for cls, what, start, end, how in self.todo:
            self.cls, self.i, self.nest = cls, start, 0
            stop, self.t[end] = self.t[end], ("eof", None)
            try:
                if how == "init":
                    self.locals = [{}]
                    cls.inits[what] = self.array_init(cls.fields[what][0]) if self.at("{") else self.expr()
                else:
                    self.locals = [{}]
                    for p in what.params:
                        self.declare(p[0], p[1])
                    names = [(self.locals[0][p[0]][0], p[1], p[2], False) for p in what.params]
                    if how == "arrow":
                        body: list = [("return", self.line, self.expr())]
                    else:
                        body = []
                        while self.kind() != "eof":
                            body.append(self.statement())
                    what.body, what.params = body, names
            except (ParseError, RecursionError, IndexError) as exc:
                if how != "init":
                    what.why = str(exc) or "too deeply nested"
            finally:
                self.t[end] = stop
        return self.classes

    def outline(self, space: str) -> None:
        while self.kind() != "eof" and not self.at("}"):
            if self.accept("using"):
                if self.accept("static"):
                    pass
                name = self.ident()
                while self.accept("."):
                    name += "." + self.ident()
                if not self.at("="):
                    self.usings.append(name)
                while self.kind() != "eof" and not self.accept(";"):
                    self.i += 1
            elif self.accept("namespace"):
                name = self.ident()
                while self.accept("."):
                    name += "." + self.ident()
                if self.accept(";"):
                    continue
                self.eat("{")
                self.outline(f"{space}.{name}" if space else name)
                self.eat("}")
            elif self.at("["):
                self.skip("[", "]")
            elif self.kind() == "id" and self.t[self.i][1] in _MODS:
                self.i += 1
            elif self.at("class") or self.at("struct"):
                self.class_(space)
            elif self.at("enum"):
                self.enum_(space)
            elif self.at("interface") or self.at("delegate"):
                while self.kind() != "eof" and not self.at("{") and not self.at(";"):
                    self.i += 1
                if not self.accept(";"):
                    self.skip("{", "}")
            else:
                self.i += 1

    def new_class(self, name: str, space: str, bases: list[str]) -> ClassInfo:
        if len(self.classes) >= MAX_CLASSES:
            raise ParseError("C#: too many classes")
        c = self.classes[name] = ClassInfo(name, space, bases)
        return c

    def enum_(self, space: str) -> None:
        self.i += 1
        c = self.new_class(self.ident(), space, [])
        c.enum = []
        if self.accept(":"):
            self.type_()
        self.eat("{")
        while not self.accept("}"):
            if self.at("["):
                self.skip("[", "]")
                continue
            name = self.ident()
            val = None
            if self.accept("="):
                sign = -1 if self.accept("-") else 1
                if self.kind() == "num":
                    val = sign * int(self.number(self.t[self.i][1])[0])
                while self.kind() != "eof" and not self.at(",") and not self.at("}"):
                    self.i += 1
            c.enum.append((name, val))
            self.accept(",")

    def class_(self, space: str) -> None:
        self.i += 1
        name = self.ident()
        bases = []
        if self.at("<"):
            self.skip("<", ">")
        if self.accept(":"):
            while not self.at("{") and self.kind() != "eof":
                b = self.try_type()
                if b:
                    bases.append(b)
                else:
                    self.i += 1
        while not self.at("{") and self.kind() != "eof":
            self.i += 1
        c = self.new_class(name, space, bases)
        self.eat("{")
        while not self.accept("}"):
            if self.kind() == "eof":
                raise ParseError(f"C#: the class {name} does not end")
            self.member(c, space)

    def member(self, c: ClassInfo, space: str) -> None:
        mods = set()
        while True:
            if self.at("["):
                self.skip("[", "]")
            elif self.kind() == "id" and self.t[self.i][1] in _MODS:
                mods.add(self.ident())
            else:
                break
        if self.accept(";"):
            return
        if self.at("class") or self.at("struct"):
            return self.class_(space)
        if self.at("enum"):
            return self.enum_(space)
        if self.at("delegate") or self.at("event") or self.at("interface") or self.at("~"):
            while self.kind() != "eof" and not self.at("{") and not self.at(";"):
                self.i += 1
            if not self.accept(";"):
                self.skip("{", "}")
            return None
        static = bool(mods & {"static", "const"})
        ctor = self.kind() == "id" and self.t[self.i][1] == c.name and self.at("(", 1)
        typ = "void" if ctor else self.type_(pointer=True)
        name = self.inner(self.ident()) if not ctor else self.ident()
        if self.at("<"):                                       # T Get<T>(…)
            self.skip("<", ">")
        if self.at("("):
            m = Method(name if not ctor else ".cctor" if static else ".ctor", self.params(), static, typ, "extern" in mods)
            c.methods.append(m)
            if ctor and self.accept(":"):
                to_base = self.at("base")
                self.i += 1
                start = self.i
                end = self.skip("(", ")")
                if to_base:
                    save = self.i
                    self.i, self.cls, self.locals = start, c, [{}]
                    for p in m.params:
                        self.declare(p[0], p[1])
                    try:
                        m.base = self.args()
                    except ParseError:
                        pass
                    self.i = max(save, end + 1)
            while not self.at("{") and not self.at(";") and not self.at("=>") and self.kind() != "eof":
                self.i += 1
            self.body(c, m)
            return None
        if self.at("{"):                                       # a property
            c.fields[name] = (typ, static)
            self.i += 1
            while not self.accept("}"):
                if self.kind() == "eof":
                    raise ParseError("C#: a property does not end")
                if self.at("["):
                    self.skip("[", "]")
                elif self.kind() == "id" and self.t[self.i][1] in ("get", "set", "init"):
                    what = self.ident()
                    if self.accept(";"):
                        continue
                    m = Method(f"{what}_{name}", [["value", typ, None]] if what != "get" else [], static, typ if what == "get" else "void")
                    c.methods.append(m)
                    self.body(c, m)
                else:
                    self.i += 1
            if self.at("="):
                self.i += 1
                self.initial(c, name)
                self.accept(";")
            return None
        if self.at("=>"):
            c.fields[name] = (typ, static)
            m = Method(f"get_{name}", [], static, typ)
            c.methods.append(m)
            return self.body(c, m)
        while True:                                            # fields: int a = 1, b;
            c.fields[name] = (typ, static)
            if self.accept("="):
                self.initial(c, name)
            if not self.accept(","):
                break
            name = self.inner(self.ident())
        self.eat(";")
        return None

    def initial(self, c: ClassInfo, name: str) -> None:
        start, depth = self.i, 0
        while self.kind() != "eof":
            if self.at("(") or self.at("{") or self.at("["):
                depth += 1
            elif self.at(")") or self.at("}") or self.at("]"):
                depth -= 1
            elif depth == 0 and (self.at(";") or self.at(",") and self.kind(1) == "id" and (self.at("=", 2) or self.at(",", 2) or self.at(";", 2))):
                break
            self.i += 1
        self.todo.append((c, name, start, self.i, "init"))

    def body(self, c: ClassInfo, m: Method) -> None:
        if self.accept(";"):
            return
        if self.accept("=>"):
            start = self.i
            while self.kind() != "eof" and not self.at(";"):
                self.skip("{", "}") if self.at("{") else self.skip("(", ")") if self.at("(") else self.__setattr__("i", self.i + 1)
            self.todo.append((c, m, start, self.i, "arrow"))
            self.accept(";")
            return
        start = self.i + 1
        self.todo.append((c, m, start, self.skip("{", "}"), "body"))

    def params(self) -> list:
        self.eat("(")
        out = []
        while not self.accept(")"):
            while self.at("["):
                self.skip("[", "]")
            while self.kind() == "id" and self.t[self.i][1] in ("ref", "out", "params", "this", "in"):
                self.i += 1
            typ = self.type_(pointer=True)
            name = self.ident()
            default = self.expr() if self.accept("=") else None
            out.append([name, typ, default])
            if not self.at(")"):
                self.eat(",")
        return out

    # -- statements ---------------------------------------------------------------------------
    def declare(self, name: str, typ: str) -> str:
        """A name of its own in the tree: the evaluator's variables do not mind the case, C#'s do."""
        self.count += 1
        inner = f"{name}'{self.count}"
        self.locals[-1][name] = (inner, typ)
        return inner

    def local(self, name: str) -> tuple[str, str] | None:
        return next((sc[name] for sc in reversed(self.locals) if name in sc), None)

    def block(self) -> list:
        self.locals.append({})
        try:
            if not self.accept("{"):
                return [self.statement()]
            out = []
            while not self.accept("}"):
                if self.kind() == "eof":
                    raise ParseError("C#: a block does not end")
                out.append(self.statement())
            return out
        finally:
            self.locals.pop()

    def statement(self) -> tuple:
        self.nest += 1
        try:
            if self.nest > MAX_NEST:
                raise ParseError("C#: too deeply nested")
            return self._statement()
        finally:
            self.nest -= 1

    def _statement(self) -> tuple:  # noqa: C901
        ln = self.line
        if self.accept(";"):
            return ("csblock", ln, [])
        if self.at("{"):
            return ("csblock", ln, self.block())
        word = self.t[self.i][1] if self.kind() == "id" else ""
        if word in ("if", "while", "lock", "fixed", "switch") and self.at("(", 1):
            self.i += 2
            if word == "fixed":
                raise ParseError("C#: fixed is not followed")
            cond = self.expr()
            self.eat(")")
            if word == "lock":
                return ("csblock", ln, self.block())
            if word == "while":
                return ("while", ln, cond, self.block())
            if word == "switch":
                return self.switch_(cond)
            branches = [(cond, self.block())]
            els = self.block() if self.accept("else") else None
            return ("if", ln, branches, els)
        if word == "do":
            self.i += 1
            body = self.block()
            self.eat("while")
            self.eat("(")
            cond = self.expr()
            self.eat(")")
            self.eat(";")
            return ("do", ln, body, cond, False)
        if word == "for":
            self.i += 1
            self.eat("(")
            self.locals.append({})
            try:
                init = ("csblock", ln, []) if self.at(";") else self.simple()
                self.eat(";")
                cond = None if self.at(";") else self.expr()
                self.eat(";")
                steps = []
                while not self.at(")"):
                    steps.append(("csdo", ln, self.expr()))
                    if not self.accept(","):
                        break
                self.eat(")")
                return ("csblock", ln, [init, ("for", ln, None, cond, ("csblock", ln, steps), self.block())])
            finally:
                self.locals.pop()
        if word == "foreach":
            self.i += 1
            self.eat("(")
            typ = self.type_()
            name = self.ident()
            self.eat("in")
            seq = self.expr()
            self.eat(")")
            self.locals.append({})
            try:
                seq_t = self.ty(seq) or ""
                inner = self.declare(name, typ if typ != "var" else ("char" if seq_t == "string" else seq_t[:-2] if seq_t.endswith("[]") else "var"))
                return ("foreach", ln, inner, ("csseq", ln, seq), self.block())
            finally:
                self.locals.pop()
        if word == "using" and self.at("(", 1):
            self.i += 2
            self.locals.append({})
            try:
                first = self.simple()
                self.eat(")")
                return ("csblock", ln, [first, ("csblock", ln, self.block())])
            finally:
                self.locals.pop()
        if word == "using":                                     # using var x = …;
            self.i += 1
        if word in ("checked", "unchecked") and self.at("{", 1):
            self.i += 1
            return ("csblock", ln, self.block())
        if word in ("unsafe", "goto", "yield"):
            raise ParseError(f"C#: {word} is not followed")
        if word == "try":
            self.i += 1
            body = self.block()
            catches, fin = [], []
            while True:
                if self.accept("catch"):
                    self.locals.append({})
                    var = None
                    types = []
                    if self.accept("("):
                        types = [self.type_()]
                        if self.kind() == "id":
                            var = self.declare(self.ident(), types[0])
                        self.eat(")")
                    if self.at("when"):
                        self.i += 1
                        self.skip("(", ")")
                    inner = self.block()
                    if var:
                        inner = [("csset", ln, var, ("coalesce", ln, ("member", ln, ("var", ln, "_"), ("str", ln, "exception"), False), ("var", ln, "_"))), *inner]
                    catches.append((types, inner))
                    self.locals.pop()
                elif self.accept("finally"):
                    fin = self.block()
                else:
                    return ("try", ln, body, catches, fin)
        if word in ("return", "throw"):
            self.i += 1
            val = None if self.at(";") else self.expr()
            self.eat(";")
            return (word, ln, val)
        if word in ("break", "continue"):
            self.i += 1
            self.eat(";")
            return (word, ln, None)
        st = self.simple()
        self.eat(";")
        return st

    def simple(self) -> tuple:
        """A declaration or an expression, without its ``;``."""
        ln = self.line
        save = self.i
        self.accept("const")
        typ = self.try_type()
        if typ and self.kind() == "id" and self.t[self.i][1] not in _NOT_A_NAME and (
                self.at("=", 1) or self.at(";", 1) or self.at(",", 1)):
            out = []
            while True:
                name = self.ident()
                val = None
                if self.accept("="):
                    val = self.array_init(typ) if self.at("{") else self.expr()
                t = typ if typ not in ("var", "dynamic") else (self.ty(val) or "var") if val is not None else "var"
                inner = self.declare(name, t)
                out.append(("csset", ln, inner, ("cszero", ln, typ) if val is None else ("csas", ln, t, val)))
                if not self.accept(","):
                    break
            return out[0] if len(out) == 1 else ("csblock", ln, out)
        self.back(save)
        return ("csdo", ln, self.expr())

    def switch_(self, subject: Any) -> tuple:
        ln = self.line
        self.eat("{")
        cases: list = []
        self.locals.append({})
        try:
            while not self.accept("}"):
                keys: list = []
                while True:
                    if self.accept("case"):
                        keys.append(self.expr())
                        self.eat(":")
                    elif self.at("default") and self.at(":", 1):
                        self.i += 2
                        keys.append(None)
                    else:
                        break
                if not keys:
                    raise ParseError("C#: a case expected")
                body = []
                while not self.at("case") and not self.at("}") and not (self.at("default") and self.at(":", 1)):
                    body.append(self.statement())
                cases.append((keys, body))
            return ("csswitch", ln, subject, cases)
        finally:
            self.locals.pop()

    # -- expressions ------------------------------------------------------------------------------
    def expr(self) -> Any:
        self.nest += 1
        try:
            if self.nest > MAX_NEST:
                raise ParseError("C#: too deeply nested")
            lam = self.lambda_()
            if lam:
                return lam
            left = self.binary(0)
            if self.accept("?"):
                yes = self.expr()
                self.eat(":")
                no = self.expr()
                return self.node(("ternary", self.line, left, yes, no), self.ty(yes))
            t = self.t[self.i]
            if t[0] == "op" and t[1] in _ASSIGN:
                self.i += 1
                right = self.expr()
                typ = self.ty(left)
                if t[1] not in ("=", "??="):
                    both = self.common(typ, self.ty(right), t[1][:-1])
                    right = self.node(("csbin", self.line, t[1][:-1], left, right, both), both)
                elif t[1] == "??=":
                    right = self.node(("coalesce", self.line, left, right), typ)
                return self.node(("csassign", self.line, left, typ, right), typ)
            return left
        finally:
            self.nest -= 1

    def lambda_(self) -> Any:
        save = self.i
        names: list[str] = []
        if self.accept("delegate"):
            names = [p[0] for p in self.params()] if self.at("(") else []
        elif self.kind() == "id" and self.at("=>", 1):
            names = [self.ident()]
            self.i += 1
        elif self.at("("):
            self.i += 1
            while not self.accept(")"):
                typ = self.try_type()
                if not typ:
                    self.back(save)
                    return None
                names.append(self.ident() if self.kind() == "id" else typ)
                if not self.at(")") and not self.accept(","):
                    self.back(save)
                    return None
            if not self.accept("=>"):
                self.back(save)
                return None
        else:
            return None
        self.locals.append({})
        try:
            params = [(self.declare(n, "var"), None, None, False) for n in names]
            body = self.block() if self.at("{") else [("return", self.line, self.expr())]
            return self.node(("cslambda", self.line, params, body))
        finally:
            self.locals.pop()

    @staticmethod
    def common(a: str | None, b: str | None, op: str) -> str | None:
        """The type two operands are computed in."""
        if op in ("<<", ">>"):
            return {"byte": "int", "sbyte": "int", "short": "int", "ushort": "int", "char": "int"}.get(a or "", a)
        if op == "+" and "string" in (a, b):
            return "string"
        nums = (*_RANGE, "char", "double", "float", "literal")
        if a not in nums or b not in nums:
            return None
        for t in ("double", "float", "ulong", "long"):
            if t in (a, b):
                return t
        if "uint" in (a, b):
            return "uint" if (a if b == "uint" else b) in ("uint", "byte", "ushort", "char", "literal") else "long"
        return "int"

    def binary(self, level: int) -> Any:
        left = self.unary()
        return self.climb(left, level)

    def climb(self, left: Any, level: int) -> Any:
        while True:
            t = self.t[self.i]
            op = t[1] if t[0] in ("op", "id") else None
            at = _LEVEL.get(op, -1) if isinstance(op, str) else -1
            if at < level:
                return left
            self.i += 1
            if op in ("is", "as"):
                typ = self.full(self.type_())
                if op == "is" and self.kind() == "id" and self.t[self.i][1] not in _NOT_A_NAME:
                    raise ParseError("C#: a pattern is not followed")
                left = self.node(("bin", self.line, op, left, ("type", self.line, typ)), "bool" if op == "is" else typ)
                continue
            right = self.unary()
            while True:
                n = self.t[self.i]
                nl = _LEVEL.get(n[1], -1) if n[0] in ("op", "id") and isinstance(n[1], str) else -1
                if nl <= at:
                    break
                right = self.climb(right, at + 1)
            if op == "??":
                left = self.node(("coalesce", self.line, left, right), self.ty(left))
                continue
            cmp_ = op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||")
            both = self.common(self.ty(left), self.ty(right), op)
            left = self.node(("csbin", self.line, op, left, right, None if cmp_ else both), "bool" if cmp_ else both)

    def unary(self) -> Any:
        self.nest += 1
        try:
            if self.nest > MAX_NEST:
                raise ParseError("C#: too deeply nested")
            ln = self.line
            for op in ("-", "+", "!", "~"):
                if self.accept(op):
                    v = self.unary()
                    t = self.ty(v)
                    return self.node(("csun", ln, op, v, t), t if op != "!" else "bool")
            for op in ("++", "--"):
                if self.accept(op):
                    v = self.unary()
                    return self.node(("csinc", ln, op, v, True, self.ty(v)), self.ty(v))
            if self.accept("await") or self.accept("ref") or self.accept("out"):
                return self.unary()
            if self.at("("):
                save = self.i
                self.i += 1
                typ = self.try_type()
                if typ and self.accept(")") and self._cast_follows(typ):
                    v = self.unary()
                    return self.node(("csas", ln, self.full(typ), v, True), typ)
                self.back(save)
            return self.postfix(self.primary())
        finally:
            self.nest -= 1

    def _cast_follows(self, typ: str) -> bool:
        k, v = self.t[self.i]
        if k in ("str", "istr", "char", "num"):
            return True
        if k == "id":
            return v not in ("is", "as")
        if v in ("(", "~", "!"):
            return True
        return v == "-" and typ in PRIMS

    def args(self) -> list:
        self.eat("(")
        out = []
        while not self.accept(")"):
            if self.kind() == "id" and self.at(":", 1):              # name: value
                self.i += 2
            if self.at("out") and self.kind(1) == "id" and self.kind(2) == "id":        # out int n
                self.i += 1
                typ = self.type_()
                out.append(("var", self.line, self.declare(self.ident(), typ)))
            else:
                out.append(self.expr())
            if not self.at(")"):
                self.eat(",")
        return out

    def number(self, t: str) -> tuple[int | float, str]:
        low = t.lower()
        if low.startswith("0x"):
            v = int(low.rstrip("ul"), 16)
        elif low.startswith("0b"):
            v = int(low.rstrip("ul"), 2)
        elif re.search(r"[.edfm]", low):
            return float(low.rstrip("fdm")), "double"
        else:
            v = int(low.rstrip("ul"))
        suffix = low[len(low.rstrip("ul")):]
        if "l" in suffix:
            return v, "ulong" if "u" in suffix else "long"
        if "u" in suffix or v >= 1 << 31:
            return v, "uint" if v < 1 << 32 else "long"
        return v, "literal"

    def primary(self) -> Any:  # noqa: C901
        ln = self.line
        k, v = self.t[self.i]
        if k == "num":
            self.i += 1
            n, typ = self.number(v)
            return self.node(("num", ln, n), typ)
        if k == "str":
            self.i += 1
            return self.node(("str", ln, v), "string")
        if k == "istr":
            self.i += 1
            return self.interpolated(v)
        if k == "char":
            self.i += 1
            return self.node(("cschar", ln, v), "char")
        if self.accept("("):
            e = self.expr()
            self.eat(")")
            return e
        if k != "id":
            raise ParseError(f"C#: unexpected {v!r}")
        if v in ("true", "false", "null"):
            self.i += 1
            return self.node(("var", ln, v), "bool" if v != "null" else None)
        if v == "new":
            return self.new_()
        if v in ("typeof", "default", "sizeof") and self.at("(", 1):
            self.i += 2
            typ = self.full(self.type_())
            self.eat(")")
            if v == "sizeof":
                return self.node(("num", ln, {"char": 2, "bool": 1}.get(typ, _RANGE.get(typ, (32, 0))[0] // 8)), "int")
            return self.node(("type", ln, typ) if v == "typeof" else ("cszero", ln, typ), None if v == "typeof" else typ)
        if v == "nameof" and self.at("(", 1):
            self.i += 1
            start = self.i
            self.skip("(", ")")
            return self.node(("str", ln, self.t[max(start, self.i - 2)][1]), "string")
        if v in ("checked", "unchecked") and self.at("(", 1):
            self.i += 2
            e = self.expr()
            self.eat(")")
            return e
        if v in ("this", "base"):
            self.i += 1
            return self.node(("var", ln, "this"), self.cls.name if self.cls else None)
        if v in _NOT_A_NAME:
            raise ParseError(f"C#: unexpected {v}")
        return self.name_()

    def inner(self, name: str) -> str:
        """A member as the tree names it: the evaluator does not mind the case, so ``k`` and ``K`` get names apart."""
        same = self.spelled.setdefault(name.lower(), [])
        if name not in same:
            same.append(name)
        return name if same[0] == name else f"{name}'{same.index(name)}"

    def owner(self, name: str, method: bool) -> tuple[ClassInfo, bool, str | None] | None:
        """The class of the source a bare name belongs to (its own, its bases, the others): (class, static, type)."""
        name = self.inner(name)
        key = (self.cls.name if self.cls else "", name, method)
        if self.owners is None:
            return self._owner(name, method)
        if key not in self.owners:
            self.owners[key] = self._owner(name, method)
        return self.owners[key]

    def _owner(self, name: str, method: bool) -> tuple[ClassInfo, bool, str | None] | None:
        chain: list[ClassInfo] = []
        c = self.cls
        while c and c not in chain:
            chain.append(c)
            c = next((self.classes[b.split(".")[-1]] for b in c.bases if b.split(".")[-1] in self.classes), None)
        for c in chain + [x for x in self.classes.values() if x not in chain]:
            if method:
                m = next((m for m in c.methods if m.name == name), None)
                if m:
                    return (c, m.static, m.ret) if c in chain or m.static else None
            elif name in c.fields:
                typ, static = c.fields[name]
                return (c, static, typ) if c in chain or static else None
        return None

    def name_(self) -> Any:
        ln = self.line
        name = self.ident()
        loc = self.local(name)
        if loc and not self.at("(") or loc and loc[1] not in PRIMS:
            var = self.node(("var", ln, loc[0]), loc[1] if loc[1] != "var" else None)
            if self.at("("):                                    # f(x): a delegate
                return self.node(("cscall", ln, var, ("str", ln, "Invoke"), self.args(), False))
            return var
        if self.at("("):
            own = self.owner(name, True)
            if own:
                target = ("type", ln, own[0].name) if own[1] else ("var", ln, "this")
                return self.node(("cscall", ln, target, ("str", ln, self.inner(name)), self.args(), own[1]), own[2])
            field = self.owner(name, False)
            if field:
                return self.node(("cscall", ln, self.field(name, field), ("str", ln, "Invoke"), self.args(), False))
            raise ParseError(f"C#: {name}() is not in the source")
        own = self.owner(name, False)
        if own and name not in self.classes:
            return self.field(name, own)
        # a type: the shortest dotted name known, or all of it but the member
        parts, ends = [name], [self.i]
        save = self.i
        while self.at(".") and self.kind(1) == "id":
            self.i += 1
            parts.append(self.ident())
            ends.append(self.i)
        for n in range(1, len(parts) + 1):
            full = ".".join(parts[:n])
            if full in self.classes or full in PRIMS or self.known(self.full(full)):
                break
        else:
            n = max(1, len(parts) - 1)
        self.i = ends[n - 1] if n <= len(ends) else save
        typ = ".".join(parts[:n])
        if self.at("<"):                                        # List<int>.… : not a value
            raise ParseError("C#: a generic type here is not followed")
        return self.node(("type", ln, self.full(typ)))

    def field(self, name: str, own: tuple) -> Any:
        target = ("type", self.line, own[0].name) if own[1] else ("var", self.line, "this")
        return self.node(("member", self.line, target, ("str", self.line, self.inner(name)), own[1]), own[2])

    def postfix(self, left: Any) -> Any:
        ln = self.line
        while True:
            if self.accept(".") or self.accept("?."):
                name = self.ident()
                static = left[0] == "type"
                if name.lower() in self.spelled and ((left[2] if static else self.ty(left)) or "").split(".")[-1] in self.classes:
                    name = self.inner(name)
                if self.at("<"):                                 # x.Cast<byte>()
                    save = self.i
                    try:
                        self.i += 1
                        while not self.accept(">"):
                            self.type_()
                            self.accept(",")
                        if not self.at("("):
                            raise ParseError("C#: not a generic call")
                    except ParseError:
                        self.back(save)
                if self.at("("):
                    owner = self.classes.get(left[2]) if static else self.classes.get(self.ty(left) or "")
                    m = owner.named.get(name) if owner else None
                    typ = m.ret if m else _RETURNS.get(name) if name != "GetBytes" else "byte[]"
                    left = self.node(("cscall", ln, left, ("str", ln, name), self.args(), static), typ)
                    continue
                owner = self.classes.get(left[2]) if static else self.classes.get(self.ty(left) or "")
                typ = owner.fields[name][0] if owner and name in owner.fields else "int" if name in ("Length", "Count") else \
                    "string" if name in ("Empty", "Value", "NewLine") else None
                left = self.node(("member", ln, left, ("str", ln, name), static), typ)
                continue
            if self.at("["):
                self.i += 1
                idx = [self.expr()]
                while self.accept(","):
                    idx.append(self.expr())
                self.eat("]")
                if len(idx) > 1:
                    raise ParseError("C#: an array of two dimensions is not followed")
                t = self.ty(left) or ""
                m = re.search(r"\[([\w.]+)\]$", t)
                left = self.node(("csindex", ln, left, idx[0]), "char" if t == "string" else t[:-2] if t.endswith("[]") else m.group(1) if m else None)
                continue
            if self.at("++") or self.at("--"):
                op = self.t[self.i][1]
                self.i += 1
                left = self.node(("csinc", ln, op, left, False, self.ty(left)), self.ty(left))
                continue
            return left

    def new_(self) -> Any:
        ln = self.line
        self.eat("new")
        if self.at("["):                                         # new[] { … }
            self.i += 1
            self.eat("]")
            return self.array_init("var[]")
        if self.at("{"):
            raise ParseError("C#: an anonymous object is not followed")
        typ = self.type_()
        if typ.endswith("[]") and self.at("{"):
            return self.array_init(typ)
        if self.at("["):                                         # new byte[n], new byte[n][]
            self.i += 1
            size = self.expr()
            self.eat("]")
            while self.at("[") and self.at("]", 1):
                self.i += 2
                typ += "[]"
            if self.at("{"):
                return self.array_init(typ + "[]")
            return self.node(("csnewarr", ln, typ, size), typ + "[]")
        args = self.args() if self.at("(") else []
        made = self.node(("cscall", ln, ("type", ln, self.full(typ)), ("str", ln, "new"), args, True), typ)
        if not self.at("{"):
            return made
        self.i += 1                                              # new X { A = 1 }, new List<int> { 1, 2 }
        sets: list = []
        while not self.accept("}"):
            if self.kind() == "id" and self.at("=", 1):
                name = self.ident()
                name = self.inner(name) if typ in self.classes else name
                self.i += 1
                sets.append((name, self.expr()))
            elif self.at("{"):
                self.i += 1
                pair = [self.expr()]
                while self.accept(","):
                    pair.append(self.expr())
                self.eat("}")
                sets.append((None, *pair))
            else:
                sets.append((None, self.expr()))
            if not self.at("}"):
                self.eat(",")
        return self.node(("csmake", ln, made, sets), typ)

    def array_init(self, typ: str) -> Any:
        ln = self.line
        self.eat("{")
        items = []
        elem = typ[:-2] if typ.endswith("[]") else typ
        while not self.accept("}"):
            items.append(self.array_init(elem) if self.at("{") else self.expr())
            if not self.at("}"):
                self.eat(",")
        return self.node(("csarray", ln, elem, items), typ)

    def interpolated(self, s: str) -> Any:
        ln = self.line
        out: Any = self.node(("str", ln, ""), "string")
        pos = 0
        for m in re.finditer(r"\{\{|\}\}|\{([^{}:]+)(?::([^{}]*))?\}", s):
            piece = s[pos:m.start()] + (m.group(0)[0] if m.group(1) is None else "")
            out = self.node(("csbin", ln, "+", out, ("str", ln, piece), "string"), "string")
            pos = m.end()
            if m.group(1) is not None:
                toks, at = self.t, self.i
                self.t, self.i = tokenize(m.group(1)), 0
                try:
                    inner = self.expr()
                finally:
                    self.t, self.i = toks, at
                if m.group(2):
                    inner = ("bin", ln, "f", ("str", ln, "{0:" + m.group(2) + "}"), ("array", ln, [inner]))
                out = self.node(("csbin", ln, "+", out, inner, "string"), "string")
        return self.node(("csbin", ln, "+", out, ("str", ln, s[pos:]), "string"), "string")


_RETURNS = {"Substring": "string", "ToString": "string", "Replace": "string", "GetString": "string", "Trim": "string", "ToUpper": "string",
            "ToLower": "string", "ToCharArray": "char[]", "FromBase64String": "byte[]", "ToBase64String": "string", "IndexOf": "int",
            "ToInt32": "int", "ToByte": "byte", "ToUInt32": "uint", "Split": "string[]", "Join": "string", "Concat": None, "Format": "string",
            "ReadAllBytes": "byte[]", "DownloadData": "byte[]", "DownloadString": "string", "ComputeHash": "byte[]",
            "TransformFinalBlock": "byte[]", "ToChar": "char", "ToUInt64": "ulong", "ToInt64": "long"}


def wrap(typ: str | None, v: Any) -> Any:
    """An integer as a variable of that type holds it."""
    if typ == "literal":
        typ = "int"
    r = _RANGE.get(typ or "")
    if r is None or isinstance(v, bool) or not isinstance(v, int):
        return v
    bits, signed = r
    v = int(v) & ((1 << bits) - 1)
    return v - (1 << bits) if signed and v >> (bits - 1) else v
