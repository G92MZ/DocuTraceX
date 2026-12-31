"""The part of Python that loaders use to hide in plain sight: classes, generators, decorators, ``match``, context managers and the
small libraries around them (``itertools``, ``functools``, ``operator``, ``enum``, ``dataclasses``, threads).

A mixin of :class:`.py_eval.Interp`. Nothing is run: every method of a class of the script is walked like the rest of the code. The
objects of the script answer to Python's own protocol (``len``, ``iter``, ``^``…) by walking the method that defines it, so the
functions that already work with values work with them too. Generators are lazy: one that repeats a key for ever is common."""

from __future__ import annotations

import ast
import builtins as _b
import collections
import inspect
import keyword
from typing import Any, Callable, Iterator

MAX_CLASS_DEPTH = 40
MAX_PRODUCT = 2_000_000


class Scope(dict):
    """The names of a function, a class body or a comprehension."""

    def __init__(self, *a: Any, kind: str = "function", **k: Any) -> None:
        super().__init__(*a, **k)
        self.kind = kind
        self.glob: set[str] = set()
        self.nonl: set[str] = set()
        self.fields: list[str] = []


class Cls:
    """A class of the script."""

    def __init__(self, js: Any, name: str, bases: list[Any], ns: dict[str, Any]) -> None:
        self.js, self.name, self.bases, self.ns = js, name, bases, ns
        self.dataclass = False
        self.fields: list[str] = list(getattr(ns, "fields", []))
        mro: list[Cls] = [self]
        for b in bases:
            if isinstance(b, Cls):
                mro = [m for m in mro if m not in b.mro] + b.mro
        self.mro = mro[:MAX_CLASS_DEPTH]
        self.foreign = next((getattr(b, "name", "a class of a library") for m in self.mro for b in m.bases if not isinstance(b, Cls)), "")

    def find(self, name: str, after: "Cls | None" = None) -> Any:
        mro = self.mro
        if after is not None:
            mro = mro[mro.index(after) + 1:] if after in mro else []
        for m in mro:
            if name in m.ns:
                return m.ns[name]
        return _NONE

    def __iter__(self) -> Iterator[Any]:
        return iter(list(self.ns.get("__members__", {}).values()))

    def __getitem__(self, k: Any) -> Any:
        members = self.ns.get("__members__")
        return members[k] if members is not None else self          # K["A"]; list[int] in an annotation

    def __repr__(self) -> str:
        return f"<class {self.name}>"


_NONE = object()


class Bound:
    """A function of the script with its first argument."""

    def __init__(self, fn: Any, me: Any) -> None:
        self.fn, self.me = fn, me


class Prop:
    def __init__(self, get: Any, put: Any = None) -> None:
        self.get, self.put = get, put


class Static:
    def __init__(self, fn: Any, cls: bool) -> None:
        self.fn, self.cls = fn, cls


class Super:
    def __init__(self, owner: Cls, me: Any) -> None:
        self.owner, self.me = owner, me


class FieldDef:
    def __init__(self, value: Any, factory: Any) -> None:
        self.value, self.factory = value, factory


class Ctx:
    """What a function under ``@contextmanager`` gives."""

    def __init__(self, gen: Any) -> None:
        self.gen = gen


class EnumInt(int):
    name = ""

    @property
    def value(self) -> int:
        return int(self)


class EnumStr(str):
    name = ""

    @property
    def value(self) -> str:
        return str(self)


def _through(name: str) -> Callable[..., Any]:
    def go(self: "Inst", *a: Any) -> Any:
        fn = self.cls.find(name)
        if fn is _NONE:
            raise TypeError(f"{self.cls.name} has no {name}")
        return self.js.invoke(Bound(fn, self), list(a), {}, None)
    return go


class Inst:
    """An object of a class of the script."""

    def __init__(self, js: Any, cls: Cls) -> None:
        self.js, self.cls, self.d = js, cls, {}

    def _has(self, name: str) -> bool:
        return self.cls.find(name) is not _NONE

    def __iter__(self) -> Iterator[Any]:
        if self._has("__iter__"):
            got = _through("__iter__")(self)
            if isinstance(got, Inst):
                return _nexts(got)
            return iter(self.js.iterate(got))
        if self._has("__getitem__"):
            return _items(self)
        raise TypeError(f"{self.cls.name} is not iterable")

    def __bytes__(self) -> bytes:
        return bytes(_through("__bytes__")(self)) if self._has("__bytes__") else bytes(iter(self))

    def __bool__(self) -> bool:
        return bool(_through("__bool__")(self)) if self._has("__bool__") else bool(len(self)) if self._has("__len__") else True

    def __eq__(self, o: Any) -> bool:
        return bool(_through("__eq__")(self, o)) if self._has("__eq__") else self is o

    def __hash__(self) -> int:
        return id(self)

    def __str__(self) -> str:
        name = "__str__" if self._has("__str__") else "__repr__"
        return str(_through(name)(self)) if self._has(name) else f"<{self.cls.name} object>"

    __repr__ = __str__
    __len__, __getitem__, __setitem__, __contains__, __int__, __index__ = (
        _through(x) for x in ("__len__", "__getitem__", "__setitem__", "__contains__", "__int__", "__index__"))


def _binary(name: str, back: str) -> tuple[Callable[..., Any], Callable[..., Any]]:
    def there(self: Inst, o: Any) -> Any:
        return _through(name)(self, o) if self._has(name) else NotImplemented

    def here(self: Inst, o: Any) -> Any:
        return _through(back)(self, o) if self._has(back) else NotImplemented
    return there, here


for _n in ("add", "sub", "mul", "xor", "and", "or", "mod", "floordiv", "lshift", "rshift", "matmul"):
    _there, _here = _binary(f"__{_n}__", f"__r{_n}__")
    setattr(Inst, f"__{_n}__", _there)
    setattr(Inst, f"__r{_n}__", _here)


def _nexts(it: Inst) -> Iterator[Any]:
    while True:
        it.js.tick()
        try:
            v = it.js.invoke(Bound(it.cls.find("__next__"), it), [], {}, None)
        except Exception as e:  # noqa: BLE001
            if getattr(e, "kind", type(e).__name__) == "StopIteration":
                return
            raise
        yield v


def _items(it: Inst) -> Iterator[Any]:
    i = 0
    while True:
        it.js.tick()
        try:
            v = it.js.invoke(Bound(it.cls.find("__getitem__"), it), [i], {}, None)
        except Exception as e:  # noqa: BLE001
            if getattr(e, "kind", type(e).__name__) in ("IndexError", "StopIteration"):
                return
            raise
        yield v
        i += 1


def has_yield(body: Any) -> bool:
    """A function whose own code (not the ones inside it) has a ``yield``."""
    todo = list(body) if isinstance(body, list) else [body]
    while todo:
        n = todo.pop()
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            return True
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            todo.extend(ast.iter_child_nodes(n))
    return False


_SAME = {"functools.lru_cache", "functools.cache", "functools.wraps", "functools.total_ordering", "abc.abstractmethod", "typing.overload", "typing.final",
         "contextlib.asynccontextmanager", "enum.unique", "atexit.register", "typing.runtime_checkable", "functools.singledispatch"}
_ENUMS = {"enum.enum", "enum.intenum", "enum.strenum", "enum.flag", "enum.intflag"}
_OPS = {"xor": ast.BitXor, "add": ast.Add, "sub": ast.Sub, "mul": ast.Mult, "mod": ast.Mod, "and_": ast.BitAnd, "or_": ast.BitOr, "lshift": ast.LShift, "rshift": ast.RShift,
        "floordiv": ast.FloorDiv, "truediv": ast.Div, "concat": ast.Add, "pow": ast.Pow, "__xor__": ast.BitXor, "__add__": ast.Add, "ixor": ast.BitXor, "iadd": ast.Add}


class Objects:
    """Mixin of the interpreter."""

    # -- functions -----------------------------------------------------------------------------------------------------------------
    def chain(self) -> list[dict[str, Any]]:
        """The scopes that a function made here will see: not the body of the class around it."""
        return [s for s in self.scopes if getattr(s, "kind", "") != "class"]

    def decorated(self, fn: Any, decorators: list[Any], line: int | None) -> Any:
        from .py_eval import Module, Unk
        for d in reversed(decorators):
            if isinstance(d, ast.Attribute) and d.attr in ("setter", "getter", "deleter") and isinstance(d.value, ast.Name):
                old = self.scopes[-1].get(d.value.id)
                if isinstance(old, Prop):
                    fn = Prop(old.get, fn) if d.attr == "setter" else Prop(fn, old.put) if d.attr == "getter" else old
                    continue
            deco = self.eval(d)
            name = deco.name.lower() if isinstance(deco, Module) else ""
            if name in _SAME or isinstance(deco, Unk):
                continue
            got = self.invoke(deco, [fn], {}, line)
            if not isinstance(got, Unk) and got is not None:              # a library's decorator: the function stays as it is
                fn = got
        return fn

    def generator(self, f: Any, scope: dict[str, Any]) -> Iterator[Any]:
        """The values of a generator of the script, one at a time."""
        from .py_eval import _Return
        body = self.gen_block(f.body)
        sent: Any = None
        first = True
        chain = [*f.chain, scope]
        while True:
            saved, self.scopes = self.scopes, chain
            self.call_depth += 1
            try:
                if self.call_depth > MAX_CLASS_DEPTH:
                    raise RecursionError
                v = next(body) if first else body.send(sent)
            except (StopIteration, _Return):
                return
            finally:
                self.scopes = saved
                self.call_depth -= 1
            first = False
            sent = yield v

    def gen_block(self, body: list[Any]) -> Any:
        """:meth:`block` for the code of a generator: the same statements, and ``yield`` where one can be."""
        from .py_eval import Limit, _Break, _Continue, _Raise, _Return
        for st in body:
            if not has_yield([st]):
                self.block([st])
                continue
            try:
                yield from self.gen_stmt(st)
            except (_Return, _Break, _Continue, Limit, SystemExit, _Raise, GeneratorExit):
                raise
            except Exception as exc:  # noqa: BLE001
                self.errors.append(f"line {getattr(st, 'lineno', '?')}: {type(exc).__name__}: {exc}"[:300])
                raise _Raise(str(exc), type(exc).__name__) from exc

    def gen_value(self, n: Any) -> Any:
        if isinstance(n, ast.Yield):
            return (yield self.eval(n.value) if n.value is not None else None)
        if isinstance(n, ast.YieldFrom):
            for v in self.iterate(self.eval(n.value)):
                self.tick()
                yield v
            return None
        return self.eval(n)

    def gen_stmt(self, st: Any) -> Any:  # noqa: C901
        from .py_eval import MAX_LOOP, _Break, _Continue, _Raise, _Return
        self.tick()
        line = getattr(st, "lineno", None)
        if isinstance(st, ast.Expr):
            yield from self.gen_value(st.value)
        elif isinstance(st, ast.Assign):
            v = yield from self.gen_value(st.value)
            for t in st.targets:
                self.assign(t, v, line)
        elif isinstance(st, ast.Return):
            raise _Return((yield from self.gen_value(st.value)))
        elif isinstance(st, ast.If):
            c = self.truth(self.eval(st.test))
            yield from self.gen_block(st.body if c or c is None else st.orelse)
        elif isinstance(st, (ast.For, ast.AsyncFor)):
            for n, item in enumerate(self.iterate(self.eval(st.iter))):
                if n > MAX_LOOP:
                    return
                self.tick()
                self.assign(st.target, item, line)
                try:
                    yield from self.gen_block(st.body)
                except _Break:
                    return
                except _Continue:
                    continue
            yield from self.gen_block(st.orelse)
        elif isinstance(st, ast.While):
            n = 0
            while n < MAX_LOOP:
                c = self.truth(self.eval(st.test))
                if not (c or c is None and not n):
                    return
                n += 1
                self.tick()
                try:
                    yield from self.gen_block(st.body)
                except _Break:
                    return
                except _Continue:
                    continue
        elif isinstance(st, (ast.With, ast.AsyncWith)):
            leave = [self.enter(i, line) for i in st.items]
            yield from self.gen_block(st.body)
            for x in reversed(leave):
                x(None)
        elif isinstance(st, ast.Try):
            try:
                yield from self.gen_block(st.body)
            except _Raise as e:
                h = self.handler(st, e)
                if h is None:
                    raise
                yield from self.gen_block(h.body)
            yield from self.gen_block(st.finalbody)
        else:
            raise ValueError(f"a yield inside {type(st).__name__}")

    # -- classes -------------------------------------------------------------------------------------------------------------------
    def class_def(self, st: ast.ClassDef) -> Any:
        from .py_eval import Module
        bases = [self.eval(b) for b in st.bases if not isinstance(b, ast.Starred)]
        ns = Scope(kind="class")
        saved = self.scopes
        self.scopes = [*saved, ns]
        try:
            self.block(st.body)
        finally:
            self.scopes = saved
        libs = {b.name.lower() for b in bases if isinstance(b, Module)} | {x for b in bases if isinstance(b, Cls) for x in b.ns.get("__enum__", ())}
        if libs & _ENUMS:
            return self.decorated(self.enum(st.name, bases, ns, libs), st.decorator_list, st.lineno)
        if "typing.namedtuple" in libs:
            return self.named(st.name, ns.fields, [ns[f] for f in ns.fields if f in ns])
        return self.decorated(self.make_class(st.name, bases, ns), st.decorator_list, st.lineno)

    def make_class(self, name: str, bases: list[Any], ns: dict[str, Any]) -> Cls:
        c = Cls(self, name, bases, ns)
        for v in ns.values():
            for f in (v, getattr(v, "fn", None), getattr(v, "get", None) if isinstance(v, Prop) else None, getattr(v, "put", None) if isinstance(v, Prop) else None):
                if type(f).__name__ == "Func":
                    f.owner = c
        return c

    def enum(self, name: str, bases: list[Any], ns: Scope, libs: set[str]) -> Cls:
        members: dict[str, Any] = {}
        c = self.make_class(name, bases, ns)
        for k, v in list(ns.items()):
            if k.startswith("_") or type(v).__name__ in ("Func", "Prop", "Static"):
                continue
            if isinstance(v, _Auto):
                v = len(members) + 1
            if libs & {"enum.intenum", "enum.intflag"} and isinstance(v, int):
                m: Any = EnumInt(v)
            elif "enum.strenum" in libs and isinstance(v, str):
                m = EnumStr(v)
            else:
                m = Inst(self, c)
                m.d.update(value=v, name=k, _value_=v)
            if not isinstance(m, Inst):
                m.name = k
            members[k] = ns[k] = m
        ns["__members__"], ns["__enum__"] = members, libs & _ENUMS
        return c

    def named(self, name: str, fields: Any, defaults: Any = ()) -> Any:
        """A real namedtuple: its fields are checked before."""
        names = fields.replace(",", " ").split() if isinstance(fields, str) else [str(x) for x in fields]
        if not all(x.isidentifier() and not keyword.iskeyword(x) and not x.startswith("_") for x in names) or len(names) > 200 or len(set(names)) != len(names):
            raise ValueError("fields of a namedtuple")
        return collections.namedtuple("T", names, defaults=list(defaults)[:len(names)])

    def make(self, c: Cls, args: list[Any], kw: dict[str, Any], line: int | None) -> Any:
        members = c.ns.get("__members__")
        if members is not None:                                             # K(90): the member with that value
            return next((m for m in members.values() if args and (m.d["value"] if isinstance(m, Inst) else m) == args[0]), args[0] if args else None)
        me = Inst(self, c)
        new = c.find("__new__")
        if new is not _NONE:
            got = self.invoke(new.fn if isinstance(new, Static) else new, [c, *args], dict(kw), line)
            if isinstance(got, Inst):
                me = got
        init = c.find("__init__")
        if init is not _NONE:
            self.invoke(Bound(init, me), args, kw, line)
        elif any(m.dataclass for m in c.mro):
            names = [f for m in reversed(c.mro) for f in m.fields]
            names = list(dict.fromkeys(names))
            for i, f in enumerate(names):
                v = args[i] if i < len(args) else kw.get(f, _NONE)
                if v is _NONE:
                    v = c.find(f)
                    if isinstance(v, FieldDef):
                        v = self.invoke(v.factory, [], {}, line) if v.factory is not None else v.value
                me.d[f] = None if v is _NONE else v
            if c.find("__post_init__") is not _NONE:
                self.invoke(Bound(c.find("__post_init__"), me), [], {}, line)
        elif c.foreign:
            me.d["args"] = tuple(args)
        return me

    def member(self, o: Any, name: str) -> Any:  # noqa: C901, PLR0911
        """``o.name`` for the objects of this module."""
        from .py_eval import Builtin, Unk
        if isinstance(o, Super):
            v = o.me.cls.find(name, o.owner) if isinstance(o.me, Inst) else o.owner.find(name, o.owner)
            if v is _NONE:
                return Builtin(f"super().{name}", lambda *a, **k: a[0] if name == "__new__" and a else None)
            return self.bind(v, o.me, o.me.cls if isinstance(o.me, Inst) else o.me)
        if isinstance(o, Inst):
            if name in o.d:
                return o.d[name]
            v = o.cls.find(name)
            if v is not _NONE:
                return self.bind(v, o, o.cls)
            if name == "__class__":
                return o.cls
            if name == "__dict__":
                return o.d
            if name in ("start", "run") and o.cls.find("run") is not _NONE:   # a class of its own over threading.Thread
                return Bound(o.cls.find("run"), o)
            if o.cls.find("__getattr__") is not _NONE:
                return self.invoke(Bound(o.cls.find("__getattr__"), o), [name], {}, None)
            if o.cls.foreign:
                return Unk(f"{name} of {o.cls.foreign}")
            raise AttributeError(name)
        if isinstance(o, Cls):
            v = o.find(name)
            if v is not _NONE:
                return self.bind(v, None, o)
            if name in ("__name__", "__qualname__"):
                return o.name
            if name == "__dict__":
                return dict(o.ns)
            if name == "__init__":
                return Builtin("__init__", lambda *a, **k: None)
            if name == "mro":
                return Builtin("mro", lambda: list(o.mro))
            return Unk(f"{name} of the class {o.name}")
        return Unk(name)

    def bind(self, v: Any, me: Any, cls: Any) -> Any:
        if isinstance(v, Prop):
            return self.invoke(Bound(v.get, me), [], {}, None) if me is not None else v
        if isinstance(v, Static):
            return Bound(v.fn, cls) if v.cls else v.fn
        if type(v).__name__ == "Func" and me is not None:
            return Bound(v, me)
        if isinstance(v, FieldDef):
            return v.value
        return v

    def put_member(self, o: Any, name: str, v: Any) -> None:
        if isinstance(o, Cls):
            o.ns[name] = v
        elif isinstance(o, Inst):
            p = o.cls.find(name)
            if isinstance(p, Prop) and p.put is not None:
                self.invoke(Bound(p.put, o), [v], {}, None)
            elif o.cls.find("__setattr__") is not _NONE and not o.d.get("__setting"):
                o.d["__setting"] = True
                try:
                    self.invoke(Bound(o.cls.find("__setattr__"), o), [name, v], {}, None)
                finally:
                    o.d.pop("__setting", None)
            else:
                o.d[name] = v

    # -- try, with, match ----------------------------------------------------------------------------------------------------------
    def handler(self, st: Any, e: Any) -> Any:
        """The ``except`` that takes an error: by its type when the script raised it, the first one when it is a limit of this module."""
        from .py_eval import Obj
        kind, value = getattr(e, "kind", ""), getattr(e, "value", None)
        real = getattr(_b, kind, None)

        def takes(t: Any) -> bool:
            if t is None:
                return True
            names = t.elts if isinstance(t, ast.Tuple) else [t]
            for x in names:
                name = x.id if isinstance(x, ast.Name) else x.attr if isinstance(x, ast.Attribute) else ""
                want = getattr(_b, name, None)
                if isinstance(value, Inst):
                    if name in {m.name for m in value.cls.mro} or name in ("Exception", "BaseException"):
                        return True
                elif name == kind or isinstance(real, type) and isinstance(want, type) and issubclass(real, want):
                    return True
            return False
        h = next((h for h in st.handlers if takes(h.type)), None)
        if h is None and st.handlers and not getattr(e, "raised", False):
            h = st.handlers[0]
        if h is not None and h.name:
            self.set(h.name, value if value is not None else Obj("exception", args=(str(e),), text=str(e)))
        return h

    def enter(self, item: Any, line: int | None) -> Callable[[Any], bool]:
        """Opens a ``with``; gives what closes it, which says whether it swallows an error."""
        v = self.eval(item.context_expr)
        out: Any = v
        leave: Callable[[Any], bool] = lambda e: False  # noqa: E731
        if isinstance(v, Inst):
            fn = v.cls.find("__enter__")
            out = self.invoke(Bound(fn, v), [], {}, line) if fn is not _NONE else v
            end = v.cls.find("__exit__")

            def leave(e: Any) -> bool:
                return end is not _NONE and bool(self.truth(self.invoke(Bound(end, v), [None, None, None], {}, line)))
        elif isinstance(v, Ctx):
            out = next(v.gen, None)

            def leave(e: Any) -> bool:
                next(v.gen, None)
                return False
        if item.optional_vars is not None:
            self.assign(item.optional_vars, out, line)
        return leave

    def match_stmt(self, st: Any) -> None:
        from .py_eval import Unk, _Raise
        subject = self.eval(st.subject)
        for c in st.cases:
            if isinstance(subject, Unk):                                    # it is not known which: each one is read
                try:
                    self.block(c.body)
                except _Raise:
                    pass
                continue
            got: dict[str, Any] = {}
            if self.fits(c.pattern, subject, got, 0):
                for k, v in got.items():
                    self.set(k, v)
                if c.guard is None or self.truth(self.eval(c.guard)):
                    self.block(c.body)
                    return

    def fits(self, p: Any, v: Any, got: dict[str, Any], depth: int) -> bool:  # noqa: C901, PLR0911
        self.tick()
        if depth > 30:
            return False
        if isinstance(p, ast.MatchValue):
            return bool(self.compare(ast.Eq(), v, self.eval(p.value)))
        if isinstance(p, ast.MatchSingleton):
            return v is p.value
        if isinstance(p, ast.MatchOr):
            return any(self.fits(x, v, got, depth + 1) for x in p.patterns)
        if isinstance(p, ast.MatchAs):
            if p.pattern is not None and not self.fits(p.pattern, v, got, depth + 1):
                return False
            if p.name:
                got[p.name] = v
            return True
        if isinstance(p, ast.MatchSequence):
            if not isinstance(v, (list, tuple, range)):
                return False
            star = next((i for i, x in enumerate(p.patterns) if isinstance(x, ast.MatchStar)), None)
            if star is None:
                return len(v) == len(p.patterns) and all(self.fits(x, y, got, depth + 1) for x, y in zip(p.patterns, v))
            after = len(p.patterns) - star - 1
            if len(v) < star + after:
                return False
            if p.patterns[star].name:
                got[p.patterns[star].name] = list(v[star:len(v) - after])
            tail = v[len(v) - after:] if after else []
            return all(self.fits(x, y, got, depth + 1) for x, y in [*zip(p.patterns[:star], v), *zip(p.patterns[star + 1:], tail)])
        if isinstance(p, ast.MatchMapping):
            if not isinstance(v, dict):
                return False
            keys = [self.eval(k) for k in p.keys]
            if not all(k in v and self.fits(x, v[k], got, depth + 1) for k, x in zip(keys, p.patterns)):
                return False
            if p.rest:
                got[p.rest] = {k: x for k, x in v.items() if k not in keys}
            return True
        if isinstance(p, ast.MatchClass):
            c = self.eval(p.cls)
            if not self.is_a(v, c):
                return False
            if p.patterns and isinstance(c, Cls):
                names = c.ns.get("__match_args__") or [f for m in reversed(c.mro) for f in m.fields]
                if not all(self.fits(x, self.member(v, n), got, depth + 1) for x, n in zip(p.patterns, names)):
                    return False
            elif p.patterns and not self.fits(p.patterns[0], v, got, depth + 1):
                return False
            return all(self.fits(x, self.attr(v, n), got, depth + 1) for n, x in zip(p.kwd_attrs, p.kwd_patterns))
        return False

    def is_a(self, v: Any, c: Any) -> bool:
        from .py_eval import Builtin
        if isinstance(c, tuple):
            return any(self.is_a(v, x) for x in c[:50])
        if isinstance(c, Cls):
            return isinstance(v, Inst) and c in v.cls.mro
        if isinstance(c, type):
            return isinstance(v, c)
        real = getattr(_b, c.name, None) if isinstance(c, Builtin) else None
        return isinstance(real, type) and isinstance(v, real)

    # -- the libraries -------------------------------------------------------------------------------------------------------------
    def library(self, name: str, args: list[Any], kw: dict[str, Any], line: int | None) -> Any:  # noqa: C901, PLR0911, PLR0912
        """The result of a function of a library, or ``_NONE`` when it is not one of these."""
        from .py_eval import Builtin, Limit, Obj, Unk
        n = name.lower()
        lib, _, last = n.rpartition(".")
        a0 = args[0] if args else None

        def call(f: Any, *a: Any) -> Any:
            return self.invoke(f, list(a), {}, line)

        if lib == "operator":
            if last in _OPS and len(args) == 2:
                return self.binop(_OPS[last](), args[0], args[1])
            if last in ("invert", "inv", "neg", "not_", "index", "pos") and args:
                return {"neg": lambda: -a0, "not_": lambda: not a0, "index": lambda: a0, "pos": lambda: a0}.get(last, lambda: ~a0)()
            if last == "itemgetter":
                return Builtin("itemgetter", lambda o: o[args[0]] if len(args) == 1 else tuple(o[i] for i in args))
            if last == "attrgetter":
                return Builtin("attrgetter", lambda o: self.attr(o, str(a0)))
            if last == "methodcaller":
                return Builtin("methodcaller", lambda o: self.invoke(self.attr(o, str(a0)), args[1:], dict(kw), line))
            if last == "getitem":
                return args[0][args[1]]
        if lib == "functools":
            if last == "partial" and args:
                return Builtin("partial", lambda *a, **k: self.invoke(a0, [*args[1:], *a], {**kw, **k}, line))
            if last == "reduce" and len(args) >= 2:
                it = iter(self.iterate(args[1]))
                acc = args[2] if len(args) > 2 else next(it)
                for x in it:
                    self.tick()
                    acc = call(a0, acc, x)
                return acc
            if name.lower() in _SAME:
                return Builtin("decorator", lambda f: f) if not args or last == "wraps" else a0
        if lib in ("itertools", "itertools.chain"):
            got = self.itertools(last, args, kw, call)
            if got is not _NONE:
                return got
        if lib == "dataclasses":
            if last == "dataclass":
                def data(c: Any) -> Any:
                    if isinstance(c, Cls):
                        c.dataclass = True
                    return c
                return data(a0) if args else Builtin("dataclass", data)
            if last == "field":
                return FieldDef(kw.get("default"), kw.get("default_factory"))
        if lib in ("enum", "types") and last in ("auto", "simplenamespace"):
            if last == "auto":
                return _Auto()
            me = Inst(self, Cls(self, "SimpleNamespace", [], Scope(kind="class")))
            me.d.update(kw)
            return me
        if n == "types.moduletype":
            return Inst(self, Cls(self, str(a0), [], Scope(kind="class")))
        if n in ("types.functiontype", "types.lambdatype") and args:
            code = a0
            return Builtin("function", lambda *a, **k: self._exec(code, "FunctionType", line))
        if n == "types.codetype":
            raw = max((x for x in args if isinstance(x, (bytes, bytearray))), key=len, default=b"")
            return Unk(f"a code object made by hand ({len(raw)} bytes of bytecode)")
        if n in ("collections.namedtuple", "typing.namedtuple") and len(args) >= 2:
            fields = args[1] if n.startswith("coll") else [x[0] for x in args[1]]
            return self.named(str(a0), fields, kw.get("defaults") or ())
        if lib == "collections" and last in ("deque", "ordereddict", "counter", "defaultdict"):
            if last == "deque":
                return collections.deque(self.iterate(a0) if args else [], *([kw["maxlen"]] if kw.get("maxlen") else args[1:2]))
            if last == "defaultdict":
                return collections.defaultdict((lambda: call(a0)) if a0 is not None else None)
            return dict(a0) if args and last == "ordereddict" else dict(collections.Counter(self.iterate(a0))) if args else {}
        if n == "contextlib.contextmanager" and args:
            return Builtin("contextmanager", lambda *a, **k: Ctx(iter(self.iterate(self.invoke(a0, list(a), dict(k), line)))))
        if n in ("threading.thread", "multiprocessing.process", "threading.timer"):
            target, given = kw.get("target", args[1] if len(args) > 1 else None), kw.get("args", args[2] if n.endswith("timer") and len(args) > 2 else ())
            return Obj("thread", target=target, given=list(self.iterate(given)) if given else [], kwargs=dict(kw.get("kwargs") or {}))
        if last in ("threadpoolexecutor", "processpoolexecutor"):
            return Obj("executor")
        if n == "atexit.register" and args:
            self.invoke(a0, args[1:], dict(kw), line)
            return a0
        if lib == "asyncio" or n in ("anyio.run", "trio.run"):
            if last in ("run", "create_task", "ensure_future", "wait_for", "shield", "run_until_complete"):
                return a0
            if last == "gather":
                return list(args)
            if last == "to_thread" and args:
                return self.invoke(a0, args[1:], dict(kw), line)
            if last == "sleep":
                return None
        if n in ("random.choice", "secrets.choice") and args:
            return Unk("a value chosen at random")
        if n == "string.template":
            raise Limit("template")
        return _NONE

    def itertools(self, last: str, args: list[Any], kw: dict[str, Any], call: Callable[..., Any]) -> Any:  # noqa: C901, PLR0911
        its = [self.iterate(a) for a in args]

        def cycle() -> Iterator[Any]:
            kept = list(its[0])
            while kept:
                for x in kept:
                    self.tick()
                    yield x

        def count(start: Any, by: Any) -> Iterator[Any]:
            while True:
                self.tick()
                yield start
                start += by

        def same(x: Any, times: Any) -> Iterator[Any]:
            while times is None or times > 0:
                self.tick()
                yield x
                times = None if times is None else times - 1
        import itertools as it

        from . import transforms as T
        from .py_eval import Limit
        if last == "cycle":
            return cycle()
        if last == "count":
            return count(args[0] if args else kw.get("start", 0), args[1] if len(args) > 1 else kw.get("step", 1))
        if last == "repeat":
            return same(args[0], args[1] if len(args) > 1 else kw.get("times"))
        if last == "chain":
            return it.chain(*its)
        if last == "from_iterable":
            return it.chain.from_iterable(self.iterate(x) for x in its[0])
        if last == "islice":
            return it.islice(iter(its[0]), *args[1:])
        if last == "zip_longest":
            return it.zip_longest(*its, fillvalue=kw.get("fillvalue"))
        if last == "starmap":
            return (call(args[0], *x) for x in its[1])
        if last == "accumulate":
            total = [0]

            def plus(a: Any, b: Any) -> Any:                     # each partial sum is kept: the whole of them has a limit
                out = self.binop(ast.Add(), a, b)
                total[0] += len(out) if hasattr(out, "__len__") else 0
                if total[0] > T.MAX_OUT:
                    raise Limit("accumulate")
                return out
            return it.accumulate(its[0], (lambda a, b: call(args[1], a, b)) if len(args) > 1 else plus, **({"initial": kw["initial"]} if "initial" in kw else {}))
        if last in ("takewhile", "dropwhile", "filterfalse"):
            return getattr(it, last)(lambda x: self.truth(call(args[0], x)), its[1])
        if last == "compress":
            return it.compress(*its[:2])
        if last == "pairwise":
            return it.pairwise(its[0])
        if last == "batched" and len(args) > 1:
            kept = list(its[0])
            size = max(1, int(args[1]))
            return (tuple(kept[i:i + size]) for i in range(0, len(kept), size))
        if last == "tee":
            kept = list(its[0])
            return tuple(iter(kept) for _ in range(min(args[1] if len(args) > 1 else 2, 100)))
        if last in ("product", "permutations", "combinations"):
            sized = [list(x)[:100_000] for x in (its if last == "product" else its[:1])]
            return it.islice(getattr(it, last)(*sized, **({"repeat": min(int(kw.get("repeat", 1)), 8)} if last == "product" else {})) if last == "product"
                             else getattr(it, last)(sized[0], *args[1:2]), MAX_PRODUCT)
        return _NONE

    def thread_method(self, o: Any, name: str, args: list[Any], kw: dict[str, Any], line: int | None) -> Any:
        """``start`` of a thread, ``submit`` of an executor: what they run, now."""
        from .py_eval import Obj
        if o.kind == "thread":
            if name in ("start", "run") and o.target is not None:
                self.invoke(o.target, list(o.given), dict(o.kwargs), line)
            return None
        if o.kind == "executor":
            if name == "submit" and args:
                return Obj("future", value=self.invoke(args[0], args[1:], dict(kw), line))
            if name == "map" and len(args) > 1:
                return [self.invoke(args[0], list(x), {}, line) for x in zip(*(self.iterate(a) for a in args[1:]))]
            return None
        return o.value if name == "result" else None                       # a future

    def more_builtins(self) -> dict[str, Callable[..., Any]]:
        from .py_eval import Module, Obj, Unk

        def kind_of(*a: Any) -> Any:
            if len(a) == 3:                                                 # type("X", (Base,), {...})
                return self.make_class(str(a[0]), list(self.iterate(a[1])), Scope(a[2], kind="class"))
            o = a[0]
            if isinstance(o, Inst):
                return o.cls
            for t in type(o).__mro__:
                if t.__name__ in self.builtins and getattr(_b, t.__name__, None) is t:
                    return self.builtins[t.__name__]
            return type(o)

        def has(o: Any, name: Any) -> bool:
            if isinstance(o, (Inst, Cls)):
                return name in getattr(o, "d", {}) or (o.cls if isinstance(o, Inst) else o).find(str(name)) is not _NONE
            if isinstance(o, (Module, Unk, Obj)):
                return True
            return not str(name).startswith("__") and hasattr(o, str(name)) or str(name) in ("__iter__", "__len__") and hasattr(o, str(name))

        def put(o: Any, name: Any, v: Any) -> None:
            if isinstance(o, (Inst, Cls)) and not isinstance(name, Unk):
                self.put_member(o, str(name), v)

        def sup(*a: Any) -> Any:
            if len(a) >= 2 and isinstance(a[0], Cls):
                return Super(a[0], a[1])
            owner, me = self.frames[-1] if self.frames else (None, None)
            return Super(owner, me) if owner is not None else Unk("super() outside of a class")
        return {"type": kind_of, "hasattr": has, "setattr": put, "super": sup, "isinstance": self.is_a,
                "issubclass": lambda a, c: isinstance(a, Cls) and any(x in a.mro for x in (c if isinstance(c, tuple) else (c,))),
                "staticmethod": lambda f: Static(f, False), "classmethod": lambda f: Static(f, True), "property": lambda *a: Prop(*a[:2]),
                "callable": lambda x: not isinstance(x, (int, str, bytes, list, dict, tuple)), "aiter": iter, "ascii": ascii, "memoryview": lambda x: bytes(x),
                "delattr": lambda o, k: getattr(o, "d", {}).pop(k, None),
                **{k: (lambda *a, _k=k, **_kw: Obj("exception", args=a, text=" ".join(map(str, a))[:2000], type=_k))
                   for k, v in vars(_b).items() if inspect.isclass(v) and issubclass(v, BaseException)}}


class _Auto:
    """``enum.auto()``."""
