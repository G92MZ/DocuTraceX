"""What JavaScript has gained since 2017, for the static evaluator (:mod:`js_eval`): whole classes (fields, private names,
``extends`` / ``super``, ``static`` blocks), generators, promises and ``async``, ``Proxy`` / ``Reflect``, ``BigInt``, Node's
``vm`` and ``module._compile``, ``import()``, and the ciphers of Node and of the browser (``crypto.subtle``).

Nothing waits: a promise already holds its value, and a generator runs to its end the first time it is asked for one (up to
``MAX_YIELDS`` values: ``while (true) yield …`` is cut there).
"""
from __future__ import annotations

import hashlib
import hmac
import math
import re
import urllib.parse
from typing import Any, Callable

from . import js_eval as J                            # (its names are only used once both modules are loaded)
from . import transforms as T
from .value import Value

MAX_YIELDS = 20_000
MAX_KDF = 4_000_000                                   # hash blocks for all the keys one script derives (PBKDF2, scrypt, HKDF)
MAX_KEY = 4096                                        # bytes of a derived key
MAX_BITS = 1 << 18                                    # of a BigInt
KINDS = {"Generator", "Array Iterator", "vm", "vmScript", "NodeModule", "Proxy", "subtle", "CryptoKey", "webcrypto"}


class Big(int):
    """A ``BigInt``."""


# --- BigInt ----------------------------------------------------------------------------------------
def big_op(op: str, a: int, b: int) -> Any:
    x, y = int(a), int(b)
    if max(x.bit_length(), y.bit_length()) > MAX_BITS:
        raise J.Limit("BigInt size")
    if op in ("/", "%"):
        if y == 0:
            raise J._Throw(J.Host("Error", message="RangeError: Division by zero"))
        q = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1)
        return Big(q if op == "/" else x - q * y)
    if op in ("**", "<<", ">>") and y < 0:
        if op == "**":
            raise J._Throw(J.Host("Error", message="RangeError: exponent"))
        op, y = (">>" if op == "<<" else "<<"), -y
    # the size of the result, before it is computed
    bits = {"*": x.bit_length() + y.bit_length(), "<<": x.bit_length() + y if x else 0,
            "**": x.bit_length() * y if abs(x) > 1 else 1}.get(op, max(x.bit_length(), y.bit_length()))
    if bits > MAX_BITS:
        raise J.Limit("BigInt size")
    return Big({"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "**": lambda: x ** y, "&": lambda: x & y,
                "|": lambda: x | y, "^": lambda: x ^ y, "<<": lambda: x << y, ">>": lambda: x >> y}[op]())


BIG_OPS = frozenset(("+", "-", "*", "/", "%", "**", "&", "|", "^", "<<", ">>"))


# --- promises ----------------------------------------------------------------------------------------
def promise(v: Any) -> Any:
    return v if isinstance(v, J.Host) and v.kind == "Promise" else J.Host("Promise", value=v)


def rejected(error: Any) -> Any:
    return J.Host("Promise", value=J.UNDEF, error=error)


def awaited(js: Any, v: Any) -> Any:
    """``await v``."""
    for _ in range(20):
        if isinstance(v, J.Host) and v.kind == "Promise":
            if "error" in v.st:
                raise J._Throw(v.st["error"])
            v = v.st.get("value", J.UNDEF)
        elif isinstance(v, J.JSObj) and isinstance(js.find_prop(v, "then"), J.JSFunc):       # a "thenable" of the script
            got: list = []
            js.invoke(js.find_prop(v, "then"), v, [J.Native("resolve", lambda t, a, n: got.append(a[0] if a else J.UNDEF) or J.UNDEF)])
            v = got[0] if got else J.UNDEF
        else:
            break
    return v


def after(js: Any, h: Any, done: Any, failed: Any, node: Any) -> Any:
    """``promise.then(done, failed)``."""
    f = failed if "error" in h.st else done
    if not isinstance(f, (J.JSFunc, J.Native)):
        return h
    try:
        v = h.st["error"] if "error" in h.st else awaited(js, h)
        return promise(js.invoke(f, J.UNDEF, [v], node))
    except J._Throw as e:
        return rejected(e.value)


# --- generators ----------------------------------------------------------------------------------------
class GenStop(Exception):
    """Enough values."""


def generator(run: Callable[[], Any]) -> Any:
    return J.Host("Generator", run=run, items=[], i=0, done=J.UNDEF, asked=False)


def endless(scope: Any) -> int:
    """The rounds of a loop with no end: a few, or enough to hand out values if it is in a generator."""
    return 5000 if scope.find("%gen") is not None else 3


def values(h: Any) -> list:
    st = h.st
    if h.kind == "Generator" and not st["asked"]:
        st["asked"] = True
        try:
            st["done"] = st["run"]()
        except GenStop:
            pass
    return st["items"]


def yield_(js: Any, n: Any, scope: Any) -> Any:
    s = scope.find("%gen")
    if s is None:
        return J.UNDEF
    out = s.vars["%gen"].st["items"]
    v = js.eval(n.argument, scope) if n.argument is not None else J.UNDEF
    if n.delegate:
        out.extend(js.iterate(v))
        v = J.UNDEF
    else:
        out.append(v)
    st = s.vars["%gen"].st
    st["waits"] = st.get("waits", 0) + isinstance(v, (J.Unk, J.Host))         # a loop that waits for a server gives nothing new
    if len(out) >= MAX_YIELDS or st["waits"] > 200:
        raise GenStop
    # the value ``next(x)`` sends back is not known here; in the code TypeScript writes for async/await it is the awaited one
    return awaited(js, v)


def iterate(js: Any, v: Any) -> list | None:
    """The values of an object that knows how to be walked (``[Symbol.iterator]``, ``next()``), or None."""
    if isinstance(v, J.Host) and v.kind in ("Generator", "Array Iterator"):
        items = values(v)
        i, v.st["i"] = v.st.get("i", 0), len(items)
        return items[i:]
    if isinstance(v, J.JSObj):
        f = js.find_prop(v, "@@iterator")
        if isinstance(f, (J.JSFunc, J.Native)):
            r = js.invoke(f, v, [])
            return iterate(js, r) if r is not v else steps(js, v)
        if isinstance(js.find_prop(v, "next"), (J.JSFunc, J.Native)):
            return steps(js, v)
    return list(js.iterate(v)) if isinstance(v, (list, str)) else None


def steps(js: Any, it: Any) -> list:
    out: list = []
    f = js.find_prop(it, "next")
    while len(out) < MAX_YIELDS and isinstance(f, (J.JSFunc, J.Native)):
        r = awaited(js, js.invoke(f, it, []))
        if not isinstance(r, dict) or J.truthy(r.get("done", False)):
            break
        out.append(r.get("value", J.UNDEF))
    return out


# --- classes ------------------------------------------------------------------------------------------
def class_(js: Any, n: Any, scope: Any) -> Any:  # noqa: C901, PLR0912
    parent = js.eval(n.superClass, scope) if n.superClass is not None else None
    sc = J.Scope(scope)
    proto = J.JSObj()
    name = n.id.name if n.id is not None else ""
    ctor = next((J.JSFunc(m.value, sc, js.source, name) for m in n.body.body if m.type == "MethodDefinition" and m.kind == "constructor"), None)
    if ctor is None:
        ctor = J.JSFunc(js.parse("(function(){})").body[0].expression, sc, "(function(){})", name)
        ctor.implicit = True
    if name:
        sc.vars[name] = ctor
    sc.vars["%class"] = ctor
    if isinstance(parent, (J.JSFunc, J.Native, J.Host, J.Unk)):
        ctor.parent = parent
        if isinstance(parent, J.JSFunc) and isinstance(up := js.get(parent, "prototype"), J.JSObj):
            proto.proto = up
    ctor.props["prototype"] = proto
    proto["constructor"] = ctor
    ctor.fields = []
    late: list = []
    for m in n.body.body:
        if m.type == "StaticBlock":
            late.append((None, m))
            continue
        if m.kind == "constructor":
            continue
        key = J.to_str(js.prop_key(m, sc))
        if m.type == "FieldDefinition" or m.kind == "init":
            if m.static:
                late.append((key, m))
            else:
                ctor.fields.append((key, m.value, js.source))
            continue
        f = J.JSFunc(m.value, sc, js.source, key)
        home = ctor if m.static else proto
        if m.kind == "get":
            home.getters = {**(home.getters or {}), key: f}
        elif m.kind == "set":
            home.setters = {**(home.setters or {}), key: f}
        elif m.static:
            ctor.props[key] = f
        else:
            proto[key] = f
    for key, m in late:
        inner = J.Scope(sc, func=True)
        inner.vars["this"] = ctor
        if key is None:
            js.body(m.body.body, inner)
        else:
            ctor.props[key] = js.eval(m.value, inner, name_hint=key) if m.value is not None else J.UNDEF
    return ctor


def fields(js: Any, fn: Any, o: Any) -> None:
    """The fields a class gives to each new object."""
    for key, value, src in fn.fields or ():
        inner = J.Scope(fn.closure, func=True)
        inner.vars["this"] = o
        saved, js.source = js.source, src
        try:
            v = js.eval(value, inner, name_hint=key) if value is not None else J.UNDEF
        finally:
            js.source = saved
        js.put(o, key, v)


def build(js: Any, fn: Any, o: Any, args: list) -> Any:
    """Run a class's constructor on ``o`` (and those it extends, when it writes none of its own)."""
    if fn.parent is None:
        fields(js, fn, o)
    elif fn.implicit:
        parent_of(js, fn, o, args)
    return js.call_func(fn, o, args)


def parent_of(js: Any, fn: Any, o: Any, args: list) -> None:
    if isinstance(fn.parent, J.JSFunc):
        build(js, fn.parent, o, args)
    elif isinstance(fn.parent, J.Native) and fn.parent.name == "Error" and isinstance(o, J.JSObj):
        o["message"] = args[0] if args else ""
    fields(js, fn, o)


def super_(js: Any, scope: Any, node: Any, args: list, key: Any = None) -> Any:
    """``super(…)`` or, with ``key``, ``super.key``."""
    s = scope.find("%class")
    this = js.lookup("this", scope, quiet=True)
    if s is None:
        return J.UNDEF
    fn = s.vars["%class"]
    if key is None:
        parent_of(js, fn, this, args)
        return J.UNDEF
    up = fn.parent
    if isinstance(up, J.JSFunc):
        return js.get(up if isinstance(this, J.JSFunc) else js.get(up, "prototype"), key, node)
    return J.Unk(f"super.{J.to_str(key)}", quiet=True)


class _Members(dict):
    """The properties of a COM object as the variables of ``with (object) { … }``."""

    def __init__(self, js: Any, h: Any, outer: Any) -> None:
        super().__init__()
        self.js, self.h, self.outer = js, h, outer

    def __contains__(self, k: object) -> bool:
        if super().__contains__(k) or not isinstance(k, str) or k.startswith("%") or k == "this" or k in self.js.builtins:
            return super().__contains__(k)
        s = self.outer                                   # a variable of the script is not taken for a member of the object
        while s is not None:
            if not isinstance(s.vars, _Members) and k in s.vars:
                return False
            s = s.parent
        return self.js.host_get(self.h, k, None) is not J.UNDEF

    def __getitem__(self, k: str) -> Any:
        return super().__getitem__(k) if super().__contains__(k) else self.js.host_get(self.h, k, None)


def with_scope(js: Any, o: Any, scope: Any) -> Any:
    sc = J.Scope(scope)
    if isinstance(o, J.JSObj):
        sc.vars = o
    elif isinstance(o, J.Host):
        sc.vars = _Members(js, o, scope)
    return sc


# --- objects ------------------------------------------------------------------------------------------
def host_get(js: Any, h: Any, k: str, mth: Callable[..., Any], node: Any) -> Any:  # noqa: C901, PLR0911, PLR0912
    kind, st = h.kind, h.st
    if kind in ("Generator", "Array Iterator"):
        if k == "next":
            def next_(a: list, n: Any) -> Any:
                items = values(h)
                i = st.get("i", 0)
                st["i"] = i + 1
                r = J.JSObj(value=items[i], done=False) if i < len(items) else J.JSObj(value=st.get("done", J.UNDEF), done=True)
                return r
            return mth(next_)
        if k in ("return", "throw"):
            return mth(lambda a, n: st.update(i=len(values(h))) or J.JSObj(value=a[0] if a else J.UNDEF, done=True))
        if k in ("@@iterator", "@@asyncIterator"):
            return mth(lambda a, n: h)
        if k in ("map", "filter", "take", "drop", "forEach", "reduce", "toArray", "some", "every", "find", "flatMap"):     # iterator helpers
            arr = J.JSArr(iterate(js, h) or [])
            if k in ("take", "drop"):
                return mth(lambda a, n: J.Host("Array Iterator", items=arr[:int(J.to_num(a[0]))] if k == "take" else arr[int(J.to_num(a[0])):], i=0))
            if k == "toArray":
                return mth(lambda a, n: arr)
            f = js.method(arr, k)
            return mth(lambda a, n: J.Host("Array Iterator", items=r, i=0) if isinstance(r := js.invoke(f, arr, a, n), list) else r)
        return J.UNDEF
    if kind == "Proxy":
        trap = js.get(st["handler"], "get") if isinstance(st["handler"], J.JSObj) else J.UNDEF
        if isinstance(trap, (J.JSFunc, J.Native)):
            return js.invoke(trap, st["handler"], [st["target"], k, h], node)
        return js.get(st["target"], k, node)
    if kind == "vm":
        if k in ("runInThisContext", "runInNewContext", "runInContext"):
            return J.Native(f"vm.{k}", lambda t, a, n: run_code(js, a[0] if a else J.UNDEF, f"vm.{k}", n, a[1] if len(a) > 1 and k != "runInThisContext" else None))
        if k == "compileFunction":
            return J.Native("vm.compileFunction", lambda t, a, n: js.new_function([*[J.to_str(x) for x in js.iterate(a[1] if len(a) > 1 else J.UNDEF)], a[0] if a else ""], n))
        if k == "createContext":
            return mth(lambda a, n: a[0] if a else J.JSObj())
        if k == "Script":
            return J.Native("vm.Script", lambda t, a, n: J.Host("vmScript", code=a[0] if a else J.UNDEF), lambda a, n: J.Host("vmScript", code=a[0] if a else J.UNDEF))
        return J.UNDEF
    if kind == "vmScript":
        if k in ("runInThisContext", "runInNewContext", "runInContext"):
            return J.Native(f"vm.Script.{k}", lambda t, a, n: run_code(js, st["code"], f"vm.Script.{k}", n, a[0] if a and k != "runInThisContext" else None))
        return mth(lambda a, n: J.UNDEF)
    if kind == "NodeModule":
        if k == "_compile":
            return J.Native("module._compile", lambda t, a, n: js.do_eval(a[0] if a else J.UNDEF, "module._compile", js.line(n)))
        if k in ("createRequire", "_load"):
            need = js.builtins["require"]
            return need if k == "_load" else mth(lambda a, n: need)
        if k == "exports":
            return st.setdefault("exports", js.builtins["exports"])
        if k in ("Module", "constructor"):
            return js.builtins["Module"]
        return J.UNDEF
    if kind == "webcrypto":
        if k == "subtle":
            return J.Host("subtle")
        if k == "getRandomValues":
            return mth(lambda a, n: J.Unk("random bytes"))
        if k == "randomUUID":
            return mth(lambda a, n: J.Unk("a random number"))
        return js.host_get(J.Host("nodecrypto"), k, node)
    if kind == "subtle":
        return mth(lambda a, n: subtle(js, k, a))
    return J.UNDEF


def run_code(js: Any, code: Any, sink: str, node: Any, sandbox: Any = None) -> Any:
    """``vm.runInNewContext(code, sandbox)``: the code sees what the sandbox holds, and leaves its variables there."""
    scope = None
    if isinstance(sandbox, J.JSObj):
        scope = J.Scope(js.gscope, func=True)
        scope.vars.update(sandbox)
    r = js.do_eval(code, sink, js.line(node), want=True, scope=scope)
    if scope is not None:
        sandbox.update(scope.vars)
    return r


def import_(js: Any, name: Any, node: Any) -> Any:
    """``import(name)``: a module, or the code of a ``data:`` address."""
    if isinstance(name, J.Unk) and name.quiet:
        return promise(name)
    if isinstance(name, J.Unk):
        js.sinks.unresolved_(js.text(node), name.why, "the module it imports is named at run time", js.line(node))
        return promise(J.Unk(name.why, quiet=True))
    text = J.to_str(name)
    m = re.match(r"(?is)data:(?:text|application)/(?:x-)?(?:java|ecma)script(?:;[\w=-]+)*?(;base64)?,(.*)", text)
    if m:
        body = urllib.parse.unquote(m.group(2))
        try:
            code = J.tag(T.as_text(T.b64decode(body)), (*J.rec(name), "base64 (data: address)")) if m.group(1) else body
        except T.TransformError:
            return promise(J.UNDEF)
        js.do_eval(code, "import(data:)", js.line(node))
        return promise(J.JSObj())
    if re.match(r"(?i)https?://", text):
        if J.rec(name):
            js.download(name, "import()", "runs it as a module", js.line(node))
        else:                                             # written as it is, as any page does
            js.sinks.step(js.line(node), "imports the module", Value("str", text[:300], ()))
        return promise(J.Unk(f"the content downloaded from {text}", quiet=True))
    return promise(module(js, text))


def module(js: Any, name: str) -> Any:
    return js.require(name)


def import_statement(js: Any, st: Any, scope: Any) -> None:
    name = J.to_str(st.source.value)
    mod = awaited(js, import_(js, name, st)) if ":" in name and not name.startswith("node:") else module(js, name)
    for s in st.specifiers or ():
        if s.type == "ImportSpecifier" and s.imported.name != "default":
            scope.vars[s.local.name] = js.get(mod, s.imported.name, st) if mod is not J.UNDEF and mod is not None else J.UNDEF
        else:
            scope.vars[s.local.name] = mod


# --- ciphers -------------------------------------------------------------------------------------------
def _hash(name: Any) -> str:
    n = J.to_str(name.get("name", "")) if isinstance(name, dict) else J.to_str(name)
    n = n.lower().replace("-", "")
    if n not in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
        raise T.TransformError(f"unknown hash {n}")
    return n


def _raw(v: Any) -> bytes:
    """A key as Node takes it: text is UTF-8."""
    if isinstance(v, J.Host) and v.kind == "CryptoKey":
        return v.st["key"]
    return v.encode("utf-8", "replace") if isinstance(v, str) else J.bin_of(v) or b""


def gcm(data: bytes, key: bytes, iv: bytes, tag: bytes | None) -> bytes:
    """AES-GCM; without its tag (a script that never checks it), the text all the same."""
    if tag:
        return T.aes_gcm(data, key, iv, tag)
    if len(iv) != 12:
        raise T.TransformError("AES-GCM without its tag")
    return T.decrypt("aes", data, key, iv + b"\0\0\0\2", "ctr")


def node_crypto(js: Any, k: str, mth: Callable[..., Any]) -> Any:
    """``crypto.scryptSync``, ``pbkdf2Sync``, ``hkdfSync``, ``createHmac``, ``createSecretKey`` … (also with a callback)."""
    def known(fn: Callable[[list], Any]) -> Any:
        def call(a: list, n: Any) -> Any:
            for x in a:
                if isinstance(x, J.Unk):
                    return J.Unk(x.why, x.recipe, x.quiet)
            back = a[-1] if a and isinstance(a[-1], (J.JSFunc, J.Native)) else None
            try:
                r = fn(a[:-1] if back is not None else a)
            except (T.TransformError, ValueError, OverflowError) as exc:
                raise J._Throw(J.Host("Error", message=f"crypto.{k}: {exc}")) from exc
            return js.invoke(back, J.UNDEF, [None, r], n) if back is not None else r
        return mth(call)

    def num(a: list, i: int, default: int) -> int:
        return int(J.to_num(a[i])) if len(a) > i and J.is_num(a[i]) else default

    if k in ("scryptSync", "scrypt"):
        def scrypt(a: list) -> Any:
            o = a[3] if len(a) > 3 and isinstance(a[3], dict) else {}
            n, r, p = (int(J.to_num(o.get(x, o.get(y, d)))) for x, y, d in (("N", "cost", 16384), ("r", "blockSize", 8), ("p", "parallelization", 1)))
            pw, salt, size = _raw(a[0]), _raw(a[1]), num(a, 2, 32)
            if min(n, r, p) < 1:
                raise ValueError("invalid parameters")
            spend(js, 2 * n * r * p + _blocks(pw, salt, 1, size, 32), size)
            return J.JSBytes(hashlib.scrypt(pw, salt=salt, n=n, r=r, p=p, dklen=size, maxmem=1 << 29))
        return known(scrypt)
    if k in ("pbkdf2Sync", "pbkdf2"):
        return known(lambda a: J.JSBytes(_pbkdf2(js, _raw(a[0]), _raw(a[1]), num(a, 2, 1), num(a, 3, 32), _hash(a[4] if len(a) > 4 else "sha1"))))
    if k in ("hkdfSync", "hkdf"):
        return known(lambda a: J.JSBytes(_hkdf(js, _raw(a[1]), _raw(a[2]), _raw(a[3]), num(a, 4, 32), _hash(a[0]))))
    if k == "createHmac":
        return known(lambda a: J.Host("Hash", alg=_hash(a[0]), key=_raw(a[1]), buf=bytearray()))
    if k == "createSecretKey":
        return known(lambda a: J.JSBytes(_raw(a[0])))
    if k in ("randomBytes", "randomUUID", "randomInt"):
        return mth(lambda a, n: J.Unk("random bytes"))
    if k in ("webcrypto", "subtle"):
        return J.Host(k)
    return J.UNDEF


def _blocks(pw: bytes, salt: bytes, rounds: int, size: int, digest: int) -> int:
    """What a PBKDF2 costs, in hash blocks: the rounds, once for each piece of the key, and reading the password and the salt."""
    pieces = -(-size // digest)
    return pieces * (rounds + len(salt) // 64) + len(pw) // 64


def spend(js: Any, cost: int, size: int) -> None:
    """Take ``cost`` from what the script may still spend on keys, all its calls together."""
    if not 1 <= size <= MAX_KEY:
        raise ValueError("invalid key length")
    if cost > js.kdf_left:
        raise ValueError("too costly to compute here")
    js.kdf_left -= cost


def _pbkdf2(js: Any, pw: bytes, salt: bytes, rounds: int, size: int, name: str) -> bytes:
    rounds = max(rounds, 1)
    spend(js, _blocks(pw, salt, rounds, size, hashlib.new(name).digest_size), size)
    return hashlib.pbkdf2_hmac(name, pw, salt, rounds, size)


def _hkdf(js: Any, key: bytes, salt: bytes, info: bytes, size: int, name: str) -> bytes:
    pieces = -(-size // hashlib.new(name).digest_size)
    spend(js, pieces * (1 + len(info) // 64) + (len(key) + len(salt)) // 64, size)
    prk = hmac.new(salt or bytes(hashlib.new(name).digest_size), key, name).digest()
    out = block = b""
    i = 1
    while len(out) < size:
        block = hmac.new(prk, block + info + bytes([i]), name).digest()
        out, i = out + block, i + 1
    return out[:size]


def subtle(js: Any, k: str, a: list) -> Any:  # noqa: C901
    """``crypto.subtle``: what HTML smuggling and loaders use to open their payload in the browser."""
    for x in a:
        x = x.get("iv", x) if isinstance(x, J.JSObj) else x
        if isinstance(x, J.Unk):
            return promise(J.Unk(x.why, x.recipe, x.quiet))

    def opt(o: Any, name: str, default: Any = "") -> Any:
        return o.get(name, default) if isinstance(o, dict) else default

    def alg_of(o: Any) -> str:
        return J.to_str(opt(o, "name", o if isinstance(o, str) else "")).upper()

    def derive(o: Any, key: Any, bits: int) -> bytes:
        name = alg_of(o)
        if name == "PBKDF2":
            return _pbkdf2(js, _raw(key), _raw(opt(o, "salt")), int(J.to_num(opt(o, "iterations", 1))), bits // 8, _hash(opt(o, "hash", "sha1")))
        if name == "HKDF":
            return _hkdf(js, _raw(key), _raw(opt(o, "salt")), _raw(opt(o, "info")), bits // 8, _hash(opt(o, "hash", "sha256")))
        raise T.TransformError(f"{name} not followed")

    try:
        if k == "importKey" and len(a) > 1:
            key = a[1]
            if isinstance(key, dict):                                          # JWK
                key = T.b64decode(J.to_str(key.get("k", "")).replace("-", "+").replace("_", "/"))
            return promise(J.Host("CryptoKey", key=_raw(key)))
        if k == "digest" and len(a) > 1:
            return promise(J.JSBytes(hashlib.new(_hash(a[0]), _raw(a[1])).digest()))
        if k == "deriveBits" and len(a) > 1:
            return promise(J.JSBytes(derive(a[0], a[1], int(J.to_num(a[2])) if len(a) > 2 else 256)))
        if k == "deriveKey" and len(a) > 2:
            return promise(J.Host("CryptoKey", key=derive(a[0], a[1], int(J.to_num(opt(a[2], "length", 256))))))
        if k == "exportKey" and len(a) > 1:
            return promise(J.JSBytes(_raw(a[1])))
        if k == "decrypt" and len(a) > 2:
            name, key, data = alg_of(a[0]), _raw(a[1]), J.bin_of(a[2]) or b""
            if name == "AES-GCM":
                iv, size = _raw(opt(a[0], "iv")), int(J.to_num(opt(a[0], "tagLength", 128))) // 8
                out = T.aes_gcm(data[:-size], key, iv, data[-size:])
            elif name in ("AES-CBC", "AES-CTR"):
                mode = name[-3:].lower()
                out = T.decrypt("aes", data, key, _raw(opt(a[0], "iv" if mode == "cbc" else "counter")), mode)
            else:
                raise T.TransformError(f"{name} not followed")
            return promise(J.step(a[2], f"{name.lower()} (key {len(key)} bytes)", J.JSBytes(out)))
    except (T.TransformError, ValueError, OverflowError) as exc:
        return rejected(J.Host("Error", message=f"crypto.subtle.{k}: {exc}"))
    return promise(J.Unk(f"crypto.subtle.{k}()", quiet=True))


# --- what the script finds already made ------------------------------------------------------------------
def builtins(js: Any, B: dict[str, Any], nat: Callable[..., Any]) -> None:  # noqa: N803
    def arg(a: list, i: int = 0) -> Any:
        return a[i] if len(a) > i else J.UNDEF

    def big(v: Any) -> Any:
        v = js.prim(v)
        if isinstance(v, J.Unk):
            return v
        if isinstance(v, str):
            t = v.strip() or "0"
            try:
                return Big(int(t, 0 if t[:2].lower() in ("0x", "0o", "0b") else 10))
            except ValueError as exc:
                raise J._Throw(J.Host("Error", message="SyntaxError: BigInt")) from exc
        x = J.to_num(v)
        if isinstance(x, float) and not x.is_integer():
            raise J._Throw(J.Host("Error", message="RangeError: BigInt"))
        return Big(int(x))

    def cut(a: list, signed: bool) -> Any:
        size = J.to_num(arg(a))
        if not 0 <= size <= MAX_BITS:                 # (also NaN and Infinity)
            raise J.Limit("BigInt size")
        bits = int(size)
        v = int(big(arg(a, 1))) & ((1 << bits) - 1)
        return Big(v - (1 << bits) if signed and bits and v >> (bits - 1) else v)

    def every(a: list, settled: bool) -> Any:
        out = J.JSArr()
        for x in js.iterate(arg(a)):
            if settled:
                p = promise(x)
                out.append(J.JSObj(status="rejected", reason=p.st["error"]) if "error" in p.st else J.JSObj(status="fulfilled", value=awaited(js, p)))
                continue
            try:
                out.append(awaited(js, x))
            except J._Throw as e:
                return rejected(e.value)
        return promise(out)

    def first(a: list) -> Any:
        ps = [promise(x) for x in js.iterate(arg(a))]
        return next((p for p in ps if "error" not in p.st), ps[0] if ps else promise(J.UNDEF))

    def coll(a: list) -> Any:
        h = J.Host("Map", items=[], d={})
        put = js.host_get(h, "set", None)
        for pair in js.iterate(arg(a)) if a and arg(a) is not None else []:
            js.invoke(put, h, [js.get(pair, 0), js.get(pair, 1)])
        return h

    def own_keys(o: Any) -> Any:
        return J.JSArr([str(i) for i in range(len(o))] if isinstance(o, (list, str)) else list(o.keys()) if isinstance(o, dict) else [])

    def from_entries(o: Any) -> Any:
        return J.JSObj((J.to_str(js.get(p, 0)), js.get(p, 1)) for p in js.iterate(o))

    B["BigInt"] = nat("BigInt", lambda t, a, n: big(arg(a)), None, asUintN=nat("BigInt.asUintN", lambda t, a, n: cut(a, False)),
                      asIntN=nat("BigInt.asIntN", lambda t, a, n: cut(a, True)))
    B["Promise"].props.update(
        all=nat("Promise.all", lambda t, a, n: every(a, False)), allSettled=nat("Promise.allSettled", lambda t, a, n: every(a, True)),
        race=nat("Promise.race", lambda t, a, n: first(a)), any=nat("Promise.any", lambda t, a, n: first(a)),
        resolve=nat("Promise.resolve", lambda t, a, n: promise(arg(a))), reject=nat("Promise.reject", lambda t, a, n: rejected(arg(a))))
    B["Map"] = nat("Map", lambda t, a, n: coll(a), lambda a, n: coll(a))
    B["WeakMap"], B["WeakSet"] = B["Map"], B["Set"]
    B["Symbol"].props.update({"asyncIterator": "@@asyncIterator", "toPrimitive": "@@toPrimitive", "toStringTag": "@@toStringTag",
                              "for": nat("Symbol.for", lambda t, a, n: "@@" + J.to_str(arg(a)))})
    B["Object"].props.update(fromEntries=nat("Object.fromEntries", lambda t, a, n: from_entries(arg(a))),
                             seal=nat("Object.seal", lambda t, a, n: arg(a)),
                             setPrototypeOf=nat("Object.setPrototypeOf", lambda t, a, n: _set_proto(a)),
                             getPrototypeOf=nat("Object.getPrototypeOf", lambda t, a, n: _proto(js, arg(a))))
    make = {"construct": lambda a, n: js.construct(arg(a), list(js.iterate(arg(a, 1))), n),
            "apply": lambda a, n: js.invoke(arg(a), arg(a, 1), list(js.iterate(arg(a, 2))), n),
            "get": lambda a, n: js.get(arg(a), js.key_str(arg(a, 1)), n), "ownKeys": lambda a, n: own_keys(arg(a)),
            "has": lambda a, n: js.binop("in", arg(a, 1), arg(a)), "set": lambda a, n: js.put(arg(a), js.key_str(arg(a, 1)), arg(a, 2)) or True,
            "getPrototypeOf": lambda a, n: _proto(js, arg(a))}
    B["Reflect"] = J.JSObj({k: nat(f"Reflect.{k}", lambda t, a, n, f=f: f(a, n)) for k, f in make.items()})
    B["Proxy"] = nat("Proxy", lambda t, a, n: J.UNDEF, lambda a, n: J.Host("Proxy", target=arg(a), handler=arg(a, 1)))
    B["Module"] = nat("Module", lambda t, a, n: J.Host("NodeModule"), lambda a, n: J.Host("NodeModule"),
                      createRequire=nat("module.createRequire", lambda t, a, n: B["require"]), _load=B["require"], prototype=J.JSObj())
    B["Module"].props["prototype"]["_compile"] = js.host_get(J.Host("NodeModule"), "_compile", None)
    B["Module"].props["Module"] = B["Module"]
    B["module"]["_compile"] = B["Module"].props["prototype"]["_compile"]
    B["module"]["constructor"] = B["Module"]
    B["import"] = J.JSObj(meta=J.JSObj(url="file:///C:/script.mjs", dirname="C:\\", filename="C:\\script.mjs", main=True))
    B["crypto"] = J.Host("webcrypto")
    B["structuredClone"] = nat("structuredClone", lambda t, a, n: arg(a))
    B["queueMicrotask"] = nat("queueMicrotask", lambda t, a, n: js.timer(a, n, "queueMicrotask"))


def _set_proto(a: list) -> Any:
    if len(a) > 1 and isinstance(a[0], J.JSObj) and isinstance(a[1], J.JSObj):
        a[0].proto = a[1]
    return a[0] if a else J.UNDEF


def _proto(js: Any, o: Any) -> Any:
    if isinstance(o, J.JSObj):
        return o.proto
    if isinstance(o, J.JSFunc):                       # Object.getPrototypeOf(async function(){}).constructor
        return J.JSObj(constructor=js.builtins["Function"])
    return None


# --- methods -----------------------------------------------------------------------------------------------
def array_method(js: Any, name: str) -> Callable[..., Any] | None:
    def flat(arr: list, depth: float) -> Any:
        out = J.JSArr()
        for x in arr:
            out.extend(flat(x, depth - 1)) if isinstance(x, list) and depth >= 1 else out.append(x)
        return out

    def index(arr: list, a: list) -> int:
        i = int(J.to_num(a[0])) if a and J.is_num(a[0]) else 0
        return i + len(arr) if i < 0 else i

    def last(arr: list, a: list, want: bool) -> Any:
        for i in range(len(arr) - 1, -1, -1):
            if J.truthy(js.invoke(a[0], J.UNDEF, [arr[i], i, arr])):
                return i if want else arr[i]
        return -1 if want else J.UNDEF

    def copied(arr: list, a: list, n: Any, op: str) -> Any:
        c = J.JSArr(arr)
        js.invoke(js.method(c, op), c, a, n)
        return c

    def with_(arr: list, a: list) -> Any:
        c = J.JSArr(arr)
        c[index(arr, a)] = a[1]
        return c

    return {
        "at": lambda arr, a, n: arr[i] if 0 <= (i := index(arr, a)) < len(arr) else J.UNDEF,
        "flat": lambda arr, a, n: flat(arr, J.to_num(a[0]) if a and a[0] is not J.UNDEF else 1),
        "flatMap": lambda arr, a, n: flat([js.invoke(a[0], J.UNDEF, [x, i, arr]) for i, x in enumerate(list(arr))], 1),
        "findLast": lambda arr, a, n: last(arr, a, False), "findLastIndex": lambda arr, a, n: last(arr, a, True),
        "toReversed": lambda arr, a, n: J.JSArr(reversed(arr)), "toSorted": lambda arr, a, n: copied(arr, a, n, "sort"),
        "toSpliced": lambda arr, a, n: copied(arr, a, n, "splice"), "with": lambda arr, a, n: with_(arr, a),
        "values": lambda arr, a, n: J.Host("Array Iterator", items=list(arr), i=0),
        "@@iterator": lambda arr, a, n: J.Host("Array Iterator", items=list(arr), i=0),
    }.get(name)


def string_method(js: Any, name: str) -> Callable[..., Any] | None:
    def match_all(s: str, a: list, n: Any) -> Any:
        rx = a[0] if a and isinstance(a[0], J.Host) and a[0].kind == "RegExp" else js.regexp(re.escape(J.to_str(a[0]) if a else ""), "g")
        return J.Host("Array Iterator", items=[match(m, s) for m in rx.st["re"].finditer(s)], i=0)

    def match(m: Any, s: str) -> Any:
        r = J.JSArr([m.group(0), *[g if g is not None else J.UNDEF for g in m.groups()]])
        r.extra = {"index": m.start(), "input": s, "groups": J.JSObj({k: v if v is not None else J.UNDEF for k, v in m.groupdict().items()})}
        return r

    def at(s: str, a: list) -> Any:
        i = J.to_num(a[0]) if a else 0
        i = int(i) if math.isfinite(i) else 0
        i = i + len(s) if i < 0 else i
        return s[i] if 0 <= i < len(s) else J.UNDEF

    return {"matchAll": match_all, "at": lambda s, a, n: at(s, a), "@@iterator": lambda s, a, n: J.Host("Array Iterator", items=list(s), i=0),
            "normalize": lambda s, a, n: s, "isWellFormed": lambda s, a, n: True}.get(name)
