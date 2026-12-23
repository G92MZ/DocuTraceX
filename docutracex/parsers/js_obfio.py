"""obfuscator.io unpacking in pure Python (own code; replaced webcrack).

obfuscator.io output is a fixed set of templates, so it can be undone
statically without running anything:

* **string array** — ``function A(){var x=['..',..];A=function(){return x;};return A();}``
  (or the older ``var A=['..',..];``);
* **rotator** — an IIFE that ``push(shift())``s the array until a checksum of
  ``parseInt(decoder(i))`` terms equals a target number (or, in the older
  template, rotates it a fixed number of times);
* **decoder** — ``D(index[, key])`` returns ``array[index - offset]``, plain,
  base64 with the template's own alphabet, or base64 + RC4 with the key;
* **aliases / wrappers** — ``var d=D`` and ``function w(a,b,c){return D(a- -0x12,c);}``;
* **proxy objects** — ``var o={'abcde':'str','fghij':function(a,b){return a+b;}}``;
* **control-flow flattening** — ``'2|0|1'.split('|')`` + ``while(!![]){switch(..[i++]){case'0':..}}``.

Each step is a textual rewrite; the decoder arithmetic (offsets, checksum) is
evaluated by a tiny constant folder, the base64 / RC4 decoding is reproduced
natively. ``transforms()`` exposes the steps to the ``js_deobf`` cascade, which
loops them until the code stops changing.
"""

from __future__ import annotations

import ast
import math
import re
import threading
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable
from functools import lru_cache
from typing import Any
from urllib.parse import unquote_to_bytes

_ID = r"[A-Za-z_$][\w$]*"
_MAX_ROT = 5000
_MAX_CODE = 6_000_000

# --- scanning helpers (string / comment aware) --------------------------------


def _skip_str(code: str, i: int) -> int:
    """``code[i]`` is a quote: index just past the closing quote."""
    q, n = code[i], len(code)
    i += 1
    while i < n:
        c = code[i]
        if c == "\\":
            i += 2
            continue
        if c == q:
            return i + 1
        if q != "`" and c == "\n":
            return i + 1
        i += 1
    return n


_REGEX = re.compile(r"/(?![*/])(?:[^\\/\[\n]|\\.|\[(?:[^\]\\\n]|\\.){0,2000}\]){1,4000}/[a-z]*")
_COMMENT = re.compile(r"//[^\n]*|/\*.*?(?:\*/|\Z)", re.DOTALL)
_BEFORE_REGEX = re.compile(r"(?:^|[(,=:\[!&|?{};+\-*%~^<>]|(?<![\w$.])(?:return|typeof|case|in|of|void|delete|throw|else|do))$")


def _slash(code: str, i: int) -> int:
    """``code[i]`` is ``/``: where the comment or the regular expression it opens ends (their quotes and
    brackets are text), or ``i + 1`` for a division."""
    m = _COMMENT.match(code, i)
    if not m:
        k = i
        while k and code[k - 1] in " \t\r\n":
            k -= 1
        m = _REGEX.match(code, i) if _BEFORE_REGEX.search(code[max(0, k - 12):k]) else None
    return m.end() if m else i + 1


def _match(code: str, i: int) -> int:
    """``code[i]`` is ``(`` ``[`` or ``{``: index of its matching closer, or -1."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[code[i]]]
    j, n = i + 1, len(code)
    while j < n:
        c = code[j]
        if c in "'\"`":
            j = _skip_str(code, j)
            continue
        if c == "/":
            j = _slash(code, j)
            continue
        if c in pairs:
            stack.append(pairs[c])
        elif c in ")]}":
            if c != stack[-1]:
                return -1
            stack.pop()
            if not stack:
                return j
        j += 1
    return -1


def _split_top(s: str, sep: str = ",") -> list[str]:
    """Split on ``sep`` at nesting depth 0 (strings respected)."""
    out, depth, start, i, n = [], 0, 0, 0, len(s)
    while i < n:
        c = s[i]
        if c in "'\"`":
            i = _skip_str(s, i)
            continue
        if c == "/":
            i = _slash(s, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == sep and depth == 0:
            out.append(s[start:i])
            start = i + 1
        i += 1
    out.append(s[start:])
    return [p.strip() for p in out]


_TEXT_START = re.compile(r"['\"`/]")


def _string_mask(code: str) -> list[tuple[int, int]]:
    """Where the strings, the regular expressions and the comments are."""
    spans, i = [], 0
    while m := _TEXT_START.search(code, i):
        a = m.start()
        i = _slash(code, a) if m.group(0) == "/" else _skip_str(code, a)
        if i > a + 1:
            spans.append((a, i))
    return spans


def _in_spans(pos: int, spans: list[tuple[int, int]]) -> bool:
    lo, hi = 0, len(spans)
    while lo < hi:
        mid = (lo + hi) // 2
        a, b = spans[mid]
        if pos < a:
            hi = mid
        elif pos >= b:
            lo = mid + 1
        else:
            return True
    return False


def _lit(s: str) -> str | None:
    """Value of ``s`` when it is exactly one string literal."""
    from .js_deobf import _lit_value
    s = s.strip()
    if len(s) >= 2 and s[0] in "'\"" and s[-1] == s[0] and _skip_str(s, 0) == len(s):
        return _lit_value(s)
    return None


def _js(v: str) -> str:
    from .js_deobf import _as_js_literal
    return _as_js_literal(v)


# --- constant folding ---------------------------------------------------------

_NUM = re.compile(r"\b0[xX][0-9a-fA-F]+\b")
_ARITH_OK = re.compile(r"^[\s\w$.+\-*/%()]*$")


def arith(expr: str, env: dict[str, float] | None = None) -> float | None:
    """Value of a numeric JS expression (+ - * / %, parentheses, hex)."""
    expr = (expr or "").strip()
    if not expr or len(expr) > 4000 or not _ARITH_OK.match(expr):
        return None
    py = _NUM.sub(lambda m: str(int(m.group(0), 16)), expr)
    try:
        tree = ast.parse(py, mode="eval")
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    env = env or {}

    def ev(n: ast.AST) -> float:
        if isinstance(n, ast.Expression):
            return ev(n.body)
        if isinstance(n, ast.Constant) and isinstance(n.value, (int, float)):
            return n.value
        if isinstance(n, ast.Name):
            if n.id == "nan":
                return math.nan
            if n.id in env:
                return env[n.id]
            raise ValueError(n.id)
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd)):
            v = ev(n.operand)
            return -v if isinstance(n.op, ast.USub) else v
        if isinstance(n, ast.BinOp):
            a, b = ev(n.left), ev(n.right)
            if isinstance(n.op, ast.Add):
                return a + b
            if isinstance(n.op, ast.Sub):
                return a - b
            if isinstance(n.op, ast.Mult):
                return a * b
            if isinstance(n.op, ast.Div):
                if b == 0:
                    return math.nan if a == 0 or math.isnan(a) else math.copysign(math.inf, a)
                return a / b
            if isinstance(n.op, ast.Mod):
                return math.fmod(a, b) if b else math.nan
        raise ValueError(type(n).__name__)

    try:
        return ev(tree)
    except (ValueError, OverflowError, TypeError):
        return None


def _parse_int(s: str) -> float:
    m = re.match(r"\s*([+-]?)(0[xX][0-9a-fA-F]+|\d+)", s or "")
    if not m:
        return math.nan
    v = int(m.group(2), 16) if m.group(2)[:2].lower() == "0x" else int(m.group(2))
    return -v if m.group(1) == "-" else v


def _js_number(s: str) -> float | None:
    """``Number(s)`` for the decimal / hex strings obfuscator.io emits."""
    t = s.strip()
    if re.fullmatch(r"[+-]?0[xX][0-9a-fA-F]+", t):
        v = int(t.lstrip("+-"), 16)
        return -v if t.startswith("-") else v
    if re.fullmatch(r"[+-]?\d+(?:\.\d+)?", t):
        return float(t) if "." in t else int(t)
    return None


# --- decoders -----------------------------------------------------------------

_STD_B64 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="


def _b64(s: str, alphabet: str) -> str:
    """obfuscator.io's ``atob``: its own alphabet, then decodeURIComponent."""
    bc = bs = 0
    out = bytearray()
    for ch in s.rstrip("="):         # "=" is in the alphabet too: read as a value, it adds garbage at the end
        idx = alphabet.find(ch)
        if idx < 0:
            continue
        bs = bs * 64 + idx if bc % 4 else idx
        prev = bc
        bc += 1
        if prev % 4:
            out.append(255 & (bs >> ((-2 * bc) & 6)))
    raw = unquote_to_bytes("".join(f"%{b:02x}" for b in out))
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("URIError") from None


@lru_cache(maxsize=30_000)
def _rc4(s: str, key: str, alphabet: str) -> str:
    data = _b64(s, alphabet)
    if not key:
        raise ValueError("no key")
    st = list(range(256))
    j = 0
    for i in range(256):
        j = (j + st[i] + ord(key[i % len(key)])) % 256
        st[i], st[j] = st[j], st[i]
    i = j = 0
    out = []
    for ch in data:
        i = (i + 1) % 256
        j = (j + st[i]) % 256
        st[i], st[j] = st[j], st[i]
        out.append(chr(ord(ch) ^ st[(st[i] + st[j]) % 256]))
    return "".join(out)


class _Decoder:
    def __init__(self, name: str, arr: list[str], offset: int, kind: str,
                 alphabet: str, span: tuple[int, int], array: str = "") -> None:
        self.name, self.arr, self.offset, self.array = name, arr, offset, array
        self.kind, self.alphabet, self.span = kind, alphabet, span

    def __call__(self, idx: Any, key: str | None = None) -> str:
        if isinstance(idx, str):
            idx = _js_number(idx)
        if idx is None or math.isnan(idx) or int(idx) != idx:
            raise ValueError("index")
        i = int(idx) - self.offset
        if not 0 <= i < len(self.arr):
            raise ValueError("range")
        s = self.arr[i]
        if self.kind == "base64":
            return _b64(s, self.alphabet)
        if self.kind == "rc4":
            return _rc4(s, key or "", self.alphabet)
        return s


# --- string array / decoder / rotator discovery -------------------------------

_ARR_FN = re.compile(r"function\s+(" + _ID + r")\s*\(\s*\)\s*\{\s*(?:var|let|const)\s+(" + _ID + r")\s*=\s*\[")
_ARR_VAR = re.compile(r"(?:var|let|const)\s+(" + _ID + r")\s*=\s*\[")
_FN_HEAD = re.compile(r"function\s+(" + _ID + r")\s*\(([^()]*)\)\s*\{|(?:var|let|const)\s+(" + _ID
                      + r")\s*=\s*function\s*\(([^()]*)\)\s*\{")


def _string_list(code: str, at: int) -> tuple[list[str], int] | None:
    """``code[at]`` is ``[``: its strings and the closing index, when the array
    holds only string literals."""
    end = _match(code, at)
    if end < 0:
        return None
    items = _split_top(code[at + 1:end])
    if items and items[-1] == "":
        items.pop()
    vals = [_lit(it) for it in items]
    if len(vals) < 3 or any(v is None for v in vals):
        return None
    return [v for v in vals if v is not None], end


def _arrays(code: str) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for m in _ARR_FN.finditer(code):
        got = _string_list(code, m.end() - 1)
        if not got:
            continue
        start = m.start()
        body_open = code.index("{", m.start())
        end = _match(code, body_open)
        if end < 0:
            continue
        found.append({"name": m.group(1), "values": got[0], "span": (start, end + 1), "call": True})
    for m in _ARR_VAR.finditer(code):
        got = _string_list(code, m.end() - 1)
        if not got or len(got[0]) < 5:
            continue
        end = got[1] + 1
        if end < len(code) and code[end] == ";":
            end += 1
        found.append({"name": m.group(1), "values": got[0], "span": (m.start(), end), "call": False})
    return found


_OFFSET = re.compile(r"(" + _ID + r")\s*=\s*\1\s*-\s*([^;,]+?)\s*[;,]|(" + _ID + r")\s*-=\s*([^;,]+?)\s*[;,]")
_ALPHABET = re.compile(r"(['\"])([A-Za-z0-9+/=]{65})\1")


def _decoders(code: str, arrays: list[dict[str, Any]]) -> list[_Decoder]:
    out: list[_Decoder] = []
    for m in _FN_HEAD.finditer(code):
        name = m.group(1) or m.group(3)
        params = [p.strip() for p in (m.group(2) if m.group(1) else m.group(4)).split(",") if p.strip()]
        if not params or len(params) > 3:
            continue
        open_ = m.end() - 1
        end = _match(code, open_)
        if end < 0:
            continue
        body = code[open_:end]
        for a in arrays:
            ref = (re.search(r"\b" + re.escape(a["name"]) + r"\s*\(\s*\)", body) if a["call"]
                   else re.search(r"\b" + re.escape(a["name"]) + r"\s*\[", body))
            if not ref:
                continue
            off = _OFFSET.search(body)
            offset = 0
            if off:
                v = arith(off.group(2) if off.group(1) else off.group(4))
                if v is None or int(v) != v:
                    continue
                offset = int(v)
            alpha = _ALPHABET.search(body)
            kind = "plain"
            if alpha and "fromCharCode" in body:
                kind = "rc4" if "^" in body and body.count("charCodeAt") >= 2 else "base64"
            span_end = end + 1
            if span_end < len(code) and code[span_end] == ";":
                span_end += 1
            out.append(_Decoder(name, list(a["values"]), offset, kind,
                                alpha.group(2) if alpha else _STD_B64, (m.start(), span_end), a["name"]))
            break
    return out


_ASSIGN = re.compile(r"(?<![\w$.])(" + _ID + r")\s*=\s*(" + _ID + r")\s*(?=[,;)\n])")


def _assigned(code: str) -> dict[str, list[str]]:
    """``x = y`` in the whole script, once: {y: [x, …]}. Big scripts have thousands of names to follow."""
    out: dict[str, list[str]] = {}
    for m in _ASSIGN.finditer(code):
        out.setdefault(m.group(2), []).append(m.group(1))
    return out


def _aliases(index: dict[str, list[str]], names: set[str]) -> set[str]:
    """Names bound to a decoder: ``var d = D`` (transitively)."""
    out, todo = set(names), list(names)
    while todo:
        for x in index.get(todo.pop(), ()):
            if x not in out:
                out.add(x)
                todo.append(x)
    return out


_WRAPPER = re.compile(r"(?:function\s+(" + _ID + r")|(?<![\w$.])(" + _ID + r")\s*=\s*function)\s*\(([^()]*)\)\s*\{\s*return\s+("
                      + _ID + r")\s*\(")
_WRAPPER_END = re.compile(r"\s*;?\s*\}")


def _wrappers(code: str) -> dict[str, tuple[list[str], list[str], str]]:
    """Every ``function w(a,b,c){return D(a - 0x12, c);}`` -> {w: (params, args, D)}, whatever D is."""
    out: dict[str, tuple[list[str], list[str], str]] = {}
    for m in _WRAPPER.finditer(code):
        close = _match(code, m.end() - 1)
        if close < 0 or not _WRAPPER_END.match(code, close + 1):
            continue
        params = [p.strip() for p in m.group(3).split(",") if p.strip()]
        out[m.group(1) or m.group(2)] = (params, _split_top(code[m.end():close]), m.group(4))
    return out


_MINUS_TEXT = re.compile(r"([-*/%]\s*)(['\"])(0[xX][0-9a-fA-F]+|\d+)\2")


_NUMBER = re.compile(r"\s*(-?)\s*(0[xX][0-9a-fA-F]+|[1-9]\d*|0)\s*$")


def _value(expr: str, env: dict[str, Any]) -> Any:
    m = _NUMBER.match(expr)
    if m:
        return -int(m.group(2), 0) if m.group(1) else int(m.group(2), 0)
    s = _lit(expr)
    if s is not None:
        return s
    e = expr.strip()
    if e in env:
        return env[e]
    e = _MINUS_TEXT.sub(r"\1\3", e)     # c-'0x34a': "-" makes a number of it
    num_env = {k: v for k, v in env.items() if isinstance(v, (int, float))}
    if "+" not in e:                 # JS coerces numeric strings in - * / %
        num_env.update({k: n for k, v in env.items() if isinstance(v, str)
                        and (n := _js_number(v)) is not None})
    return arith(e, num_env)


class _Resolver:
    """Every decoder over one string array, with their aliases and wrappers."""

    def __init__(self, code: str, decs: list[_Decoder]) -> None:
        self.decs = {d.name: d for d in decs}
        index = _assigned(code)
        self.alias: dict[str, str] = {}
        for d in decs:
            for al in _aliases(index, {d.name}):
                self.alias.setdefault(al, d.name)
        self.wraps: dict[str, tuple[list[str], list[str], str]] = {}
        calls: dict[str, list[str]] = {}
        every = _wrappers(code)
        for w, (_params, _args, target) in every.items():
            calls.setdefault(target, []).append(w)
        todo = list(self.alias)
        while todo:                  # wrappers of wrappers of…
            for w in calls.get(todo.pop(), ()):
                if w in self.wraps or w in self.decs:
                    continue
                self.wraps[w] = every[w]
                todo.append(w)
                for al in _aliases(index, {w}):
                    if al != w and al not in self.alias:
                        self.alias[al] = w
                        todo.append(al)
        self.names = set(self.alias)
        self.known = self.names | set(self.wraps)

    def call(self, name: str, args: list[Any]) -> str:
        depth = 0
        name = self.alias.get(name, name)
        while name in self.wraps and depth < 16:
            params, exprs, target = self.wraps[name]
            env = {p: (args[i] if i < len(args) else None) for i, p in enumerate(params)}
            args = [_value(e, env) for e in exprs]
            name, depth = self.alias.get(target, target), depth + 1
        dec = self.decs.get(name)
        if dec is None or not args:
            raise ValueError("args")
        return dec(args[0], args[1] if len(args) > 1 and isinstance(args[1], str) else None)


_CALL = re.compile(r"(?<![\w$.])(" + _ID + r")\s*\(")
UNSOLVED = (-1, -1)


def _rotate(code: str, dec: _Decoder, res: _Resolver, arr_name: str) -> tuple[int, int] | None:
    """Find the rotator IIFE fed ``arr_name``, rotate ``dec.arr`` like it does.
    Returns the IIFE span, None when there is none, or UNSOLVED: there is one but the array
    could not be put in order, so no string can be trusted."""
    from .js_deobf import _unescape_js
    call_rx = re.compile(r"\(\s*" + re.escape(arr_name) + r"\s*,\s*([^()]*(?:\([^()]*\)[^()]*)*)\)\s*\)?\s*;?")
    for m in re.finditer(r"\(\s*function\s*\(\s*" + _ID + r"\s*,\s*" + _ID + r"\s*\)\s*\{", code):
        open_ = m.end() - 1
        end = _match(code, open_)
        if end < 0:
            continue
        tail = code[end + 1:end + 300]
        tail = tail.removeprefix(")")
        cm = call_rx.match(tail)
        if not cm:
            continue
        body = code[open_:end]
        plain = _unescape_js(body) if "\\" in body else body           # '\\x70\\x75\\x73\\x68'
        if "push" not in plain or "shift" not in plain:
            continue
        span_end = end + 1 + (1 if code[end + 1:end + 2] == ")" else 0) + cm.end()
        target = arith(cm.group(1))
        if target is None:
            return UNSOLVED
        chk = re.search(r"=\s*([^;]*parseInt[^;]*);", body)
        if chk:
            if not self_check(chk.group(1), dec, res, target):
                return UNSOLVED
        elif re.search(r"while\s*\(\s*--", body):
            n = int(target) % max(1, len(dec.arr))
            dec.arr[:] = dec.arr[n:] + dec.arr[:n]
        else:
            return UNSOLVED
        return (m.start(), span_end)
    return None


def self_check(expr: str, dec: _Decoder, res: _Resolver, target: float) -> bool:
    """Rotate ``dec.arr`` until the checksum expression equals ``target``."""
    for _ in range(min(_MAX_ROT, len(dec.arr))):
        try:
            val = arith(_fold_parse_int(expr, res))
        except ValueError:
            val = None
        if val is not None and val == target:
            return True
        dec.arr.append(dec.arr.pop(0))
    return False


def _fold_parse_int(expr: str, res: _Resolver) -> str:
    out, i = [], 0
    for m in re.finditer(r"parseInt\s*\(", expr):
        if m.start() < i:
            continue
        close = _match(expr, m.end() - 1)
        if close < 0:
            raise ValueError("paren")
        inner = expr[m.end():close].strip()
        cm = _CALL.match(inner)
        if not cm or cm.group(1) not in res.known:
            raise ValueError("call")
        args = _split_top(inner[cm.end():inner.rindex(")")])
        try:
            s = res.call(cm.group(1), [_value(a, {}) for a in args])
            v = _parse_int(s)
        except ValueError:
            v = math.nan
        out.append(expr[i:m.start()])
        out.append("nan" if math.isnan(v) else f"({int(v)})")
        i = close + 1
    out.append(expr[i:])
    return "".join(out)


def _inline_calls(code: str, res: _Resolver, skip: list[tuple[int, int]]) -> tuple[str, int]:
    out, i, n = [], 0, 0
    for m in _CALL.finditer(code):
        if m.group(1) not in res.known or m.start() < i or any(a <= m.start() < b for a, b in skip):
            continue
        close = _match(code, m.end() - 1)
        if close < 0:
            continue
        args = [_value(a, {}) for a in _split_top(code[m.end():close])]
        if any(a is None for a in args):
            continue
        try:
            s = res.call(m.group(1), args)
        except (ValueError, IndexError):
            continue
        out.append(code[i:m.start()])
        out.append(_js(s))
        i = close + 1
        n += 1
    out.append(code[i:])
    return "".join(out), n


_BLANK = " \t\r\n"


def _rewrite(code: str, edits: list[tuple[int, int, str | None]]) -> str:
    """Apply ``(start, end, text)`` edits in one go; ``None`` takes a ``name=value`` out of its declaration
    (its ``var`` or its comma included)."""
    parts: list[str] = []            # from the end of the script to its start
    hi = len(code)
    for a, b, new in sorted(edits, key=lambda e: e[:2], reverse=True):
        if b > hi:
            continue                 # inside one already done
        post = code[b:hi]
        if new is not None:
            parts += [post, new]
            hi = a
            continue
        while parts and not post.strip(_BLANK):
            post += parts.pop()
        post = post.lstrip(_BLANK)
        lo = a
        while lo and code[lo - 1] in _BLANK:
            lo -= 1
        kw = re.search(r"(?<![\w$.])(?:var|let|const)$", code[max(0, lo - 6):lo])
        if post.startswith(","):
            post = post[1:].lstrip(_BLANK)
        elif kw and lo < a:
            a = lo - (kw.end() - kw.start())
            post = post.removeprefix(";")
        elif code[lo - 1:lo] == ",":
            a = lo - 1
        else:
            post = code[a:b] + post
        parts.append(post)
        hi = a
    parts.append(code[:hi])
    return "".join(reversed(parts))


_NAME = re.compile(r"(?<![\w$.])" + _ID)
_DEF_FN = re.compile(r"function\s+(" + _ID + r")\s*\([^()]*\)\s*\{")
_DEF_VAR = re.compile(r"(?<![\w$.])(" + _ID + r")\s*=\s*(?:function\s*\([^()]*\)\s*\{|[\[{]|(" + _ID + r")\s*(?=[,;]))")


def _prune(code: str, names: set[str]) -> str:
    """Remove the functions, tables and aliases of ``names`` nothing else uses any more — and then
    those only they used."""
    pos, toks = [], []
    for m in _NAME.finditer(code):
        pos.append(m.start())
        toks.append(m.group(0))
    alive = bytearray(b"\x01") * len(toks)
    count = Counter(toks)
    defs: dict[str, tuple[int, int, bool]] = {}
    for rx in (_DEF_FN, _DEF_VAR):
        for m in rx.finditer(code):
            name = m.group(1)
            if name not in names or name in defs:
                continue
            if rx is _DEF_VAR and m.group(2):
                if m.group(2) in names:
                    defs[name] = (m.start(), m.end(), True)
                continue
            end = _match(code, m.end() - 1)
            if end > 0:
                b = end + 1
                if rx is _DEF_FN and code[b:b + 1] == ";":
                    b += 1
                defs[name] = (m.start(), b, rx is _DEF_VAR)
    edits: list[tuple[int, int, str | None]] = []
    todo = list(defs)
    while todo:
        name = todo.pop()
        if name not in defs:
            continue
        a, b, binding = defs[name]
        lo, hi = bisect_left(pos, a), bisect_left(pos, b)
        if count[name] > sum(1 for k in range(lo, hi) if alive[k] and toks[k] == name):
            continue
        del defs[name]
        if not any(alive[k] for k in range(lo, hi)):
            continue                 # went with the function it was in
        for k in range(lo, hi):
            if alive[k]:
                alive[k] = 0
                count[toks[k]] -= 1
                if toks[k] in defs:
                    todo.append(toks[k])
        edits = [e for e in edits if not a <= e[0] < b] if hi - lo > 40 else edits
        edits.append((a, b, None if binding else ""))
    return _rewrite(code, edits)


_CONST = r"(?:-?\s*(?:0[xX][0-9a-fA-F]+|\d+)|'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\")"
_CONST_KEY = r"(?:" + _ID + r"|'[\w$]+'|\"[\w$]+\")"
_CONST_PAIR = re.compile(r"\s*(" + _CONST_KEY + r")\s*:\s*(" + _CONST + r")\s*(?:,|$)")
_CONST_OBJ = re.compile(r"(?<![\w$.])(" + _ID + r")\s*=\s*\{((?:\s*" + _CONST_KEY + r"\s*:\s*" + _CONST + r"\s*,?)+)\s*\}")


def _const_objects(code: str) -> str:
    """``var o={_0x1a:0x307,_0x2b:'k9Q!'}`` … ``o._0x1a`` -> the value: where the wrappers of 2021 and later
    keep their offsets, indexes and RC4 keys. Only objects set once and used for nothing but reading a key."""
    found = [m for m in _CONST_OBJ.finditer(code)]
    if not found:
        return code
    spans = _string_mask(code)
    names = {m.group(1) for m in found}
    uses: dict[str, list[int]] = {}
    for m in re.finditer(r"(?<![\w$.])" + _ID, code):
        if m.group(0) in names and not _in_spans(m.start(), spans):
            uses.setdefault(m.group(0), []).append(m.start())
    blocks = _blocks(code, [m.start() for m in found], spans)
    read = re.compile(r"\.([\w$]+)\s*(?!\s|=(?!=)|[-+*/%&|^]=|\+\+|--|\()")
    edits: list[tuple[int, int, str | None]] = []
    dead: list[tuple[int, int]] = []
    for m, (lo, hi) in zip(found, blocks):
        if _in_spans(m.start(), spans):
            continue
        name, vals = m.group(1), {k.strip("'\""): v for k, v in _CONST_PAIR.findall(m.group(2))}
        mine = []
        for at in uses[name]:        # short names repeat: only the block that declares it counts
            if at == m.start() or not lo <= at < hi:
                continue
            r = read.match(code, at + len(name))
            if r is None or r.group(1) not in vals:
                break
            mine.append((at, r.end(1), vals[r.group(1)]))
        else:
            edits += mine
            dead.append((m.start(), m.end()))
    return _rewrite(code, [*edits, *((a, b, None) for a, b in dead)])


def _blocks(code: str, points: list[int], spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The innermost ``{…}`` around each point (the whole script when there is none)."""
    out: dict[int, tuple[int, int]] = {}
    opened: list[int] = []
    todo = sorted(set(points))
    waiting: list[tuple[int, int]] = []          # (depth, point)
    i = 0
    for m in re.finditer(r"[{}]", code):
        while i < len(todo) and todo[i] < m.start():
            waiting.append((len(opened), todo[i]))
            i += 1
        if _in_spans(m.start(), spans):
            continue
        if m.group(0) == "{":
            opened.append(m.start())
        elif opened:
            for d, p in waiting:
                if d == len(opened):
                    out[p] = (opened[-1], m.start())
            waiting = [(d, p) for d, p in waiting if d < len(opened)]
            opened.pop()
    return [out.get(p, (0, len(code))) for p in points]


def t_string_array(code: str) -> tuple[str, int]:
    """String array + rotator + decoder -> literals in place of the calls."""
    if len(code) > _MAX_CODE or not re.search(r"\[\s*['\"]", code):
        return code, 0
    arrays = _arrays(code)
    if not arrays:
        return code, 0
    code = _const_objects(code)
    arrays = _arrays(code)
    decs = _decoders(code, arrays)
    for arr_name in dict.fromkeys(d.array for d in decs):
        group = [d for d in decs if d.array == arr_name]
        shared = group[0].arr
        for d in group:
            d.arr = shared           # one array, rotated once for every decoder
        res = _Resolver(code, group)
        rot = _rotate(code, group[0], res, arr_name)
        if rot == UNSOLVED:
            continue
        work, skip = code, [d.span for d in group]
        if rot:
            # the rotator only matters while the decoders are called; once the
            # calls are inlined it is dead scaffolding (and would spin forever)
            b, keep = rot[1], ""
            comma = re.match(r"\s*,", code[b:])
            if comma:                # "(rotator(…),(function(){…})());": the program follows in the same expression
                b += comma.end()
                keep = "(" if _match(code, rot[0]) >= b else ""     # its opening parenthesis went with the rotator
                if not keep and _NOT_EXPR.match(code, b):
                    keep = "!"
            work = code[:rot[0]] + keep + code[b:]
            rot = (rot[0], b)
            w = b - rot[0] - len(keep)
            skip = [(a - w, b - w) if rot[1] <= a else (a, b) for a, b in skip]
        new, n = _inline_calls(work, res, skip)
        if not n:
            continue
        new = _prune(new, res.known | {arr_name})
        if rot:
            new = _store_array(new, arr_name, shared)
        return new, n                # spans moved: the cascade loops for the next array
    return code, 0


def _store_array(code: str, name: str, values: list[str]) -> str:
    """Calls that could not be resolved still need the array, and its rotator is gone: leave it in order."""
    for rx in (_ARR_FN, _ARR_VAR):
        for m in rx.finditer(code):
            if m.group(1) == name and (got := _string_list(code, m.end() - 1)) and len(got[0]) == len(values):
                return code[:m.end() - 1] + "[" + ",".join(map(_js, values)) + "]" + code[got[1] + 1:]
    return code


# --- readability rewrites -----------------------------------------------------

_KEYWORD_END = re.compile(r"(?<![\w$.])(?:async|static|get|set|return|case|in|of|typeof|void|delete|else|do|yield|await|throw"
                          r"|instanceof)$")
_BRACKET = re.compile(r"(?<=[\w$\)\]'\"])\s*\[\s*(['\"])(" + _ID + r")\1\s*\]")


def t_bracket_to_dot(code: str) -> tuple[str, int]:
    """``o['prop']`` -> ``o.prop`` (identifier keys only)."""
    if "['" not in code and '["' not in code:
        return code, 0
    spans = _string_mask(code)
    n = 0

    def rep(m: re.Match) -> str:
        nonlocal n
        if _in_spans(m.start(), spans) or _KEYWORD_END.search(code, max(0, m.start() - 12), m.start()):
            return m.group(0)        # "async['name'](){…}" is a method, "return['a']" an array
        n += 1
        return "." + m.group(2) + (" " if re.match(r"[\w$]", code[m.end():m.end() + 1]) else "")   # o['k']in x

    return _BRACKET.sub(rep, code), n


def t_booleans(code: str) -> tuple[str, int]:
    """``!![]`` -> ``true``, ``![]`` -> ``false``, ``void 0`` -> ``undefined``."""
    spans = _string_mask(code)
    n = 0

    def rep(m: re.Match) -> str:
        nonlocal n
        if _in_spans(m.start(), spans):
            return m.group(0)
        n += 1
        word = {"!![]": "true", "![]": "false"}.get(re.sub(r"\s", "", m.group(0)), "undefined")
        before, after = code[m.start() - 1:m.start()], code[m.end():m.end() + 1]
        return ((" " if re.match(r"[\w$]", before) else "") + word          # return![] , ![]in x
                + (" " if re.match(r"[\w$]", after) else ""))

    return re.sub(r"!\s*!\s*\[\s*\]|!\s*\[\s*\]|\bvoid\s+0\b", rep, code), n


_PROXY = re.compile(r"(?<![\w$.])(" + _ID + r")\s*=\s*\{")
_PFUNC = re.compile(r"^function\s*\(([^()]*)\)\s*\{\s*return\s+(.*?);?\s*\}$", re.DOTALL)
_SIMPLE = re.compile(r"^(?:" + _ID + r"(?:\.[\w$]+)*|\d+|0x[0-9a-fA-F]+|(['\"]).*\1)$", re.DOTALL)


def _proxy_object(code: str, m: re.Match) -> dict[str, Any] | None:
    end = _match(code, m.end() - 1)
    if end < 0:
        return None
    body = code[m.end():end].strip()
    if not body:
        return None
    entries: dict[str, Any] = {}
    for part in _split_top(body):
        if not part:
            continue
        km = re.match(r"(?:(['\"])(" + _ID + r")\1|(" + _ID + r"))\s*:\s*", part)
        if not km:
            return None
        key = km.group(2) or km.group(3)
        val = part[km.end():].strip()
        s = _lit(val)
        if s is not None:
            entries[key] = ("str", s)
            continue
        fm = _PFUNC.match(val)
        if not fm:
            return None
        params = [p.strip() for p in fm.group(1).split(",") if p.strip()]
        expr = fm.group(2).strip()
        if ";" in expr or "{" in expr or re.search(r"\b(?:var|let|const|function)\b", expr):
            return None
        entries[key] = ("fn", params, expr)
    return {"entries": entries, "span": (m.start(), end + 1)} if entries else None


_MEMBER = re.compile(r"(?<![\w$.])(" + _ID + r")\.([\w$]+)")
_MEMBER_SET = re.compile(r"(?<![\w$.])(" + _ID + r")\.[\w$]+\s*=[^=]")


def t_proxy_objects(code: str) -> tuple[str, int]:
    """Inline obfuscator.io proxy objects (string and function proxies)."""
    total = 0
    for _ in range(20):              # a proxy that calls another one
        code, n = _proxy_pass(code)
        if not n:
            break
        total += n
    return code, total


def _proxy_pass(code: str) -> tuple[str, int]:
    if "{" not in code:
        return code, 0
    written = {m.group(1) for m in _MEMBER_SET.finditer(code)}       # mutated later: not a constant table
    index = _assigned(code)
    tables: dict[str, list[tuple[int, dict[str, Any]]]] = {}         # name (or alias) -> its objects, in order
    names: set[str] = set()
    for m in _PROXY.finditer(code):
        if m.group(1) in written:
            continue
        obj = _proxy_object(code, m)
        if not obj or not any(len(k) == 5 for k in obj["entries"]):
            continue
        every = _aliases(index, {m.group(1)})
        if every & written:
            continue
        names |= every
        for x in every:
            tables.setdefault(x, []).append((obj["span"][1], obj["entries"]))
    if not tables:
        return code, 0
    total = 0

    def entry(name: str, key: str, at: int) -> Any:
        found = None
        for end, entries in tables.get(name, ()):
            if end > at:
                break
            found = entries.get(key) or found
        return found

    def inline(text: str, base: int, depth: int) -> str:
        """``base``: where ``text`` starts in the script (a table only serves what comes after it)."""
        nonlocal total
        out, i = [], 0
        for rm in _MEMBER.finditer(text):
            if rm.start() < i or rm.group(1) not in tables:
                continue
            ent = entry(rm.group(1), rm.group(2), base + rm.start())
            if not ent:
                continue
            if ent[0] == "str":
                out += [text[i:rm.start()], _js(ent[1])]
                i = rm.end()
                total += 1
                continue
            k = rm.end()
            while k < len(text) and text[k].isspace():
                k += 1
            if text[k:k + 1] != "(":
                continue
            close = _match(text, k)
            if close < 0:
                continue
            inner = text[k + 1:close]
            args = _split_top(inline(inner, base + k + 1, depth + 1) if depth < 60 else inner) if inner.strip() else []
            params, expr = ent[1], ent[2]
            if len(args) != len(params):
                continue
            sub = {p: (x if _SIMPLE.match(x) else f"({x})") for p, x in zip(params, args)}
            body = re.sub(r"(?<![\w$.])(" + "|".join(re.escape(p) for p in params) + r")(?![\w$])",
                          lambda pm, sub=sub: sub[pm.group(1)], expr) if params else expr
            out.append(text[i:rm.start()])
            lead = text[max(0, rm.start() - 200):rm.start()].rstrip() or ("(" if depth else "")
            after = text[close + 1:close + 200].lstrip()[:1]
            alone = ((lead[-1:] or ";") in "(,=[:;{}" and lead[-2:] not in ("==", "!=", ">=", "<=")
                     and after in ("", ")", ",", ";", "]", "}"))
            out.append(body if alone or re.match(r"^" + _ID + r"\s*\(", expr) else f"({body})")
            i = close + 1
            total += 1
        out.append(text[i:])
        return "".join(out)

    code = inline(code, 0, 0)
    return (_prune(code, names) if total else code), total


# the name starts at a word boundary and takes the whole word (possessive): a long run of word
# characters (a base64 / hex payload) otherwise costs a backtrack per position — minutes on a big file
_CFF = re.compile(
    r"(?<![\w$])([A-Za-z_$][\w$]*+)\s*=\s*\(?\s*(['\"])(\d+(?:\|\d+)+)\2\s*\)?\s*\.\s*split\s*\(\s*(['\"])\|\4\s*\)\s*(?:,|;\s*(?:var|let|const)\s)\s*("
    + _ID + r")\s*=\s*([^;,]+);\s*while\s*\(\s*(?:true|!!\s*\[\s*\]|1)\s*\)\s*\{\s*switch\s*\(\s*\1\s*\[\s*\5\s*\+\+\s*\]\s*\)\s*\{"
)
_CFF_END = re.compile(r"\s*break\s*;?\s*\}")
_CASE = re.compile(r"case\s*(['\"])(\d+)\1\s*:")


def _cases(body: str) -> dict[str, str] | None:
    """Top-level ``case'N':`` blocks of a switch body."""
    marks, i, depth, n = [], 0, 0, len(body)
    while i < n:
        c = body[i]
        if c in "'\"`":
            i = _skip_str(body, i)
            continue
        if c == "/":
            i = _slash(body, i)
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 0 and c == "c":
            m = _CASE.match(body, i)
            if m and (i == 0 or not (body[i - 1].isalnum() or body[i - 1] in "_$")):
                marks.append((i, m.end(), m.group(2)))
                i = m.end()
                continue
        i += 1
    if not marks:
        return None
    out = {}
    for k, (_, cend, key) in enumerate(marks):
        stop = marks[k + 1][0] if k + 1 < len(marks) else n
        stmt = body[cend:stop].strip()
        stmt = re.sub(r"\s*continue\s*;?\s*$", "", stmt)
        out[key] = stmt
    return out


def t_control_flow(code: str) -> tuple[str, int]:
    """Undo control-flow flattening: emit the switch cases in dispatch order."""
    if "split" not in code or "switch" not in code:
        return code, 0
    n = at = 0
    while n < 5000:
        m = _CFF.search(code, at)
        if not m:
            break
        at = m.end()                 # one that cannot be undone does not stop the rest
        sw_open = m.end() - 1
        sw_close = _match(code, sw_open)
        if sw_close < 0:
            continue
        after = _CFF_END.match(code, sw_close + 1)
        cases = _cases(code[sw_open + 1:sw_close])
        start = arith(m.group(6))
        order = m.group(3).split("|")
        if not after or not cases or start is None or any(k not in cases for k in order[int(start):]):
            continue
        stmts = [cases[k] for k in order[int(start):]]
        stmts = [s if s.endswith((";", "}")) else s + ";" for s in stmts if s]
        a = m.start()
        near = code[max(0, a - 200):a]
        kw = re.search(r"(?:var|let|const)\s+$", near)
        if kw:
            a -= len(near) - kw.start()
        elif near.rstrip().endswith(","):
            a -= len(near) - len(near.rstrip()) + 1
            stmts.insert(0, ";")
        code = code[:a] + "".join(stmts) + code[after.end():]
        at = a                       # there may be another one inside
        n += 1
    return code, n


_NOT_EXPR = re.compile(r"\s*(?:(?:async\s+)?function\b|class\b|\{)")
_EMPTY_OBJ = re.compile(r"(?<![\w$.])(" + _ID + r")\s*=\s*\{\s*\}\s*;")


def t_object_keys(code: str) -> tuple[str, int]:
    """``o={};o.a=1,o.b='x';`` -> ``o={'a':1,'b':'x'};`` (transformObjectKeys)."""
    if "={}" not in code.replace(" ", ""):
        return code, 0
    n = 0
    pos = 0
    while True:
        m = _EMPTY_OBJ.search(code, pos)
        if not m:
            break
        name, i = m.group(1), m.end()
        head = re.compile(r"\s*" + re.escape(name) + r"(?:\.(" + _ID + r")|\[\s*('[^'\\\n]*'|\"[^\"\\\n]*\")\s*\])\s*=(?!=)\s*")
        own = re.compile(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])")
        entries, ok = [], False
        while True:
            hm = head.match(code, i)
            if not hm:
                break
            j, depth = hm.end(), 0
            while j < len(code):
                c = code[j]
                if c in "'\"`":
                    j = _skip_str(code, j)
                    continue
                if c == "/":
                    j = _slash(code, j)
                    continue
                if c in "([{":
                    depth += 1
                elif c in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif c in ",;" and depth == 0:
                    break
                j += 1
            if j >= len(code) or code[j] not in ",;" or own.search(code, hm.end(), j):
                break
            entries.append((f"'{hm.group(1)}'" if hm.group(1) else hm.group(2), code[hm.end():j].strip()))
            i, ok = j + 1, True      # after a comma, what is left is still a statement
        if entries and ok:
            body = ",".join(f"{k}:{v}" for k, v in entries)
            rest = "!" if code[i - 1] == "," and _NOT_EXPR.match(code, i) else ""      # ",function(){…}()" on its own
            code = code[:m.start()] + f"{name}={{{body}}};" + rest + code[i:]
            n += 1
        pos = m.start() + 1
    return code, n


_FOLD = re.compile(r"(?<=[(\[,=:?&|<>])(\s*-?\s*(?:0[xX][0-9a-fA-F]+|\d+)(?:\s*[-+*]\s*-?\s*(?:0[xX][0-9a-fA-F]+|\d+))+)\s*(?=[)\],;:?&|<>=!])")
_HEX = re.compile(r"(?<![\w$.])0[xX]([0-9a-fA-F]+)\b")


def t_numbers(code: str) -> tuple[str, int]:
    """Fold ``-0x1d3f+0x12e3*-0x1`` style constants and write hex as decimal."""
    spans = _string_mask(code)
    n = 0

    def fold(m: re.Match) -> str:
        nonlocal n
        if _in_spans(m.start(), spans):
            return m.group(0)
        v = arith(m.group(1))
        if v is None or math.isnan(v) or int(v) != v or abs(v) > 2 ** 53:
            return m.group(0)
        n += 1
        return str(int(v))

    code = _FOLD.sub(fold, code)
    spans = _string_mask(code)

    def hexa(m: re.Match) -> str:
        nonlocal n
        if _in_spans(m.start(), spans):
            return m.group(0)
        n += 1
        return str(int(m.group(1), 16))

    return _HEX.sub(hexa, code), n


_OBF_ID = re.compile(r"\b_0x[0-9a-fA-F]{4,}\b")


_SCRIPT = threading.local()
_NOT_ARRAY = re.compile(r"!\s*\[\s*\]")


def look(code: str) -> None:
    """Once per script, before the cascade: obfuscator.io with short names (``a``, ``b``…) has no ``_0x``
    to recognise it by, but it writes booleans as ``!![]`` and that goes with the first rewrite."""
    _SCRIPT.short_names = len(code) <= _MAX_CODE and len(_NOT_ARRAY.findall(code)) >= 2


def _obf(code: str) -> bool:
    """Readability rewrites only on obfuscator.io-style code, so ordinary
    scripts are not reported as 'deobfuscated' for a cosmetic change."""
    return getattr(_SCRIPT, "short_names", False) or len(set(_OBF_ID.findall(code[:400_000]))) >= 5


def _gated(fn: Callable[[str], tuple[str, int]]) -> Callable[[str], tuple[str, int]]:
    def run(code: str) -> tuple[str, int]:
        return fn(code) if _obf(code) else (code, 0)
    run.__doc__ = fn.__doc__
    return run


def transforms() -> list[tuple[str, Callable[[str], tuple[str, int]]]]:
    return [
        ("obfuscator.io:string-array", t_string_array),
        ("obfuscator.io:booleans", _gated(t_booleans)),
        ("obfuscator.io:bracket-to-dot", _gated(t_bracket_to_dot)),
        ("obfuscator.io:object-keys", _gated(t_object_keys)),
        ("obfuscator.io:proxy-objects", _gated(t_proxy_objects)),
        ("obfuscator.io:control-flow", t_control_flow),
        ("obfuscator.io:numbers", _gated(t_numbers)),
    ]
