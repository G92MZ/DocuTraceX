"""AppleScript, evaluated statically: what a script builds and hands to ``do shell script`` / ``run script``.

macOS droppers and stealers carry their shell commands in AppleScript, often hidden: the command
glued from pieces (``"cu" & "rl"``), built from character codes (``ASCII character 104``,
``character id {104, 116, …}``), reversed (``reverse of characters of s as text``), split and joined
with ``AppleScript's text item delimiters``, or decoded by a handler of the script's own with a
``repeat`` loop. This evaluator follows ``set`` / ``copy``, ``&``, ``+ - * div mod``, ``as text``,
``quoted form of``, ``characters`` / ``text items`` / ``items … thru …``, handlers (``on f(x)`` …
``return``), ``repeat`` (``with i from … to``, ``with x in``, ``N times``), ``if`` / ``tell`` /
``try`` blocks (every branch), and reports:

* ``do shell script`` / ``do script`` (Terminal): the command, run through the shell evaluator
  (its downloads, pipes, ``base64 -d | sh``, ``osascript -e``…);
* ``run script``: the code is the next stage (an ``.applescript`` child), evaluated in turn.

Values that only exist on the victim's Mac (``the clipboard``, ``path to``, a dialog's answer, a
command's output) stay unknown, with what they depend on. Nothing runs.
"""

from __future__ import annotations

import re
import time
from typing import Any

from . import arith
from .sinks import Sinks
from .value import Value

MAX_STEPS = 200_000
MAX_SECONDS = 15.0
MAX_LOOP = 100_000
MAX_DEPTH = 8
MAX_STR = 16 * 1024 * 1024


class Unk(str):
    """An unknown value: a str (``<why>`` where it is unknown) so it flows through concatenations."""
    why: str = ""

    def __new__(cls, why: str, text: str | None = None) -> Unk:  # noqa: PYI034
        o = super().__new__(cls, text if text is not None else f"<{why}>")
        o.why = why
        return o


class Limit(Exception):
    pass


class _Ret(Exception):
    def __init__(self, v: Any) -> None:
        self.v = v


class _Exit(Exception):
    pass


# -- source → logical lines → tokens ---------------------------------------------------------------------

def _lines(code: str) -> list[tuple[int, str]]:
    """Logical lines (``¬`` continuations joined) without comments: ``(line number, text)``."""
    out: list[tuple[int, str]] = []
    cur: list[str] = []
    start = 1
    line = 1
    i, n = 0, len(code)
    in_str = False
    depth = 0                      # (* … *) nesting
    while i < n:
        c = code[i]
        if depth:
            if code.startswith("(*", i):
                depth += 1
                i += 2
                continue
            if code.startswith("*)", i):
                depth -= 1
                i += 2
                continue
            if c == "\n":
                line += 1
            i += 1
            continue
        if in_str:
            cur.append(c)
            if c == "\\" and i + 1 < n:
                cur.append(code[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            elif c == "\n":
                line += 1
            i += 1
            continue
        if c == '"':
            in_str = True
            cur.append(c)
        elif code.startswith("(*", i):
            depth = 1
            i += 2
            continue
        elif code.startswith("--", i) or (c == "#" and not "".join(cur).strip()):
            j = code.find("\n", i)
            i = n if j < 0 else j
            continue
        elif c in "¬\u00ac":
            j = i + 1
            while j < n and code[j] in " \t\r":
                j += 1
            if j < n and code[j] == "\n":
                line += 1
                cur.append(" ")
                i = j + 1
                continue
        elif c in "\r\n":
            text = "".join(cur).strip()
            if text:
                out.append((start, text))
            cur = []
            if c == "\n" or not code.startswith("\r\n", i):
                line += 1
            if code.startswith("\r\n", i):
                i += 1
            start = line
            i += 1
            continue
        else:
            cur.append(c)
        i += 1
    text = "".join(cur).strip()
    if text:
        out.append((start, text))
    return out


_TOK = re.compile(r'\s+|"(?:\\.|[^"\\])*"?|«[^»]*»|\|[^|]*\||\d+(?:\.\d+)?|[A-Za-z_][A-Za-z0-9_]*(?:\'s)?|'
                  r'≠|≤|≥|<=|>=|<>|[&(){},:=+\-*/^<>]|.', re.DOTALL)


def _tokens(text: str) -> list[str]:
    return [t for t in _TOK.findall(text) if t.strip()]


def _unquote(t: str) -> str:
    body = t[1:-1] if len(t) >= 2 and t.endswith('"') else t[1:]
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t", "r": "\r"}.get(m.group(1), m.group(1)), body)


def _low(t: str | None) -> str:
    return (t or "").lower()


# -- blocks -----------------------------------------------------------------------------------------------

_OPENERS = {"tell", "try", "considering", "ignoring", "using", "with"}


def _first_words(toks: list[str], k: int = 3) -> list[str]:
    return [_low(t) for t in toks[:k]]


def _parse_block(lines: list[tuple[int, list[str]]], i: int, top: bool = False) -> tuple[list[Any], int]:
    """Statements until an ``end …`` line: ``("stmt", line, toks)``, ``("repeat", line, header, body)``,
    ``("block", line, body)`` (if / tell / try: every branch, in order), ``("on", name, params, body)``."""
    body: list[Any] = []
    while i < len(lines):
        ln, toks = lines[i]
        w = _first_words(toks)
        if w and w[0] == "end" and not top:
            return body, i + 1
        if w and w[0] in ("else",) or w[:2] == ["on", "error"]:
            i += 1                                   # a branch separator: the next branch follows in the block
            continue
        if w and w[0] == "repeat":
            sub, i = _parse_block(lines, i + 1)
            body.append(("repeat", ln, toks[1:], sub))
            continue
        if w and w[0] == "if":
            low = [_low(t) for t in toks]
            if "then" in low and low.index("then") < len(toks) - 1:
                body.append(("stmt", ln, toks[low.index("then") + 1:]))      # if c then stmt
                i += 1
                continue
            sub, i = _parse_block(lines, i + 1)
            body.append(("block", ln, sub))
            continue
        if w and w[0] in ("on", "to") and len(toks) > 1 and re.match(r"[A-Za-z_|]", toks[1]) and w[:2] != ["to", "do"]:
            name = toks[1].strip("|").lower()
            params = [t.strip("|").lower() for t in toks[2:] if re.match(r"[A-Za-z_|]", t)]
            sub, i = _parse_block(lines, i + 1)
            body.append(("on", name, params, sub))
            continue
        if w and w[0] in _OPENERS:
            low = [_low(t) for t in toks]
            if w[0] == "tell" and "to" in low:
                body.append(("stmt", ln, toks[low.index("to") + 1:]))        # tell application "X" to …
                i += 1
                continue
            if (w[0] != "with" or (len(w) > 1 and w[1] in ("timeout", "transaction"))) and \
                    (w[0] != "using" or w[1:2] == ["terms"]):
                sub, i = _parse_block(lines, i + 1)
                body.append(("block", ln, sub))
                continue
        body.append(("stmt", ln, toks))
        i += 1
    return body, i


# -- the evaluator --------------------------------------------------------------------------------------

_CONST = {"return": "\r", "linefeed": "\n", "tab": "\t", "space": " ", "quote": '"', "true": True, "false": False,
          "missing": Unk("missing value"), "pi": 3.141592653589793}
_STOP = {"&", ")", "}", ",", "then", "thru", "through", "to", "of", "in", "from", "by", "with", "without",
         "+", "-", "*", "/", "div", "mod", "as", "=", "is", "≠", "<", ">", "and", "or", "contains"}


class Interp:
    def __init__(self, sinks: Sinks) -> None:
        self.sinks = sinks
        self.scopes: list[dict[str, tuple[Any, tuple[str, ...]]]] = [{}]
        self.handlers: dict[str, tuple[list[str], list[Any]]] = {}
        self.tid = ""                                # AppleScript's text item delimiters
        self.steps = 0
        self.t0 = time.monotonic()
        self.line = 0
        self.depth = 0
        self.ran: set[str] = set()
        self.errors: list[str] = []
        self.ops: list[str] = []                     # the operations behind the value being computed

    # -- running ---------------------------------------------------------------------------------------
    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or (self.steps % 512 == 0 and time.monotonic() - self.t0 > MAX_SECONDS):
            raise Limit()

    def run(self, code: str) -> None:
        lines = [(ln, _tokens(t)) for ln, t in _lines(code)]
        body, _ = _parse_block(lines, 0, top=True)
        self.collect(body)
        self.block(body)

    def collect(self, body: list[Any]) -> None:
        for node in body:
            if node[0] == "on":
                self.handlers[node[1]] = (node[2], node[3])

    def block(self, body: list[Any]) -> None:
        for node in body:
            self.tick()
            kind = node[0]
            if kind == "stmt":
                self.line = node[1]
                try:
                    self.stmt(node[2])
                except (_Ret, _Exit, Limit):
                    raise
                except Exception as exc:  # noqa: BLE001  (one statement: the rest goes on)
                    if len(self.errors) < 40:
                        self.errors.append(f"line {node[1]}: {type(exc).__name__}: {str(exc)[:120]}")
            elif kind == "block":
                self.collect(node[2])
                self.block(node[2])
            elif kind == "repeat":
                self.line = node[1]
                self.repeat(node[2], node[3])

    def repeat(self, header: list[str], body: list[Any]) -> None:
        low = [_low(t) for t in header]
        try:
            if low[:1] == ["with"] and len(header) > 2:
                var = header[1].strip("|").lower()
                if low[2] == "from":
                    p = _P(self, header[3:])
                    a = p.expr()
                    p.word("to")
                    b = p.expr()
                    step = p.expr() if p.word("by") else 1
                    if not all(isinstance(x, (int, float)) and not isinstance(x, bool) for x in (a, b, step)) or not step:
                        self.block(body)
                        return
                    k, n = a, 0
                    while (k <= b if step > 0 else k >= b) and n < MAX_LOOP:
                        self.set(var, int(k) if float(k).is_integer() else k, ())
                        self.block(body)
                        k += step
                        n += 1
                    return
                if low[2] == "in":
                    seq = _P(self, header[3:]).expr()
                    items = seq if isinstance(seq, list) else (list(seq) if isinstance(seq, str) and not isinstance(seq, Unk) else None)
                    if items is None:
                        self.block(body)
                        return
                    for x in items[:MAX_LOOP]:
                        self.set(var, x, ())
                        self.block(body)
                    return
            if len(low) >= 2 and low[-1] == "times":
                n = _P(self, header[:-1]).expr()
                count = n if isinstance(n, int) and not isinstance(n, bool) else 1
                for _ in range(max(0, min(count, MAX_LOOP))):
                    self.block(body)
                return
            self.block(body)                          # repeat / while / until: once
        except _Exit:
            return

    # -- variables ---------------------------------------------------------------------------------------
    def get(self, name: str) -> tuple[Any, tuple[str, ...]] | None:
        for sc in reversed(self.scopes):
            if name in sc:
                return sc[name]
        return None

    def set(self, name: str, v: Any, recipe: tuple[str, ...]) -> None:
        if isinstance(v, str) and len(v) > MAX_STR:
            raise Limit()
        scope = self.scopes[-1] if name in self.scopes[-1] or len(self.scopes) > 1 else self.scopes[0]
        scope[name] = (v, recipe)

    def recipe(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(self.ops))

    # -- statements -------------------------------------------------------------------------------------
    def stmt(self, toks: list[str]) -> None:
        low = [_low(t) for t in toks]
        self.ops = []
        if not toks:
            return
        if low[0] == "return":
            raise _Ret(_P(self, toks[1:]).expr() if len(toks) > 1 else "")
        if low[:2] == ["exit", "repeat"]:
            raise _Exit()
        if low[0] == "set" and "to" in low:
            k = low.index("to")
            if low[1:k] in (["applescript's", "text", "item", "delimiters"], ["text", "item", "delimiters", "of", "applescript"]):
                v = _P(self, toks[k + 1:]).expr()
                self.tid = v[0] if isinstance(v, list) and v else (v if isinstance(v, str) else "")
                return
            v = _P(self, toks[k + 1:]).expr()
            self.assign(toks[1:k], v)
            return
        if low[0] == "copy" and "to" in low:
            k = len(low) - 1 - low[::-1].index("to")
            v = _P(self, toks[1:k]).expr()
            self.assign(toks[k + 1:], v)
            return
        _P(self, toks).expr()

    def assign(self, target: list[str], v: Any) -> None:
        low = [_low(t) for t in target]
        if low[:1] == ["my"]:
            target, low = target[1:], low[1:]
        if low[:2] == ["end", "of"] and len(target) >= 3:
            name = target[2].strip("|").lower()
            cur = self.get(name)
            lst = cur[0] if cur and isinstance(cur[0], list) else []
            self.set(name, [*lst, v], tuple(dict.fromkeys((*(cur[1] if cur else ()), *self.recipe()))))
            return
        if target and target[0] == "{":
            names = [t.strip("|").lower() for t in target if re.match(r"[A-Za-z_|]", t)]
            vals = v if isinstance(v, list) else []
            for i, nm in enumerate(names):
                self.set(nm, vals[i] if i < len(vals) else Unk("an item not in the list"), self.recipe())
            return
        if len(target) == 1:
            name = target[0].strip("|").lower()
            self.set(name, v, self.recipe())
            if isinstance(v, str) and not isinstance(v, Unk) and self.ops and len(self.scopes) == 1 \
                    and len(self.sinks.steps) < 2000:
                self.sinks.step(self.line, f"set {name}", Value("str", v[:400], self.recipe()))

    # -- sinks --------------------------------------------------------------------------------------------
    def shell(self, cmd: Any, via: str, admin: bool) -> Any:
        from . import sh_eval
        what = via + (" with administrator privileges" if admin else "")
        if isinstance(cmd, Unk) and cmd == f"<{cmd.why}>":
            self.sinks.unresolved_(f"{via} (…)", cmd.why, f"the command {via} runs is computed from something "
                                   "not in the script", self.line)
            return Unk(f"the output of {via}")
        text = _text(cmd, self.tid)
        if isinstance(cmd, Unk):
            self.sinks.unresolved_(f"{via} {text[:200]}", cmd.why, "part of the command is computed from "
                                   "something not in the script (the rest was followed)", self.line)
        out = sh_eval.run_command(self.sinks, text, self.recipe() + (what,), self.line, via=what)
        if out is not None and not isinstance(cmd, Unk) and via == "do shell script":
            self.ops.append("output of do shell script")
            return out.decode("utf-8", "replace").rstrip("\n")     # what it prints, minus the final newline
        return Unk(f"the output of {via}")

    def run_script(self, code: Any) -> Any:
        if isinstance(code, Unk) and code == f"<{code.why}>":
            self.sinks.exec_(Value.unknown(code.why), "run script", self.line)
            return Unk("the result of run script")
        src = _text(code, self.tid)
        n = len(self.sinks.stages)
        self.sinks.exec_(Value("str", src, self.recipe()), "run script", self.line)
        if len(self.sinks.stages) > n:
            self.sinks.stages[-1].ext = ".applescript"
        if self.depth < MAX_DEPTH and src not in self.ran:
            self.ran.add(src)
            self.depth += 1
            self.sinks.depth = self.depth
            saved = (self.scopes, self.ops, self.line)
            self.scopes = [{}]
            try:
                self.run(src)
            except (_Ret, _Exit):
                pass
            finally:
                self.scopes, self.ops, self.line = saved
                self.depth -= 1
                self.sinks.depth = self.depth
        return Unk("the result of run script")

    def call(self, name: str, args: list[Any]) -> Any:
        params, body = self.handlers[name]
        if len(self.scopes) > 40:
            raise Limit()
        self.scopes.append({p: (args[i] if i < len(args) else Unk("an argument not passed"), ()) for i, p in enumerate(params)})
        saved_ops = self.ops
        try:
            self.block(body)
            return ""
        except _Ret as r:
            return r.v
        finally:
            self.scopes.pop()
            self.ops = saved_ops + [f"{name}()"]


def _text(v: Any, tid: str = "") -> str:
    """A value as AppleScript text (``as text``)."""
    if isinstance(v, list):
        return tid.join(_text(x, tid) for x in v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v)


def _unk_of(*vs: Any) -> Unk | None:
    return next((v for v in vs if isinstance(v, Unk)), None)


def _num(v: Any) -> int | float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str) and not isinstance(v, Unk):
        try:
            f = float(v.strip())
            return int(f) if f.is_integer() else f
        except ValueError:
            return None
    return None


class _P:
    """An expression parser that evaluates as it reads (AppleScript precedence: ``as`` > ``* / div mod``
    > ``+ -`` > ``&`` > comparisons)."""

    def __init__(self, it: Interp, toks: list[str]) -> None:
        self.it = it
        self.t = toks
        self.i = 0

    def peek(self, k: int = 0) -> str:
        return _low(self.t[self.i + k]) if self.i + k < len(self.t) else ""

    def word(self, *ws: str) -> bool:
        if all(self.peek(k) == w for k, w in enumerate(ws)):
            self.i += len(ws)
            return True
        return False

    def expr(self) -> Any:
        v = self.concat()
        # comparisons and logic: not decided statically
        while self.peek() in ("=", "is", "≠", "<", ">", "≤", "≥", "<=", ">=", "<>", "and", "or", "contains",
                              "equals", "starts", "ends", "begins", "does"):
            self.i += 1
            while self.peek() in ("not", "equal", "to", "with", "than", "greater", "less", "or", "contain", "in"):
                self.i += 1
            self.concat()
            v = Unk("a comparison decided at run time")
        return v

    def concat(self) -> Any:
        v = self.additive()
        while self.peek() == "&":
            self.i += 1
            w = self.additive()
            self.it.ops.append("&")
            v = self.join(v, w)
        return v

    def join(self, a: Any, b: Any) -> Any:
        if isinstance(a, list):
            return [*a, *(b if isinstance(b, list) else [b])]
        u = _unk_of(a, b)
        s = _text(a, self.it.tid) + _text(b, self.it.tid)
        if len(s) > MAX_STR:
            raise Limit()
        return Unk(u.why, s) if u else s

    def additive(self) -> Any:
        v = self.mult()
        while self.peek() in ("+", "-"):
            op = self.t[self.i]
            self.i += 1
            w = self.mult()
            a, b = _num(v), _num(w)
            v = (a + b if op == "+" else a - b) if a is not None and b is not None else Unk("arithmetic on a value not known")
        return v

    def mult(self) -> Any:
        v = self.coerce()
        while self.peek() in ("*", "/", "div", "mod", "^"):
            op = self.peek()
            self.i += 1
            w = self.coerce()
            a, b = _num(v), _num(w)
            if a is None or b is None or (op in ("/", "div", "mod") and not b):
                v = Unk("arithmetic on a value not known")
            else:
                try:
                    v = {"*": lambda: arith.times(a, b), "/": lambda: a / b, "div": lambda: int(a // b), "mod": lambda: a % b,
                         "^": lambda: arith.power(a, b) if abs(b) < 64 else 0}[op]()
                except (OverflowError, ZeroDivisionError):
                    v = Unk("a number out of range")
        return v

    def coerce(self) -> Any:
        v = self.unary()
        while self.peek() == "as":
            self.i += 1
            kind = self.peek()
            while self.peek() and self.peek() not in _STOP - {"as"}:
                self.i += 1
            if kind in ("text", "string", "unicode", "«class"):
                v = v if isinstance(v, Unk) else _text(v, self.it.tid)
                self.it.ops.append("as text")
            elif kind in ("integer", "number", "real"):
                n = _num(v)
                v = n if n is not None else Unk("a number not known")
            elif kind == "list" and not isinstance(v, list):
                v = [v]
        return v

    def unary(self) -> Any:
        if self.peek() == "-":
            self.i += 1
            n = _num(self.unary())
            return -n if n is not None else Unk("a number not known")
        if self.word("not"):
            self.unary()
            return Unk("a condition decided at run time")
        return self.prefix()

    # -- prefix forms: "quoted form of x", "character id 104", "items 2 thru 4 of x"… -----------------
    def prefix(self) -> Any:
        it = self.it
        it.tick()
        if self.word("my"):
            pass
        if self.word("quoted", "form", "of"):
            v = self.unary()
            it.ops.append("quoted form")
            return v if isinstance(v, Unk) else "'" + _text(v, it.tid).replace("'", "'\\''") + "'"
        if self.word("ascii", "character") or self.word("character", "id"):
            v = self.unary()
            it.ops.append("character id")
            codes = v if isinstance(v, list) else [v]
            out = []
            for c in codes:
                n = _num(c)
                if n is None or not 0 <= int(n) < 0x110000:
                    return Unk("a character code not known")
                out.append(chr(int(n)))
            return "".join(out)
        if self.word("ascii", "number") or self.word("id", "of"):
            v = self.unary()
            if isinstance(v, Unk) or not isinstance(v, str) or not v:
                return Unk("a character not known")
            return ord(v[0]) if len(v) == 1 else [ord(c) for c in v]
        if self.word("reverse", "of"):
            v = self.unary()
            it.ops.append("reverse")
            if isinstance(v, list):
                return v[::-1]
            return v if isinstance(v, Unk) else _text(v)[::-1]
        for words, how in ((("characters", "of"), "chars"), (("every", "character", "of"), "chars"),
                           (("text", "items", "of"), "items"), (("every", "text", "item", "of"), "items"),
                           (("words", "of"), "words"), (("paragraphs", "of"), "paras"),
                           (("every", "paragraph", "of"), "paras"), (("items", "of"), "list")):
            if self.word(*words):
                v = self.unary()
                if isinstance(v, Unk):
                    return v
                if isinstance(v, list):
                    return v
                s = _text(v, it.tid)
                it.ops.append({"chars": "characters", "items": "text items", "words": "words",
                               "paras": "paragraphs", "list": "items"}[how])
                if how == "chars":
                    return list(s)
                if how == "items":
                    return s.split(it.tid) if it.tid else [s]
                if how == "words":
                    return re.findall(r"\w+", s)
                return s.splitlines() or [""]
        if self.word("length", "of") or self.word("count", "of") or self.word("number", "of", "items", "in") \
                or self.word("count"):
            v = self.unary()
            return Unk("a length not known") if isinstance(v, Unk) else len(v) if isinstance(v, (list, str)) else 1
        if self.word("offset", "of"):
            a = self.unary()
            self.word("in")
            b = self.unary()
            if _unk_of(a, b) or not isinstance(a, str) or not isinstance(b, str):
                return Unk("an offset not known")
            return b.find(a) + 1
        # do shell script / do script / run script
        if self.word("do", "shell", "script") or self.word("do", "script"):
            via = "do shell script" if self.t[self.i - 2].lower() == "shell" else "do script"
            v = self.concat()
            admin = False
            while self.peek() in ("with", "without", "user", "password", "altering", "in", "given"):
                if self.word("with", "administrator", "privileges"):
                    admin = True
                    continue
                self.i += 1
                if self.peek() not in ("administrator", "privileges", "line", "endings", "name", "with", "without"):
                    self.concat()
            return it.shell(v, via, admin)
        if self.word("run", "script"):
            v = self.concat()
            while self.peek() in ("with", "in"):
                self.i += 1
                self.concat()
            return it.run_script(v)
        # element access: character 3 of x, item -1 of x, text 2 thru 5 of x, items 1 thru 3 of x…
        el = self.peek()
        if el in ("character", "characters", "item", "items", "text", "word", "words", "paragraph",
                  "paragraphs") and self.peek(1) not in ("of", "id", "", "returned") or \
                (el in ("first", "last") and self.peek(1) in ("character", "item", "word", "paragraph", "text")):
            return self.element()
        return self.postfix(self.primary())

    def element(self) -> Any:
        it = self.it
        pos = self.peek()
        a: Any = None
        b: Any = None
        if pos in ("first", "last", "middle"):
            self.i += 1
            kind = self.peek()
            self.i += 1
            if kind == "text":
                self.word("item")
            a = {"first": 1, "last": -1, "middle": 0}[pos]
        else:
            kind = pos
            self.i += 1
            if kind == "text" and self.word("item"):
                kind = "textitem"
            a = self.coerce_simple()
            if self.word("thru") or self.word("through"):
                b = self.coerce_simple()
        if not self.word("of") and not self.word("in"):
            return Unk("an element of something not known")
        v = self.unary()
        if isinstance(v, Unk):
            return Unk(v.why)
        it.ops.append(f"{kind} {a}" + (f" thru {b}" if b is not None else ""))
        if kind.startswith("textitem"):
            seq: Any = _text(v, it.tid).split(it.tid) if it.tid else [_text(v, it.tid)]
        elif kind.startswith("word"):
            seq = re.findall(r"\w+", _text(v, it.tid))
        elif kind.startswith("paragraph"):
            seq = _text(v, it.tid).splitlines()
        elif kind.startswith("item") and isinstance(v, list):
            seq = v
        else:
            seq = v if isinstance(v, list) else _text(v, it.tid)
        n = len(seq)
        ia, ib = _num(a), _num(b) if b is not None else None
        if ia is None or (b is not None and ib is None) or not n:
            return Unk("an index not known")
        if a == 0:
            ia = (n + 1) // 2

        def idx(k: int) -> int:
            return k - 1 if k > 0 else n + k
        if b is None:
            k = idx(int(ia))
            return seq[k] if 0 <= k < n else Unk("an index out of range")
        lo, hi = sorted((idx(int(ia)), idx(int(ib))))
        part = seq[max(0, lo):hi + 1]
        if kind == "text" or (kind.startswith("character") and not isinstance(seq, list)):
            return part if isinstance(part, str) else "".join(part)
        return list(part) if not isinstance(part, list) else part

    def coerce_simple(self) -> Any:
        """An index: a number, a variable or a parenthesised expression (stops before 'thru' / 'of')."""
        if self.peek() == "(":
            return self.primary()
        if self.peek() == "-":
            self.i += 1
            n = _num(self.primary())
            return -n if n is not None else None
        return self.primary()

    def postfix(self, v: Any) -> Any:
        return v

    def args(self) -> list[Any]:
        out: list[Any] = []
        if self.peek() == ")":
            self.i += 1
            return out
        while self.i < len(self.t):
            out.append(self.expr())
            if self.peek() == ",":
                self.i += 1
                continue
            self.word(")")
            break
        return out

    def primary(self) -> Any:
        it = self.it
        if self.i >= len(self.t):
            return ""
        t = self.t[self.i]
        lt = t.lower()
        self.i += 1
        if t.startswith('"'):
            return _unquote(t)
        if t[0].isdigit():
            return float(t) if "." in t else int(t)
        if t == "(":
            v = self.expr()
            self.word(")")
            return v
        if t == "{":
            items: list[Any] = []
            if self.peek() == "}":
                self.i += 1
                return items
            while self.i < len(self.t):
                if re.match(r"[A-Za-z_|]", self.t[self.i]) and self.peek(1) == ":":   # a record: {name: value}
                    self.i += 2
                items.append(self.expr())
                if self.peek() == ",":
                    self.i += 1
                    continue
                self.word("}")
                break
            return items
        if t.startswith("«"):
            return Unk(f"raw AppleScript data {t[:40]}")
        name = t.strip("|").lower()
        if self.peek() == "(" and name in it.handlers:
            self.i += 1
            return it.call(name, self.args())
        if name in it.handlers and self.peek() == "of" and self.peek(1) == "me":
            self.i += 2
            return it.call(name, [])
        got = it.get(name)
        if got is not None:
            it.ops.extend(got[1])
            return got[0]
        if lt in _CONST:
            if lt == "missing":
                self.word("value")
            return _CONST[lt]
        if lt == "the" and self.peek() == "clipboard":
            self.i += 1
            return Unk("the clipboard")
        if lt in ("posix",) and self.peek() in ("path", "file"):
            self.i += 1
            self.word("of")
            return self.unary()
        if lt == "path" and self.peek() == "to":
            self.i += 1
            what = []
            while self.peek() and self.peek() not in _STOP - {"to"}:
                what.append(self.t[self.i])
                self.i += 1
            return Unk("path to " + " ".join(what)[:60])
        if lt in ("display", "choose") or (lt == "text" and self.peek() == "returned"):
            # a dialog: what the user types is only known on the Mac
            self.skip()
            return Unk("what the user types in a dialog")
        if lt == "current" and self.peek() == "date":
            self.i += 1
            return Unk("the current date")
        # an application command or a variable not set in the script
        self.skip()
        return Unk(f"{name} (not set in the script)")

    def skip(self) -> None:
        depth = 0
        while self.i < len(self.t):
            p = self.t[self.i]
            if p in "({":
                depth += 1
            elif p in ")}":
                if not depth:
                    return
                depth -= 1
            elif not depth and p in ("&", ","):
                return
            self.i += 1


def resolve(code: str, location: str = "applescript") -> Sinks:
    s = Sinks("applescript")
    it = Interp(s)
    try:
        it.run(code.lstrip("\ufeff"))
    except (Limit, _Ret, _Exit):
        pass
    except RecursionError:
        it.errors.append("recursion")
    s.errors = it.errors  # type: ignore[attr-defined]
    s.stats = {"steps": it.steps, "seconds": round(time.monotonic() - it.t0, 2)}  # type: ignore[attr-defined]
    return s
