"""Simplify mixed boolean-arithmetic (MBA) and constant-valued (opaque) expressions in pseudocode.

Obfuscators such as binprotect, OLLVM's substitution pass or Tigress replace ``x + y`` with an equivalent
mix of arithmetic and bitwise operations — ``(x ^ y) + (x & y) * 2``, ``(x & ~y) - (~x & y)`` (= ``x - y``),
``(x | c) - (x & c)`` (= ``x ^ c``) — and plant opaque predicates such as ``(x * (x + 1)) & 1`` (always 0).
The decompiler reproduces them faithfully. This pass finds each such sub-expression in the C text,
treats everything that is not ``+ - * & | ^ ~`` (variables, calls, array elements, casts to 64 bits) as an
opaque *atom*, and looks for the shortest expression with the same value: an atom, a constant, or one
operation on up to two atoms and a constant. A candidate is taken only when it equals the original on 96
random 64-bit inputs plus the corner values (0, 1, all ones, sign bit): for arithmetic modulo 2**64 on so few
variables, a false match is vanishingly unlikely. Width-changing casts, comparisons, divisions and shifts
by a variable are left alone, so a rewrite never changes what the code computes.

Pure text and integer arithmetic: nothing is executed. Applied to the decompiler's output (``kuna.tidy``).
"""

from __future__ import annotations

import random
import re
from typing import Any

M = (1 << 64) - 1
SAMPLES = 96
MAX_ATOMS = 3
MAX_EXPR = 2000            # characters: larger expressions are left as they are
_TYPES64 = ("long long", "unsigned long long", "long", "unsigned long", "__int64", "unsigned __int64",
            "ulonglong", "longlong", "undefined8", "ulong")

_TOKEN = re.compile(r"\s*(0x[0-9a-fA-F]+|\d+|[A-Za-z_][A-Za-z0-9_]*|->|<<|>>|[-+*&|^~()\[\].,?:<>=!/%])")


def _tokens(s: str) -> list[str] | None:
    out, i = [], 0
    while i < len(s):
        m = _TOKEN.match(s, i)
        if not m:
            if s[i:].strip() == "":
                break
            return None
        out.append(m.group(1))
        i = m.end()
    return out


class _Unsupported(Exception):
    pass


class _P:
    """Pratt parser of the MBA subset. Atoms: identifiers with postfix [] / -> / . / calls, numbers."""

    BIN = {"|": 1, "^": 2, "&": 3, "+": 5, "-": 5, "*": 6}

    def __init__(self, toks: list[str]):
        self.t, self.i, self.cast = toks, 0, ""

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        tok = self.t[self.i]
        self.i += 1
        return tok

    def expr(self, rbp: int = 0) -> Any:
        left = self.prefix()
        while True:
            op = self.peek()
            if op not in self.BIN or self.BIN[op] <= rbp:
                return left
            self.take()
            left = (op, left, self.expr(self.BIN[op]))

    def _cast(self) -> bool:
        """At '(': a cast to a 64-bit integer type (taken as identity), or something else."""
        j, words = self.i + 1, []
        while j < len(self.t) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", self.t[j]):
            words.append(self.t[j])
            j += 1
        if j < len(self.t) and self.t[j] == ")" and words:
            if " ".join(words) in _TYPES64:
                self.i = j + 1
                self.cast = "(" + " ".join(words) + ")"
                return True
            raise _Unsupported("narrowing / other cast")
        return False

    def prefix(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise _Unsupported("end")
        if tok == "(":
            if self._cast():
                cast, e = self.cast, self.prefix()
                if e[0] == "atom" and e[1][:1] in "&*":      # a pointer made a number: the cast stays
                    return ("atom", cast + e[1])
                return e
            self.take()
            e = self.expr()
            if self.peek() != ")":
                raise _Unsupported("paren")
            self.take()
            return self.postfix(e)
        if tok in ("~", "-"):
            self.take()
            return ("~" if tok == "~" else "neg", self.prefix())
        if tok in ("&", "*"):                        # address-of / dereference: part of an atom
            self.take()
            return ("atom", tok + _src(self.prefix_atom()))
        if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", tok):
            self.take()
            return ("num", int(tok, 0) & M)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok):
            return self.postfix(("atom", self.take()))
        raise _Unsupported(tok)

    def prefix_atom(self) -> Any:
        e = self.prefix()
        return e

    def postfix(self, e: Any) -> Any:
        while self.peek() in ("[", "->", ".", "("):
            tok = self.take()
            if tok in ("->", "."):
                e = ("atom", _src(e) + tok + self.take())
            else:
                close = "]" if tok == "[" else ")"
                depth, start = 1, self.i
                while self.i < len(self.t) and depth:
                    depth += {tok: 1, close: -1}.get(self.t[self.i], 0)
                    self.i += 1
                if depth:
                    raise _Unsupported("unbalanced")
                e = ("atom", _src(e) + tok + _join(self.t[start:self.i - 1]) + close)
        return e


def _join(toks: list[str]) -> str:
    out = ""
    for t in toks:
        out += (t if out == "" or t in ")],.[(" or out[-1] in "([~" or t == "->" or out.endswith("->")
                else " " + t)
    return out


def _src(e: Any) -> str:
    k = e[0]
    if k == "atom":
        return e[1]
    if k == "num":
        return _num(e[1])
    if k == "~":
        return "~" + _wrap(e[1])
    if k == "neg":
        return "-" + _wrap(e[1])
    return f"{_wrap(e[1])} {k} {_wrap(e[2])}"


def _wrap(e: Any) -> str:
    return _src(e) if e[0] in ("atom", "num", "~", "neg") else f"({_src(e)})"


def _num(v: int) -> str:
    v &= M
    if v >= 1 << 63 and (M + 1 - v) < 1 << 32:
        return f"-0x{M + 1 - v:x}" if M + 1 - v > 9 else f"-{M + 1 - v}"
    return f"0x{v:x}" if v > 9 else str(v)


def _atoms(e: Any, out: list[str]) -> list[str]:
    if e[0] == "atom":
        if e[1] not in out:
            out.append(e[1])
    elif e[0] != "num":
        for x in e[1:]:
            _atoms(x, out)
    return out


def _ops(e: Any) -> set[str]:
    if e[0] in ("atom", "num"):
        return set()
    return {e[0]}.union(*(_ops(x) for x in e[1:]))


def _eval(e: Any, env: dict[str, int]) -> int:
    k = e[0]
    if k == "atom":
        return env[e[1]]
    if k == "num":
        return e[1]
    if k == "~":
        return ~_eval(e[1], env) & M
    if k == "neg":
        return -_eval(e[1], env) & M
    a, b = _eval(e[1], env), _eval(e[2], env)
    return {"+": a + b, "-": a - b, "*": a * b, "&": a & b, "|": a | b, "^": a ^ b}[k] & M


def _size(e: Any) -> int:
    return 1 if e[0] in ("atom", "num") else 1 + sum(_size(x) for x in e[1:])


def _candidates(atoms: list[str], c: int) -> list[Any]:
    A = [("atom", a) for a in atoms]
    out: list[Any] = [("num", c)] + A
    for a in A:
        out += [("~", a), ("neg", a)]
        for op in "+-&|^*":
            out.append((op, a, ("num", c)))
    for i, a in enumerate(A):
        for b in A[i + 1:]:
            for op in "+&|^*":
                out.append((op, a, b))
            out += [("-", a, b), ("-", b, a)]
            out += [("+", ("+", a, b), ("num", c)), ("+", ("-", a, b), ("num", c)), ("+", ("-", b, a), ("num", c))]
    return out


def simplify_tree(e: Any, rng: random.Random) -> Any | None:
    """The shortest equivalent of ``e`` among the candidates, or None (nothing shorter, or not sure)."""
    atoms = _atoms(e, [])
    if len(atoms) > MAX_ATOMS:
        return None
    corners = [0, 1, M, 1 << 63, (1 << 63) - 1]
    envs = [dict(zip(atoms, vals)) for vals in
            ([c] * len(atoms) for c in corners)]
    envs += [{a: rng.getrandbits(64) for a in atoms} for _ in range(SAMPLES)]
    envs += [{a: rng.choice(corners) for a in atoms} for _ in range(16)]
    want = [_eval(e, env) for env in envs]
    zero = {a: 0 for a in atoms}
    best, size = None, _size(e)
    for cand in _candidates(atoms, 0):
        # the constant of an affine candidate is what it must be at all-zero atoms
        if any(x[0] == "num" for x in (cand[1:] if cand[0] not in ("atom", "num") else ())) or cand[0] == "num":
            cand = _fit_const(cand, e, zero)
            if cand is None:
                continue
        s = _size(cand)
        if s >= size or (best is not None and s >= _size(best)):
            continue
        if all(_eval(cand, env) == w for env, w in zip(envs, want)):
            best = cand
    return best


def _fit_const(cand: Any, e: Any, zero: dict[str, int]) -> Any | None:
    """Put in ``cand`` the constant that makes it equal ``e`` with every atom 0 (None if no constant does)."""
    target = _eval(e, zero)
    if cand[0] == "num":
        return ("num", target)
    if cand[0] == "+" and cand[2][0] == "num":
        base = _eval(cand[1], zero)
        return ("+", cand[1], ("num", (target - base) & M))
    if cand[0] == "-" and cand[2][0] == "num":
        base = _eval(cand[1], zero)
        return ("-", cand[1], ("num", (base - target) & M))
    if cand[0] == "^" and cand[2][0] == "num":
        return ("^", cand[1], ("num", (target ^ _eval(cand[1], zero)) & M))
    if cand[0] in ("&", "|", "*") and cand[2][0] == "num":
        # x & c / x | c / x * c: the constant shows where every atom is all ones
        ones = {k: M for k in zero}
        t1 = _eval(e, ones)
        if cand[0] == "&":
            return ("&", cand[1], ("num", t1 & M))
        if cand[0] == "|":
            return ("|", cand[1], ("num", target))
        return ("*", cand[1], ("num", (-t1) & M))       # x = all ones = -1: e = -c
    return None


# ------------------------------------------------------------------ on C text
_MBA_HINT = re.compile(r"[&|^~]")


def _worth(s: str) -> bool:
    """An MBA-looking expression: bitwise and arithmetic operators mixed, or an obvious opaque shape."""
    bitwise = len(re.findall(r"(?<![&|])[&|^~](?![&|=])", s))
    arith = len(re.findall(r"(?<![-+])[-+*](?![-+=>])", s))
    return bitwise >= 1 and arith >= 1 or bitwise >= 2


def simplify_expr(text: str, rng: random.Random | None = None) -> str | None:
    """``text`` (one C expression) simplified, or None."""
    if len(text) > MAX_EXPR or not _worth(text):
        return None
    toks = _tokens(text)
    if not toks:
        return None
    try:
        p = _P(toks)
        e = p.expr()
        if p.i != len(toks):
            return None
    except (_Unsupported, IndexError, KeyError):
        return None
    if not (_ops(e) & {"&", "|", "^", "~"}):
        return None
    best = simplify_tree(e, rng or random.Random(0x5EED))
    return _src(best) if best is not None else None


_LITERAL = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_RETURN = re.compile(r"^(\s*)return (.+);(\s*//.*)?$")
_ASSIGN = re.compile(r"^(\s*)([^;=]*?[^=!<>+\-*/%&|^])= (?!=)(.+);(\s*//.*)?$")


def _balanced_parens(s: str) -> list[tuple[int, int]]:
    """Spans (start, end) of every top-most-first parenthesised group in ``s``, outermost first."""
    out, stack = [], []
    for i, ch in enumerate(s):
        if ch == "(":
            stack.append(i)
        elif ch == ")" and stack:
            out.append((stack.pop(), i + 1))
    return sorted(out, key=lambda x: (x[0], -x[1]))


def simplify_line(line: str, rng: random.Random) -> tuple[str, int]:
    """One line of pseudocode with its MBA expressions simplified, and how many were."""
    if "//" in line and line.strip().startswith("//"):
        return line, 0
    n = 0
    m = _ASSIGN.match(line)
    if m:
        new = simplify_expr(m.group(3), rng)
        if new is not None and new != m.group(3):
            return f"{m.group(1)}{m.group(2)}= {new};{m.group(4) or ''}", 1
    m = _RETURN.match(line)
    if m:
        new = simplify_expr(m.group(2), rng)
        if new is not None and new != m.group(2):
            return f"{m.group(1)}return {new};{m.group(3) or ''}", 1
    # inner groups — (… MBA …) and each argument of a call — anywhere in the line, the largest first; never
    # inside a string literal
    lits = [m.span() for m in _LITERAL.finditer(line)]
    spans: list[tuple[int, int]] = []
    for a, b in _balanced_parens(line):
        spans.append((a + 1, b - 1))
        depth, start = 0, a + 1
        for i in range(a + 1, b - 1):
            ch = line[i]
            if ch in "([":
                depth += 1
            elif ch in ")]":
                depth -= 1
            elif ch == "," and depth == 0:
                spans.append((start, i))
                start = i + 1
        if start > a + 1:
            spans.append((start, b - 1))
    spans = sorted(set(spans), key=lambda x: (x[0] - x[1], x[0]))      # longest first
    taken: list[tuple[int, int]] = []
    repl: list[tuple[int, int, str]] = []
    for a, b in spans:
        if any(x < b and a < y for x, y in lits) or any(x < b and a < y for x, y in taken):
            continue
        inner = line[a:b]
        lead = len(inner) - len(inner.lstrip())
        new = simplify_expr(inner.strip(), rng)
        if new is not None and new != inner.strip():
            repl.append((a + lead, a + lead + len(inner.strip()), new))
            taken.append((a, b))
    for a, b, new in sorted(repl, reverse=True):
        line = line[:a] + new + line[b:]
    return line, len(repl)


def simplify_code(code: str) -> tuple[str, int]:
    """The decompiler's output with MBA / opaque expressions simplified, and how many."""
    if not _MBA_HINT.search(code):
        return code, 0
    rng = random.Random(0x5EED)
    total = 0
    lines = code.split("\n")
    for k, line in enumerate(lines):
        if len(line) > 4 * MAX_EXPR or not _worth(line):
            continue
        new, n = simplify_line(line, rng)
        if n:
            lines[k], total = new, total + n
    return "\n".join(lines), total
