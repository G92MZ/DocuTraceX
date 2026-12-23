"""Bounded arithmetic for the script evaluators.

The scripts evaluated are untrusted: a number they build must never cost more than the
analysis itself. Integers stay under :data:`MAX_BITS` (far over what any script language
keeps: 32 / 64 bits, or 1024 of a double); past it :class:`TooBig` is raised, an
``OverflowError``, before anything is computed. :func:`evaluate` reads an expression with
Python's grammar and computes only literals, names given by the caller and operators — no
calls, no attributes — instead of ``eval``.
"""

from __future__ import annotations

import ast
import operator
from typing import Any

MAX_BITS = 8192
MAX_TEXT = 1 << 20         # characters of a repeated / joined string
MAX_SOURCE = 20_000        # characters of an expression
MAX_NODES = 5_000


class TooBig(OverflowError):
    """The result would be larger than any script language keeps."""


def _ints(a: Any, b: Any) -> bool:
    return isinstance(a, int) and isinstance(b, int)


def check(n: Any) -> Any:
    if isinstance(n, int) and n.bit_length() > MAX_BITS:
        raise TooBig("number too large")
    return n


def power(a: Any, b: Any) -> Any:
    if _ints(a, b) and b > 0 and abs(a) > 1 and abs(a).bit_length() * b > MAX_BITS + b:
        raise TooBig("power too large")
    return a ** b


def times(a: Any, b: Any) -> Any:
    if _ints(a, b):
        if a.bit_length() + b.bit_length() > MAX_BITS + 1:
            raise TooBig("product too large")
    elif isinstance(a, (str, bytes, list, tuple)) and isinstance(b, int) and len(a) * b > MAX_TEXT \
            or isinstance(b, (str, bytes, list, tuple)) and isinstance(a, int) and len(b) * a > MAX_TEXT:
        raise TooBig("repetition too large")
    return a * b


def plus(a: Any, b: Any) -> Any:
    if isinstance(a, str) and isinstance(b, str) and len(a) + len(b) > MAX_TEXT:
        raise TooBig("text too large")
    return check(a + b)


def shift_left(a: int, b: int) -> int:
    if a and b > 0 and a.bit_length() + b > MAX_BITS:
        raise TooBig("shift too large")
    return a << b


def _mod(a: Any, b: Any) -> Any:
    if isinstance(a, (str, bytes)):         # "%99999999d" % 1: text formatting, not arithmetic
        raise ValueError("not a number")
    return a % b


_BIN = {ast.Add: plus, ast.Sub: operator.sub, ast.Mult: times, ast.Div: operator.truediv,
        ast.FloorDiv: operator.floordiv, ast.Mod: _mod, ast.Pow: power, ast.LShift: shift_left,
        ast.RShift: operator.rshift, ast.BitOr: operator.or_, ast.BitXor: operator.xor, ast.BitAnd: operator.and_}
_UNARY = {ast.UAdd: operator.pos, ast.USub: operator.neg, ast.Invert: operator.invert, ast.Not: operator.not_}
_CMP = {ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
        ast.Gt: operator.gt, ast.GtE: operator.ge, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b}


def evaluate(expr: str, names: dict[str, Any] | None = None) -> Any:
    """The value of an arithmetic / logic expression. ``ValueError`` when it holds anything
    else, :class:`TooBig` when a value gets out of bounds."""
    if len(expr) > MAX_SOURCE:
        raise ValueError("expression too long")
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except (SyntaxError, MemoryError, RecursionError) as exc:
        raise ValueError("not an expression") from exc
    if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
        raise ValueError("expression too long")

    def ev(n: ast.AST) -> Any:
        if isinstance(n, ast.Constant) and isinstance(n.value, (bool, int, float, str)):
            return check(n.value)
        if isinstance(n, ast.Name) and names and n.id in names:
            return names[n.id]
        if isinstance(n, ast.BinOp) and type(n.op) in _BIN:
            return check(_BIN[type(n.op)](ev(n.left), ev(n.right)))
        if isinstance(n, ast.UnaryOp):
            return _UNARY[type(n.op)](ev(n.operand))
        if isinstance(n, ast.BoolOp):
            stop_on = isinstance(n.op, ast.Or)
            v: Any = None
            for x in n.values:
                v = ev(x)
                if bool(v) is stop_on:
                    break
            return v
        if isinstance(n, ast.Compare):
            left = ev(n.left)
            for op, x in zip(n.ops, n.comparators):
                right = ev(x)
                if type(op) not in _CMP or not _CMP[type(op)](left, right):
                    return False
                left = right
            return True
        raise ValueError(f"not arithmetic: {type(n).__name__}")

    try:
        return ev(tree.body)
    except RecursionError as exc:
        raise ValueError("expression too deep") from exc
