"""Excel 4.0 (XLM) macros evaluated by DocuTraceX itself (first step to replace
XLMMacroDeobfuscator).

:mod:`xlm_read` turns XLSM / XLS (BIFF8) / XLSB macro sheets into cells with a
formula AST; this module runs them the way Excel would, without Excel and
without touching the system:

- execution starts at every ``Auto_Open`` / ``Auto_Activate`` / ``Auto_Close``
  name (any suffix, hidden or built-in) — or at the first formula of each
  macro sheet when there is none — and walks down the column, following
  GOTO / RUN / user-defined calls / RETURN / HALT, block IF / ELSE.IF / ELSE /
  END.IF, WHILE / FOR / NEXT;
- FORMULA / FORMULA.FILL / FORMULA.ARRAY / SET.VALUE / SET.NAME /
  DEFINE.NAME / EVALUATE rewrite the sheet as the macro runs (the usual
  CHAR()-built second stage is executed when the macro reaches it);
- the text, maths, logic and reference functions are evaluated; the
  environment probes (GET.WORKSPACE, GET.WINDOW, GET.DOCUMENT, GET.CELL...)
  answer like an ordinary 64-bit Windows 10 desktop and are recorded;
- the actions are recorded, never performed: CALL / REGISTER (DLL, function,
  arguments — URLDownloadToFileA, ShellExecuteA, VirtualAlloc...), EXEC,
  FOPEN / FWRITE / FWRITELN / FCLOSE (file contents kept), FILE.DELETE,
  ALERT, CLOSE / QUIT.

Each executed cell is listed with its formula deobfuscated: every
sub-expression whose value is known is shown as that value.
"""

from __future__ import annotations

import bisect
import datetime as _dt
import math
import re
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import xlm_read as xr
from .xlm_read import Err, addr, lit, parse_text, render

MAX_STEPS = 20_000
MAX_DEPTH = 40
MAX_SECONDS = 20.0
MAX_TRACE = 5000

_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>()]+|\\\\[\w.-]+\\[^\s\"'<>]+")

_PURE = {
    "CHAR", "CODE", "MID", "LEFT", "RIGHT", "LEN", "CONCATENATE", "UPPER", "LOWER", "PROPER", "TRIM", "CLEAN",
    "SUBSTITUTE", "REPT", "FIND", "SEARCH", "VALUE", "TEXT", "T", "N", "EXACT", "INT", "ABS", "MOD", "ROUND",
    "ROUNDUP", "ROUNDDOWN", "TRUNC", "SQRT", "SUM", "PRODUCT", "MIN", "MAX", "AVERAGE", "COUNT", "COUNTA",
    "AND", "OR", "NOT", "XOR", "TRUE", "FALSE", "ISNUMBER", "ISTEXT", "ISERROR", "ISERR", "ISNA", "ISBLANK",
    "ISLOGICAL", "ISREF", "IFERROR", "IF", "CHOOSE", "INDEX", "ROW", "COLUMN", "BITXOR", "BITAND", "BITOR",
    "BITLSHIFT", "BITRSHIFT", "DEC2HEX", "HEX2DEC", "DEC2BIN", "BIN2DEC", "UNICHAR", "UNICODE", "NA", "PI",
    "POWER", "SIGN", "EVEN", "ODD", "OFFSET", "ADDRESS", "INDIRECT", "DATE", "DAY", "MONTH", "YEAR",
}

_LAUNCH_API = re.compile(r"(?i)^(shellexecute|winexec|createprocess|system$)")
_DOWNLOAD_API = re.compile(r"(?i)^(urldownload|internetopen|internetreadfile|winhttp|httpopen)")
_INJECT_API = re.compile(r"(?i)^(virtualalloc|virtualprotect|writeprocessmemory|createthread|createremotethread|"
                         r"rtlmovememory|rtlcopymemory|queueuserapc|enumsystemcodepages|enumdateformats)")


class _Unknown:
    def __repr__(self) -> str:
        return "<unknown>"

    def __bool__(self) -> bool:
        return False


UNK = _Unknown()


class Ref:
    __slots__ = ("c1", "c2", "r1", "r2", "sheet")

    def __init__(self, sheet: str, r1: int, c1: int, r2: int | None = None, c2: int | None = None):
        self.sheet, self.r1, self.c1 = sheet, r1, c1
        self.r2 = r1 if r2 is None else r2
        self.c2 = c1 if c2 is None else c2

    def __repr__(self) -> str:
        a = addr(self.sheet, self.r1, self.c1)
        return a if (self.r1, self.c1) == (self.r2, self.c2) else f"{a}:{xr.a1(self.r2, self.c2)}"

    def cells(self):
        for r in range(self.r1, min(self.r2, self.r1 + 5000) + 1):
            for c in range(self.c1, min(self.c2, self.c1 + 256) + 1):
                yield r, c


class _Stop(Exception):
    pass


class _UnknownArg(Exception):
    """An argument whose value is not known: the call's result is unknown too."""


def _s(v: Any) -> str:
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, float):
        return xr._num(v)
    if v is None or v is UNK:
        return ""
    return str(v)


class Machine:
    def __init__(self, book: xr.Book):
        self.book = book
        self.steps = 0
        self.t0 = time.monotonic()
        self.trace: list[str] = []
        self.written: list[str] = []
        self.exec: list[str] = []
        self.calls: list[dict[str, Any]] = []
        self.files: list[dict[str, Any]] = []
        self.deleted: list[str] = []
        self.alerts: list[str] = []
        self.probes: list[str] = []
        self.unsupported: dict[str, int] = {}
        self.stopped = ""
        self.vars: dict[str, Any] = {}
        self.registered: dict[str, tuple[str, str]] = {}
        self.reg_ids: dict[int, tuple[str, str]] = {}
        self.handles: dict[int, dict[str, Any]] = {}
        self.fold: dict[int, Any] = {}
        self.cur: tuple[str, int, int] = ("", 1, 1)
        first_ws = next((s.name for s in book.sheets if s.kind == "worksheet"), book.sheets[0].name
                        if book.sheets else "Sheet1")
        self.active = Ref(first_ws, 1, 1)
        self.jump: Ref | None = None
        self.halted = False
        self.returning = False
        self.ret_value: Any = None
        self.executed: set[tuple[str, int, int]] = set()
        self._lazy: set[tuple[str, int, int]] = set()
        self._cols: dict[tuple[str, int], list[int]] = {}
        self._frames: list[int] = []
        for s in book.sheets:
            for (r, c), cell in s.cells.items():
                if cell.formula is not None:
                    self._cols.setdefault((s.name.lower(), c), []).append(r)
        for rows in self._cols.values():
            rows.sort()

    # ------------------------------------------------------------------ cells
    def _sheet(self, name: str) -> xr.Sheet | None:
        return self.book.sheet(name)

    def cell(self, sheet: str, r: int, c: int) -> xr.Cell | None:
        s = self._sheet(sheet)
        return s.cells.get((r, c)) if s else None

    def cell_value(self, sheet: str, r: int, c: int) -> Any:
        cell = self.cell(sheet, r, c)
        if cell is None:
            return None
        key = (sheet.lower(), r, c)
        if (cell.formula is not None and key not in self.executed and key not in self._lazy
                and (cell.value is None or cell.value == 0.0 or cell.value == "") and _is_pure(cell.formula)):
            self._lazy.add(key)
            saved = (self.cur, self.fold)
            try:
                self.cur, self.fold = (sheet, r, c), {}
                v = self.val(self.ev(cell.formula))
                if v is not UNK:
                    return v
            except _Stop:
                raise
            except Exception:  # noqa: BLE001,S110  (a lazily evaluated cell keeps its stored value)
                pass
            finally:
                self.cur, self.fold = saved
                self._lazy.discard(key)
        return cell.value

    def write(self, ref: Ref, v: Any, how: str) -> None:
        s = self._sheet(ref.sheet)
        if s is None:
            s = xr.Sheet(ref.sheet, "macro")
            self.book.sheets.append(s)
        for r, c in ref.cells():
            cell = s.cells.setdefault((r, c), xr.Cell())
            colkey = (s.name.lower(), c)
            if isinstance(v, str) and v.startswith("="):
                try:
                    cell.formula = parse_text(v, r, c)
                except xr.FormulaError:
                    cell.formula = ("unk", v[1:])
                cell.text = v[1:]
                cell.value = None
                rows = self._cols.setdefault(colkey, [])
                i = bisect.bisect_left(rows, r)
                if i >= len(rows) or rows[i] != r:
                    rows.insert(i, r)
                self.executed.discard((s.name.lower(), r, c))
            else:
                if cell.formula is not None:
                    rows = self._cols.get(colkey) or []
                    i = bisect.bisect_left(rows, r)
                    if i < len(rows) and rows[i] == r:
                        rows.pop(i)
                cell.formula, cell.text = None, ""
                if isinstance(v, str):
                    try:
                        v = float(v) if v.strip() and re.fullmatch(r"\s*-?\d+(\.\d+)?\s*", v) else v
                    except ValueError:
                        pass
                cell.value = v
            if len(self.written) < MAX_TRACE:
                self.written.append(f"{addr(s.name, r, c)} ← {v if isinstance(v, str) else lit(v)}  ({how})")

    def next_formula(self, sheet: str, r: int, c: int, inclusive: bool = False) -> tuple[str, int, int] | None:
        rows = self._cols.get((sheet.lower(), c)) or []
        i = bisect.bisect_left(rows, r) if inclusive else bisect.bisect_right(rows, r)
        return (sheet, rows[i], c) if i < len(rows) else None

    # ------------------------------------------------------------------ values
    def val(self, x: Any) -> Any:
        if isinstance(x, Ref):
            return self.cell_value(x.sheet, x.r1, x.c1)
        return x

    def values(self, x: Any) -> list[Any]:
        if isinstance(x, Ref):
            return [self.cell_value(x.sheet, r, c) for r, c in x.cells()]
        return [x]

    @staticmethod
    def num(v: Any) -> Any:
        if v is UNK or isinstance(v, Err):
            return v
        if isinstance(v, bool):
            return 1.0 if v else 0.0
        if isinstance(v, (int, float)):
            return float(v)
        if v is None or v == "":
            return 0.0
        try:
            return float(str(v).strip())
        except ValueError:
            return Err("#VALUE!")

    @staticmethod
    def truth(v: Any) -> Any:
        if v is UNK or isinstance(v, Err):
            return v
        if isinstance(v, bool):
            return v
        if isinstance(v, (int, float)):
            return v != 0
        if v is None:
            return False
        up = str(v).strip().upper()
        if up in ("TRUE", "FALSE"):
            return up == "TRUE"
        return Err("#VALUE!")

    # ------------------------------------------------------------------ eval
    def ev(self, node: Any) -> Any:
        k = node[0]
        if k == "n":
            return node[1]
        if k == "s":
            return node[1]
        if k == "b":
            return node[1]
        if k == "e":
            return Err(node[1])
        if k == "m":
            return None
        if k == "ref":
            return Ref(node[1] or self.cur[0], node[2], node[3])
        if k == "area":
            return Ref(node[1] or self.cur[0], node[2], node[3], node[4], node[5])
        if k == "name":
            out = self.name_value(node[1])
        elif k == "fn":
            out = self.call(node[1], node[2])
        elif k == "op":
            out = self.binop(node[1], node[2], node[3])
        elif k == "un":
            v = self.num(self.val(self.ev(node[2])))
            if v is UNK or isinstance(v, Err):
                out = v
            else:
                out = -v if node[1] == "-" else (v / 100 if node[1] == "%" else v)
        elif k == "arr":
            out = node[1][0][0] if node[1] and node[1][0] else None
        else:
            out = UNK
        if not isinstance(out, Ref):
            self.fold[id(node)] = out
        return out

    def name_value(self, name: str) -> Any:
        low = name.lower()
        if low in self.vars:
            return self.vars[low]
        ast = self.book.names.get(low)
        if ast is None:
            return UNK
        return self.ev(ast)

    def binop(self, op: str, a_node: Any, b_node: Any) -> Any:
        a = self.val(self.ev(a_node))
        b = self.val(self.ev(b_node))
        if op == ":":
            return UNK
        if isinstance(a, Err):
            return a
        if isinstance(b, Err):
            return b
        if a is UNK or b is UNK:
            return UNK
        if op == "&":
            return _s(a) + _s(b)
        if op in ("=", "<>", "<", ">", "<=", ">="):
            ka, kb = _cmpkey(a), _cmpkey(b)
            res = {"=": ka == kb, "<>": ka != kb, "<": ka < kb, ">": ka > kb, "<=": ka <= kb, ">=": ka >= kb}[op]
            return res
        x, y = self.num(a), self.num(b)
        if isinstance(x, Err):
            return x
        if isinstance(y, Err):
            return y
        try:
            if op == "+":
                return x + y
            if op == "-":
                return x - y
            if op == "*":
                return x * y
            if op == "/":
                return x / y if y else Err("#DIV/0!")
            if op == "^":
                return float(x ** y)
        except (OverflowError, ValueError, ZeroDivisionError):
            return Err("#NUM!")
        return UNK

    # ------------------------------------------------------------------ calls
    def call(self, name: str, argn: list[Any]) -> Any:
        fn = _FUNCS.get(name)
        if name == "IF":
            return self.f_if(argn)
        if name == "IFERROR" and argn:
            v = self.val(self.ev(argn[0]))
            return self.val(self.ev(argn[1])) if isinstance(v, Err) and len(argn) > 1 else v
        args = [self.ev(a) for a in argn]
        if fn is not None:
            try:
                return fn(self, args)
            except _Stop:
                raise
            except _UnknownArg:
                return UNK
            except (ValueError, TypeError, IndexError, OverflowError, ZeroDivisionError):
                return Err("#VALUE!")
        low = name.lower()
        if low in self.registered:
            dll, func = self.registered[low]
            return self.api(dll, func, [self.val(a) for a in args], via=f"registered alias {name}")
        target = self.name_value(name) if low in self.book.names else None
        if isinstance(target, Ref):
            return self.subroutine(target)
        self.unsupported[name] = self.unsupported.get(name, 0) + 1
        return UNK

    def f_if(self, argn: list[Any]) -> Any:
        if not argn:
            return UNK
        c = self.truth(self.val(self.ev(argn[0])))
        if c is UNK:
            self.probes.append("IF condition unknown: took the FALSE branch")
            c = False
        if isinstance(c, Err):
            return c
        if c:
            return self.ev(argn[1]) if len(argn) > 1 else True
        return self.ev(argn[2]) if len(argn) > 2 else False

    def api(self, dll: str, func: str, args: list[Any], via: str = "CALL") -> Any:
        rec = {"dll": dll, "function": func, "args": [_s(a) if not isinstance(a, float) else xr._num(a)
                                                       for a in args][:20], "via": via}
        if len(self.calls) < 500:
            self.calls.append(rec)
        f = func.lower()
        if f.startswith("urldownload"):
            return 0.0
        if f.startswith("shellexecute"):
            return 42.0
        if f.startswith("winexec"):
            return 33.0
        if f.startswith(("virtualalloc", "heapalloc", "createthread")):
            return 1073741824.0
        return 1.0

    def subroutine(self, ref: Ref) -> Any:
        saved = (self.cur, self.fold)
        try:
            return self.run(ref.sheet, ref.r1, ref.c1, depth=len(self._frames) + 1)
        finally:
            self.cur, self.fold = saved

    # ------------------------------------------------------------------ runner
    def _top(self, sheet: str, r: int, c: int) -> tuple[str, int]:
        cell = self.cell(sheet, r, c)
        f = cell.formula if cell else None
        if f is not None and f[0] == "fn":
            return f[1], len(f[2])
        return "", 0

    def _scan(self, sheet: str, r: int, c: int, stops: tuple[str, ...]) -> tuple[str, int, int] | None:
        """The next cell at the same nesting level whose top function is in ``stops``."""
        depth = 0
        pos = self.next_formula(sheet, r, c)
        while pos:
            name, argc = self._top(*pos)
            if depth == 0 and name in stops:
                return pos
            if (name == "IF" and argc == 1) or name in ("WHILE", "FOR", "FOR.CELL"):
                depth += 1
            elif name in ("END.IF", "NEXT"):
                depth -= 1
            pos = self.next_formula(*pos)
        return None

    def run(self, sheet: str, r: int, c: int, depth: int = 0) -> Any:
        if depth > MAX_DEPTH:
            self.stopped = "call depth limit"
            raise _Stop
        self._frames.append(depth)
        blocks: list[dict[str, Any]] = []
        pos = self.next_formula(sheet, r, c, inclusive=True)
        try:
            while pos is not None:
                if self.halted:
                    return None
                self.steps += 1
                if self.steps > MAX_STEPS:
                    self.stopped = f"step limit ({MAX_STEPS})"
                    raise _Stop
                if self.steps % 500 == 0 and time.monotonic() - self.t0 > MAX_SECONDS:
                    self.stopped = f"time limit ({MAX_SECONDS:.0f} s)"
                    raise _Stop
                s, row, col = pos
                cell = self.cell(s, row, col)
                if cell is None or cell.formula is None:
                    pos = self.next_formula(s, row, col)
                    continue
                name, argc = self._top(s, row, col)
                self.cur, self.fold, self.jump = pos, {}, None
                self.executed.add((s.lower(), row, col))
                nxt = self._control(name, argc, cell, pos, blocks)
                if nxt is not False:
                    self._log(pos, cell)
                    pos = nxt
                    continue
                v = self.ev(cell.formula)
                cell.value = None if isinstance(v, Ref) else (v if v is not UNK else cell.value)
                self._log(pos, cell)
                if self.halted:
                    return None
                if self.returning:
                    self.returning = False
                    return self.ret_value
                if self.jump is not None:
                    j, self.jump = self.jump, None
                    pos = self.next_formula(j.sheet, j.r1, j.c1, inclusive=True)
                    blocks.clear()
                    continue
                pos = self.next_formula(s, row, col)
            return None
        finally:
            self._frames.pop()

    def _log(self, pos: tuple[str, int, int], cell: xr.Cell) -> None:
        if len(self.trace) < MAX_TRACE:
            self.trace.append(f"{addr(*pos)}: ={render(cell.formula, self.fold)}")

    def _control(self, name: str, argc: int, cell: xr.Cell, pos: tuple[str, int, int],
                 blocks: list[dict[str, Any]]) -> Any:
        """Block IF / WHILE / FOR / NEXT: the next position, or False for an ordinary cell."""
        s, row, col = pos
        args = cell.formula[2] if cell.formula[0] == "fn" else []
        if name == "IF" and argc == 1:
            c = self.truth(self.val(self.ev(args[0])))
            if c is UNK:
                self.probes.append(f"{addr(*pos)}: block IF condition unknown, took the FALSE branch")
            taken = c is True
            blocks.append({"kind": "if", "taken": taken})
            if taken:
                return self.next_formula(s, row, col)
            return self._scan(s, row, col, ("ELSE", "ELSE.IF", "END.IF")) or self.next_formula(s, row, col)
        if name in ("ELSE", "ELSE.IF"):
            top = blocks[-1] if blocks and blocks[-1]["kind"] == "if" else None
            if top is None or top["taken"]:
                return self._scan(s, row, col, ("END.IF",)) or self.next_formula(s, row, col)
            if name == "ELSE":
                top["taken"] = True
                return self.next_formula(s, row, col)
            c = self.truth(self.val(self.ev(args[0]))) if args else False
            if c is True:
                top["taken"] = True
                return self.next_formula(s, row, col)
            return self._scan(s, row, col, ("ELSE", "ELSE.IF", "END.IF")) or self.next_formula(s, row, col)
        if name == "END.IF":
            if blocks and blocks[-1]["kind"] == "if":
                blocks.pop()
            return self.next_formula(s, row, col)
        if name == "WHILE":
            c = self.truth(self.val(self.ev(args[0]))) if args else False
            if c is True:
                blocks.append({"kind": "while", "pos": pos})
                return self.next_formula(s, row, col)
            end = self._scan(s, row, col, ("NEXT",))
            return self.next_formula(*end) if end else None
        if name == "FOR":
            vals = [self.val(self.ev(a)) for a in args]
            var = _s(vals[0]).lower() if vals else ""
            start = self.num(vals[1]) if len(vals) > 1 else 0.0
            end_v = self.num(vals[2]) if len(vals) > 2 else 0.0
            step = self.num(vals[3]) if len(vals) > 3 and vals[3] is not None else 1.0
            if not all(isinstance(x, float) for x in (start, end_v, step)) or not step:
                end = self._scan(s, row, col, ("NEXT",))
                return self.next_formula(*end) if end else None
            self.vars[var] = start
            if (step > 0 and start > end_v) or (step < 0 and start < end_v):
                end = self._scan(s, row, col, ("NEXT",))
                return self.next_formula(*end) if end else None
            blocks.append({"kind": "for", "pos": pos, "var": var, "end": end_v, "step": step})
            return self.next_formula(s, row, col)
        if name == "NEXT":
            top = blocks[-1] if blocks and blocks[-1]["kind"] in ("while", "for") else None
            if top is None:
                return self.next_formula(s, row, col)
            if top["kind"] == "while":
                blocks.pop()
                return top["pos"]
            v = self.num(self.vars.get(top["var"], 0.0))
            v = (v if isinstance(v, float) else 0.0) + top["step"]
            self.vars[top["var"]] = v
            if (top["step"] > 0 and v <= top["end"]) or (top["step"] < 0 and v >= top["end"]):
                return self.next_formula(*top["pos"])
            blocks.pop()
            return self.next_formula(s, row, col)
        return False

    # ------------------------------------------------------------------ entry
    def entries(self) -> list[tuple[str, Ref]]:
        out: list[tuple[str, Ref]] = []
        order = ("auto_open", "auto_activate", "auto_close", "auto_deactivate")
        keys = sorted((k for k in self.book.names if "!" not in k and k.startswith(order)),
                      key=lambda k: (next(i for i, p in enumerate(order) if k.startswith(p)), k))
        for k in keys:
            self.cur, self.fold = (self.book.macro_sheets[0].name if self.book.macro_sheets else "", 1, 1), {}
            try:
                v = self.ev(self.book.names[k])
            except Exception:  # noqa: BLE001,S112  (a broken name is not an entry point)
                continue
            if isinstance(v, Ref):
                out.append((self.book.name_text.get(k, k), v))
        return out

    def start(self) -> list[str]:
        started: list[str] = []
        entries = self.entries()
        if not entries:
            for s in self.book.macro_sheets:
                cells = sorted((c, r) for (r, c), cell in s.cells.items() if cell.formula is not None)
                if cells:
                    entries.append((f"first formula of {s.name}", Ref(s.name, cells[0][1], cells[0][0])))
        for label, ref in entries:
            started.append(f"{label} → {ref!r}")
            self.halted = False
            try:
                self.run(ref.sheet, ref.r1, ref.c1)
            except _Stop:
                break
            except RecursionError:
                self.stopped = "recursion limit"
                break
        return started


def _is_pure(node: Any) -> bool:
    k = node[0]
    if k == "fn":
        return node[1] in _PURE and all(_is_pure(a) for a in node[2])
    if k == "op":
        return _is_pure(node[2]) and _is_pure(node[3])
    if k == "un":
        return _is_pure(node[2])
    return k != "unk"


def _cmpkey(v: Any) -> tuple[int, Any]:
    if isinstance(v, bool):
        return (2, v)
    if isinstance(v, (int, float)):
        return (0, float(v))
    if v is None:
        return (0, 0.0)
    return (1, str(v).lower())


# ---------------------------------------------------------------------- functions

def _n(m: Machine, a: list[Any], i: int, default: Any = None) -> Any:
    if i >= len(a) or a[i] is None:
        if default is None:
            raise ValueError
        return default
    v = m.val(a[i])
    if v is UNK:
        raise _UnknownArg
    v = m.num(v)
    if not isinstance(v, float):
        raise ValueError("#VALUE!")  # noqa: TRY004  (Excel's #VALUE!, caught by Machine.call)
    return v


def _t(m: Machine, a: list[Any], i: int, default: str | None = None) -> str:
    if i >= len(a) or a[i] is None:
        if default is None:
            raise ValueError
        return default
    v = m.val(a[i])
    if v is UNK:
        raise _UnknownArg
    if isinstance(v, Err):
        raise ValueError(str(v))  # noqa: TRY004  (caught by Machine.call)
    return _s(v)


def _ref(m: Machine, a: list[Any], i: int) -> Ref | None:
    if i < len(a) and isinstance(a[i], Ref):
        return a[i]
    if i < len(a) and isinstance(a[i], str):
        try:
            node = parse_text(a[i], m.cur[1], m.cur[2])
        except xr.FormulaError:
            return None
        r = m.ev(node)
        return r if isinstance(r, Ref) else None
    return None


def _guard(fn: Callable[[Machine, list[Any]], Any]) -> Callable[[Machine, list[Any]], Any]:
    """Unknown or error arguments propagate instead of raising."""
    def wrap(m: Machine, a: list[Any]) -> Any:
        for x in a:
            if x is UNK:
                return UNK
            if isinstance(x, Err):
                return x
        return fn(m, a)
    return wrap


def _char(m: Machine, a: list[Any]) -> Any:
    n = int(_n(m, a, 0))
    if not 1 <= n <= 255:
        return Err("#VALUE!")
    return bytes([n]).decode("cp1252", "replace")


def _code(m: Machine, a: list[Any]) -> Any:
    s = _t(m, a, 0)
    return float(s[:1].encode("cp1252", "replace")[0]) if s else Err("#VALUE!")


def _mid(m: Machine, a: list[Any]) -> Any:
    s, st, ln = _t(m, a, 0), int(_n(m, a, 1)), int(_n(m, a, 2))
    if st < 1 or ln < 0:
        return Err("#VALUE!")
    return s[st - 1:st - 1 + ln]


def _find(m: Machine, a: list[Any], ci: bool) -> Any:
    needle, hay = _t(m, a, 0), _t(m, a, 1)
    st = int(_n(m, a, 2, 1.0))
    if ci:
        needle, hay = needle.lower(), hay.lower()
    i = hay.find(needle, st - 1)
    return float(i + 1) if i >= 0 else Err("#VALUE!")


def _substitute(m: Machine, a: list[Any]) -> Any:
    s, old, new = _t(m, a, 0), _t(m, a, 1), _t(m, a, 2)
    if len(a) > 3 and a[3] is not None:
        n = int(_n(m, a, 3))
        idx = -1
        for _ in range(n):
            idx = s.find(old, idx + 1)
            if idx < 0:
                return s
        return s[:idx] + new + s[idx + len(old):]
    return s.replace(old, new) if old else s


def _flat(m: Machine, a: list[Any]) -> list[Any]:
    out: list[Any] = []
    for x in a:
        out.extend(m.values(x))
    return out


def _nums(m: Machine, a: list[Any]) -> list[float]:
    return [v for v in (m.num(x) for x in _flat(m, a) if x is not None and x != "") if isinstance(v, float)]


def _round(m: Machine, a: list[Any], mode: str) -> Any:
    x, d = _n(m, a, 0), int(_n(m, a, 1, 0.0))
    f = 10.0 ** d
    if mode == "round":
        return math.floor(abs(x) * f + 0.5) / f * (1 if x >= 0 else -1)
    if mode == "up":
        return math.ceil(abs(x) * f) / f * (1 if x >= 0 else -1)
    return math.floor(abs(x) * f) / f * (1 if x >= 0 else -1)


def _now() -> float:
    d = _dt.datetime.now().replace(tzinfo=None) - _dt.datetime(1899, 12, 30)  # noqa: DTZ001,DTZ005 (Excel: local time)
    return d.days + d.seconds / 86400


def _offset(m: Machine, a: list[Any]) -> Any:
    ref = _ref(m, a, 0)
    if ref is None:
        return Err("#REF!")
    dr, dc = int(_n(m, a, 1, 0.0)), int(_n(m, a, 2, 0.0))
    h = int(_n(m, a, 3, float(ref.r2 - ref.r1 + 1)))
    w = int(_n(m, a, 4, float(ref.c2 - ref.c1 + 1)))
    r1, c1 = ref.r1 + dr, ref.c1 + dc
    if r1 < 1 or c1 < 1:
        return Err("#REF!")
    return Ref(ref.sheet, r1, c1, r1 + h - 1, c1 + w - 1)


def _indirect(m: Machine, a: list[Any]) -> Any:
    text = _t(m, a, 0)
    r = _ref(m, [text], 0)
    return r if r is not None else Err("#REF!")


def _address(m: Machine, a: list[Any]) -> Any:
    r, c = int(_n(m, a, 0)), int(_n(m, a, 1))
    mode = int(_n(m, a, 2, 1.0))
    a1style = m.truth(m.val(a[3])) if len(a) > 3 and a[3] is not None else True
    sheet = _t(m, a, 4, "")
    if a1style is False:
        txt = f"R{r}C{c}" if mode == 1 else (f"R{r}C[{c}]" if mode == 2 else
                                             (f"R[{r}]C{c}" if mode == 3 else f"R[{r}]C[{c}]"))
    else:
        txt = xr.a1(r, c, mode in (1, 2), mode in (1, 3))
    return (f"{xr._qsheet(sheet)}!" if sheet else "") + txt


def _get_workspace(m: Machine, a: list[Any]) -> Any:
    n = int(_n(m, a, 0))
    v = {1: "Windows (64-bit) NT 10.00", 2: "16.0", 3: 2.0, 4: False, 6: 1.0, 7: 1.0, 8: True,
         13: 1536.0, 14: 735.0, 15: 1.0, 16: "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Excel\\XLSTART",
         17: True, 18: True, 19: True, 20: "C:\\Program Files\\Microsoft Office\\root\\Office16",
         23: "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Excel\\XLSTART", 26: "user", 31: False,
         32: "C:\\Users\\user\\Documents", 36: True, 42: True, 44: UNK, 46: True, 50: True, 64: True,
         70: True, 72: True}.get(n, UNK)
    m.probes.append(f"GET.WORKSPACE({n}) → {lit(v) if v is not UNK else '?'}")
    return v


def _get_window(m: Machine, a: list[Any]) -> Any:
    n = int(_n(m, a, 0))
    v = {1: "Book1", 7: False, 8: True, 9: True, 10: True, 20: True, 23: 3.0, 25: 100.0}.get(n, UNK)
    m.probes.append(f"GET.WINDOW({n}) → {lit(v) if v is not UNK else '?'}")
    return v


def _get_document(m: Machine, a: list[Any]) -> Any:
    n = int(_n(m, a, 0))
    sheet = m.cur[0]
    v = {1: f"[Book1]{sheet}", 2: "C:\\Users\\user\\Documents", 3: 3.0 if any(
        s.kind == "macro" for s in m.book.sheets) else 1.0, 4: False, 9: 1.0, 10: 1.0, 76: f"[Book1]{sheet}",
        88: "Book1"}.get(n, UNK)
    m.probes.append(f"GET.DOCUMENT({n}) → {lit(v) if v is not UNK else '?'}")
    return v


def _get_cell(m: Machine, a: list[Any]) -> Any:
    n = int(_n(m, a, 0))
    ref = _ref(m, a, 1) or Ref(m.cur[0], m.cur[1], m.cur[2])
    cell = m.cell(ref.sheet, ref.r1, ref.c1)
    if n == 5:
        return m.cell_value(ref.sheet, ref.r1, ref.c1)
    if n == 6:
        return ("=" + cell.text) if cell and cell.formula is not None else _s(cell.value if cell else "")
    v = {2: float(ref.r1), 3: float(ref.c1), 7: "General", 17: 15.0, 19: 11.0, 20: False, 21: False, 24: 1.0,
         38: 0.0, 50: 3.0}.get(n, UNK)
    m.probes.append(f"GET.CELL({n}, {ref!r}) → {lit(v) if v is not UNK else '?'}")
    return v


def _formula(m: Machine, a: list[Any], how: str) -> Any:
    v = m.val(a[0]) if a else None
    if v is UNK:
        return UNK
    ref = _ref(m, a, 1) if len(a) > 1 and a[1] is not None else m.active
    if ref is None:
        return Err("#REF!")
    m.write(ref, v, how)
    return True


def _set_value(m: Machine, a: list[Any]) -> Any:
    ref = _ref(m, a, 0)
    v = m.val(a[1]) if len(a) > 1 else None
    if ref is None or v is UNK:
        return UNK
    for r, c in ref.cells():
        cell = m._sheet(ref.sheet).cells.setdefault((r, c), xr.Cell()) if m._sheet(ref.sheet) else None
        if cell is not None:
            cell.value = v
    m.written.append(f"{ref!r} = {lit(v)}  (SET.VALUE)")
    return True


def _set_name(m: Machine, a: list[Any]) -> Any:
    name = _t(m, a, 0)
    v = a[1] if len(a) > 1 else None
    if isinstance(v, str) and v.startswith("=") and len(a) > 1:
        try:
            m.book.names[name.lower()] = parse_text(v, m.cur[1], m.cur[2])
            m.vars.pop(name.lower(), None)
            return True
        except xr.FormulaError:
            pass
    m.vars[name.lower()] = v
    return True


def _evaluate(m: Machine, a: list[Any]) -> Any:
    text = _t(m, a, 0)
    try:
        node = parse_text(text, m.cur[1], m.cur[2])
    except xr.FormulaError:
        return Err("#VALUE!")
    return m.ev(node)


def _goto(m: Machine, a: list[Any]) -> Any:
    ref = _ref(m, a, 0)
    if ref is None:
        return UNK
    m.jump = ref
    return True


def _run(m: Machine, a: list[Any]) -> Any:
    ref = _ref(m, a, 0)
    if ref is None:
        return UNK
    return m.subroutine(ref)


def _return(m: Machine, a: list[Any]) -> Any:
    m.returning = True
    m.ret_value = m.val(a[0]) if a else None
    return m.ret_value


def _halt(m: Machine, a: list[Any]) -> Any:
    m.halted = True
    m.stopped = m.stopped or f"HALT at {addr(*m.cur)}"
    return True


def _close(m: Machine, a: list[Any]) -> Any:
    m.halted = True
    m.stopped = m.stopped or f"workbook closed at {addr(*m.cur)}"
    return True


def _call(m: Machine, a: list[Any]) -> Any:
    vals = [m.val(x) for x in a]
    if vals and isinstance(vals[0], float) and int(vals[0]) in m.reg_ids:
        dll, func = m.reg_ids[int(vals[0])]
        return m.api(dll, func, vals[1:], via="CALL(register id)")
    if len(vals) < 2:
        return UNK
    return m.api(_s(vals[0]), _s(vals[1]), vals[3:], via="CALL")


def _register(m: Machine, a: list[Any]) -> Any:
    vals = [m.val(x) for x in a]
    if len(vals) < 2:
        return UNK
    dll, func = _s(vals[0]), _s(vals[1])
    alias = _s(vals[3]) if len(vals) > 3 and vals[3] not in (None, UNK) else ""
    rid = 1000 + len(m.reg_ids)
    m.reg_ids[rid] = (dll, func)
    if alias:
        m.registered[alias.lower()] = (dll, func)
    if len(m.calls) < 500:
        m.calls.append({"dll": dll, "function": func, "args": [], "via": f"REGISTER as {alias}" if alias
                        else "REGISTER"})
    return float(rid)


def _exec(m: Machine, a: list[Any]) -> Any:
    cmd = _t(m, a, 0)
    if len(m.exec) < 200:
        m.exec.append(cmd)
    return 2.0


def _fopen(m: Machine, a: list[Any]) -> Any:
    path = _t(m, a, 0)
    h = len(m.handles) + 1
    m.handles[h] = {"path": path, "data": "", "mode": _s(m.val(a[1])) if len(a) > 1 else ""}
    m.files.append(m.handles[h])
    return float(h)


def _fwrite(m: Machine, a: list[Any], nl: bool) -> Any:
    h = int(_n(m, a, 0))
    text = _t(m, a, 1, "") + ("\r\n" if nl else "")
    f = m.handles.get(h)
    if f is None:
        return Err("#VALUE!")
    if len(f["data"]) < 200_000:
        f["data"] += text
    return float(len(text))


def _alert(m: Machine, a: list[Any]) -> Any:
    if len(m.alerts) < 50:
        m.alerts.append(_t(m, a, 0, ""))
    return True


def _file_delete(m: Machine, a: list[Any]) -> Any:
    m.deleted.append(_t(m, a, 0))
    return True


def _select(m: Machine, a: list[Any]) -> Any:
    ref = _ref(m, a, 0)
    if ref is not None:
        m.active = Ref(ref.sheet, ref.r1, ref.c1)
    return True


def _index(m: Machine, a: list[Any]) -> Any:
    ref = _ref(m, a, 0)
    if ref is None:
        return Err("#REF!")
    r, c = int(_n(m, a, 1, 1.0)), int(_n(m, a, 2, 1.0))
    return Ref(ref.sheet, ref.r1 + max(r, 1) - 1, ref.c1 + max(c, 1) - 1)


def _row_col(m: Machine, a: list[Any], which: int) -> Any:
    ref = _ref(m, a, 0)
    if ref is None:
        return float(m.cur[which])
    return float(ref.r1 if which == 1 else ref.c1)


def _bits(m: Machine, a: list[Any], op: str) -> Any:
    x, y = int(_n(m, a, 0)), int(_n(m, a, 1))
    return float({"xor": x ^ y, "and": x & y, "or": x | y, "lsh": x << y, "rsh": x >> y}[op])


def _choose(m: Machine, a: list[Any]) -> Any:
    i = int(_n(m, a, 0))
    return a[i] if 1 <= i < len(a) else Err("#VALUE!")


def _ok(m: Machine, a: list[Any]) -> Any:
    return True


def _right(s: str, n: int) -> str:
    return s[-n:] if n > 0 else ""


def _text_of(v: Any) -> Any:
    return v if isinstance(v, str) else ""


def _num_of(v: Any) -> float:
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    return v if isinstance(v, float) else 0.0


def _mod(x: float, y: float) -> Any:
    return x - y * math.floor(x / y) if y else Err("#DIV/0!")


def _average(v: list[float]) -> Any:
    return sum(v) / len(v) if v else Err("#DIV/0!")


def _not(t: Any) -> Any:
    return (not t) if isinstance(t, bool) else t


_FUNCS: dict[str, Callable[[Machine, list[Any]], Any]] = {
    "CHAR": _guard(_char), "CODE": _guard(_code), "MID": _guard(_mid),
    "LEFT": _guard(lambda m, a: _t(m, a, 0)[:int(_n(m, a, 1, 1.0))]),
    "RIGHT": _guard(lambda m, a: _right(_t(m, a, 0), int(_n(m, a, 1, 1.0)))),
    "LEN": _guard(lambda m, a: float(len(_t(m, a, 0)))),
    "CONCATENATE": _guard(lambda m, a: "".join(_s(m.val(x)) for x in a)),
    "UPPER": _guard(lambda m, a: _t(m, a, 0).upper()), "LOWER": _guard(lambda m, a: _t(m, a, 0).lower()),
    "PROPER": _guard(lambda m, a: _t(m, a, 0).title()),
    "TRIM": _guard(lambda m, a: re.sub(" +", " ", _t(m, a, 0).strip())),
    "CLEAN": _guard(lambda m, a: "".join(ch for ch in _t(m, a, 0) if ord(ch) >= 32)),
    "SUBSTITUTE": _guard(_substitute), "REPT": _guard(lambda m, a: _t(m, a, 0) * min(int(_n(m, a, 1)), 100000)),
    "FIND": _guard(lambda m, a: _find(m, a, False)), "SEARCH": _guard(lambda m, a: _find(m, a, True)),
    "VALUE": _guard(lambda m, a: m.num(m.val(a[0]))), "TEXT": _guard(lambda m, a: _t(m, a, 0)),
    "T": lambda m, a: _text_of(m.val(a[0]) if a else ""),
    "N": lambda m, a: _num_of(m.val(a[0]) if a else 0.0),
    "EXACT": _guard(lambda m, a: _t(m, a, 0) == _t(m, a, 1)),
    "INT": _guard(lambda m, a: float(math.floor(_n(m, a, 0)))), "ABS": _guard(lambda m, a: abs(_n(m, a, 0))),
    "MOD": _guard(lambda m, a: _mod(_n(m, a, 0), _n(m, a, 1))),
    "ROUND": _guard(lambda m, a: _round(m, a, "round")), "ROUNDUP": _guard(lambda m, a: _round(m, a, "up")),
    "ROUNDDOWN": _guard(lambda m, a: _round(m, a, "down")), "TRUNC": _guard(lambda m, a: _round(m, a, "down")),
    "SQRT": _guard(lambda m, a: math.sqrt(_n(m, a, 0))), "POWER": _guard(lambda m, a: _n(m, a, 0) ** _n(m, a, 1)),
    "SIGN": _guard(lambda m, a: float((_n(m, a, 0) > 0) - (_n(m, a, 0) < 0))), "PI": lambda m, a: math.pi,
    "SUM": lambda m, a: float(sum(_nums(m, a))), "PRODUCT": lambda m, a: float(math.prod(_nums(m, a))),
    "MIN": lambda m, a: min(_nums(m, a), default=0.0), "MAX": lambda m, a: max(_nums(m, a), default=0.0),
    "AVERAGE": lambda m, a: _average(_nums(m, a)),
    "COUNT": lambda m, a: float(len(_nums(m, a))),
    "COUNTA": lambda m, a: float(sum(1 for v in _flat(m, a) if v not in (None, ""))),
    "AND": _guard(lambda m, a: all(m.truth(v) is True for v in _flat(m, a) if v is not None)),
    "OR": _guard(lambda m, a: any(m.truth(v) is True for v in _flat(m, a) if v is not None)),
    "XOR": _guard(lambda m, a: sum(1 for v in _flat(m, a) if m.truth(v) is True) % 2 == 1),
    "NOT": _guard(lambda m, a: _not(m.truth(m.val(a[0])))),
    "TRUE": lambda m, a: True, "FALSE": lambda m, a: False, "NA": lambda m, a: Err("#N/A"),
    "ISNUMBER": lambda m, a: isinstance(m.val(a[0]), float) and not isinstance(m.val(a[0]), bool),
    "ISTEXT": lambda m, a: isinstance(m.val(a[0]), str) and not isinstance(m.val(a[0]), Err),
    "ISERROR": lambda m, a: isinstance(m.val(a[0]), Err), "ISERR": lambda m, a: isinstance(m.val(a[0]), Err)
    and m.val(a[0]) != "#N/A", "ISNA": lambda m, a: m.val(a[0]) == "#N/A" and isinstance(m.val(a[0]), Err),
    "ISBLANK": lambda m, a: m.val(a[0]) in (None,), "ISLOGICAL": lambda m, a: isinstance(m.val(a[0]), bool),
    "ISREF": lambda m, a: isinstance(a[0], Ref) if a else False,
    "CHOOSE": _choose, "INDEX": _index, "OFFSET": _offset, "INDIRECT": _guard(_indirect),
    "ADDRESS": _guard(_address), "ROW": lambda m, a: _row_col(m, a, 1), "COLUMN": lambda m, a: _row_col(m, a, 2),
    "BITXOR": _guard(lambda m, a: _bits(m, a, "xor")), "BITAND": _guard(lambda m, a: _bits(m, a, "and")),
    "BITOR": _guard(lambda m, a: _bits(m, a, "or")), "BITLSHIFT": _guard(lambda m, a: _bits(m, a, "lsh")),
    "BITRSHIFT": _guard(lambda m, a: _bits(m, a, "rsh")),
    "DEC2HEX": _guard(lambda m, a: format(int(_n(m, a, 0)), "X").zfill(int(_n(m, a, 1, 0.0)))),
    "HEX2DEC": _guard(lambda m, a: float(int(_t(m, a, 0), 16))),
    "DEC2BIN": _guard(lambda m, a: format(int(_n(m, a, 0)), "b").zfill(int(_n(m, a, 1, 0.0)))),
    "BIN2DEC": _guard(lambda m, a: float(int(_t(m, a, 0), 2))),
    "UNICHAR": _guard(lambda m, a: chr(int(_n(m, a, 0)))), "UNICODE": _guard(lambda m, a: float(ord(_t(m, a, 0)[0]))),
    "NOW": lambda m, a: _now(), "TODAY": lambda m, a: float(int(_now())),
    "DATE": _guard(lambda m, a: float((_dt.date(int(_n(m, a, 0)), int(_n(m, a, 1)), int(_n(m, a, 2)))
                                       - _dt.date(1899, 12, 30)).days)),
    "DAY": _guard(lambda m, a: float((_dt.date(1899, 12, 30) + _dt.timedelta(days=int(_n(m, a, 0)))).day)),
    "MONTH": _guard(lambda m, a: float((_dt.date(1899, 12, 30) + _dt.timedelta(days=int(_n(m, a, 0)))).month)),
    "YEAR": _guard(lambda m, a: float((_dt.date(1899, 12, 30) + _dt.timedelta(days=int(_n(m, a, 0)))).year)),
    "RAND": lambda m, a: 0.5, "RANDBETWEEN": _guard(lambda m, a: float(math.ceil(_n(m, a, 0)))),
    # environment probes
    "GET.WORKSPACE": _guard(_get_workspace), "GET.WINDOW": _guard(_get_window),
    "GET.DOCUMENT": _guard(_get_document), "GET.CELL": _guard(_get_cell),
    "GET.FORMULA": lambda m, a: _get_cell(m, [6.0] + a[:1]), "GET.NAME": lambda m, a: UNK,
    "ACTIVE.CELL": lambda m, a: m.active,
    # sheet changes and flow
    "FORMULA": lambda m, a: _formula(m, a, "FORMULA"), "FORMULA.FILL": lambda m, a: _formula(m, a, "FORMULA.FILL"),
    "FORMULA.ARRAY": lambda m, a: _formula(m, a, "FORMULA.ARRAY"), "SET.VALUE": _set_value,
    "SET.NAME": _set_name, "DEFINE.NAME": _set_name, "EVALUATE": _evaluate, "SELECT": _select,
    "GOTO": _goto, "RUN": _run, "RETURN": _return, "HALT": _halt, "CLOSE": _close, "QUIT": _close,
    "FILE.CLOSE": _close,
    # actions (recorded, never performed)
    "CALL": _call, "REGISTER": _register, "EXEC": _guard(_exec), "FOPEN": _guard(_fopen),
    "FWRITE": _guard(lambda m, a: _fwrite(m, a, False)), "FWRITELN": _guard(lambda m, a: _fwrite(m, a, True)),
    "FCLOSE": lambda m, a: True, "FREAD": lambda m, a: UNK, "FREADLN": lambda m, a: UNK,
    "FSIZE": lambda m, a: 0.0, "FILE.DELETE": _guard(_file_delete), "FILES": lambda m, a: UNK,
    "DIRECTORY": lambda m, a: "C:\\Users\\user\\Documents", "ALERT": _guard(_alert), "MESSAGE": _ok,
    "ECHO": _ok, "ERROR": _ok, "APP.MAXIMIZE": _ok, "APP.MINIMIZE": _ok, "APP.HIDE": _ok, "BEEP": _ok,
    "WORKBOOK.HIDE": _ok, "WORKBOOK.UNHIDE": _ok, "WINDOW.HIDE": _ok, "UNHIDE": _ok, "HIDE": _ok, "WAIT": _ok,
    "PAUSE": _ok, "CANCEL.KEY": _ok, "ON.TIME": _ok, "SAVE": _ok, "ARGUMENT": lambda m, a: UNK,
    "RESULT": _ok, "VOLATILE": _ok, "CALLER": lambda m, a: Ref(m.cur[0], m.cur[1], m.cur[2]),
}


# ---------------------------------------------------------------------- driver

def evaluate(book: xr.Book) -> dict[str, Any]:
    """Run the workbook's XLM macros; plain-data result (lists of strings / dicts)."""
    sheets = [{"name": s.name, "type": s.kind, "state": s.state,
               "formulas": sum(1 for c in s.cells.values() if c.formula is not None)} for s in book.sheets]
    static: list[str] = []
    for s in book.macro_sheets:
        for (r, c), cell in sorted(s.cells.items(), key=lambda kv: (kv[0][1], kv[0][0])):
            if cell.formula is not None and len(static) < MAX_TRACE:
                static.append(f"{addr(s.name, r, c)}: ={cell.text or render(cell.formula)}")
    out: dict[str, Any] = {
        "engine": "docutracex", "format": book.fmt, "sheets": sheets,
        "macro_sheets": [s.name for s in book.macro_sheets], "formulas": static,
        "names": {book.name_text.get(k, k): render(v) for k, v in list(book.names.items())[:200] if "!" not in k},
        "entry_points": [], "trace": [], "written": [], "exec": [], "calls": [], "files": [], "deleted": [],
        "alerts": [], "probes": [], "urls": [], "unsupported": {}, "steps": 0, "stopped": "", "notes": book.notes,
    }
    if not book.macro_sheets:
        return out
    m = Machine(book)
    out["entry_points"] = m.start()
    files = [{"path": f["path"], "size": len(f["data"]), "data": f["data"][:4000]} for f in m.files]
    out.update(trace=m.trace, written=m.written, exec=m.exec, calls=m.calls, files=files, deleted=m.deleted,
               alerts=m.alerts, probes=_dedupe(m.probes)[:200], unsupported=m.unsupported, steps=m.steps,
               stopped=m.stopped or "end of macro")
    blob = "\n".join(m.trace + m.written + m.exec + [" ".join(c["args"]) for c in m.calls] +
                     [f["data"] for f in m.files])
    out["urls"] = _dedupe(u.rstrip(".,;)") for u in _URL.findall(blob))[:100]
    return out


def _dedupe(items: Any) -> list[Any]:
    seen: set[Any] = set()
    out = []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def commands(res: dict[str, Any] | None) -> list[str]:
    """The command lines the macro starts, as written: ``EXEC`` and the Windows functions that launch programs."""
    out = list((res or {}).get("exec") or [])
    for c in (res or {}).get("calls") or []:
        name, args = c["function"].lower(), [str(a) for a in c["args"]]
        if name.startswith("shellexecute") and len(args) > 2:             # (window, verb, file, parameters, …)
            out.append(" ".join(a for a in args[2:4] if a and a != "0"))
        elif name.startswith("winexec") and args:
            out.append(args[0])
        elif name.startswith("createprocess") and args:
            out.append(next((a for a in reversed(args[:2]) if a and a != "0"), ""))
    return _dedupe(x for x in out if x.strip())[:50]


def findings(res: dict[str, Any]) -> list[dict[str, Any]]:
    """Findings from an :func:`evaluate` result."""
    out: list[dict[str, Any]] = []

    def add(rule: str, sev: str, detail: str, evidence: list[str]) -> None:
        out.append({"tool": "xlm_eval", "rule": rule, "severity": sev, "detail": detail, "location": "xlm",
                    "evidence": "\n".join(evidence)[:2000]})

    calls = res.get("calls") or []
    launch = [f"EXEC({lit(c)})" for c in res.get("exec") or []]
    launch += [f"{c['dll']}!{c['function']}({', '.join(c['args'])})" for c in calls
               if _LAUNCH_API.match(c["function"])]
    if launch:
        add("xlm_resolved_launch", "high", f"The XLM macro launches {len(launch)} command(s) / program(s)", launch)
    dl = [f"{c['dll']}!{c['function']}({', '.join(c['args'])})" for c in calls if _DOWNLOAD_API.match(c["function"])]
    if dl or res.get("urls"):
        add("xlm_resolved_download", "high",
            f"The XLM macro downloads or contacts {len(res.get('urls') or []) or len(dl)} URL(s)",
            dl + (res.get("urls") or []))
    inj = [f"{c['dll']}!{c['function']}" for c in calls if _INJECT_API.match(c["function"])]
    if inj:
        add("xlm_resolved_injection", "high", "The XLM macro calls memory / thread APIs used to run shellcode",
            _dedupe(inj))
    other = [f"{c['dll']}!{c['function']} ({c['via']})" for c in calls
             if not (_LAUNCH_API.match(c["function"]) or _DOWNLOAD_API.match(c["function"])
                     or _INJECT_API.match(c["function"]))]
    if other:
        add("xlm_resolved_api", "medium", f"The XLM macro calls {len(set(other))} Windows API function(s)",
            _dedupe(other))
    if res.get("files") or res.get("deleted"):
        ev = [f"{f['path']} ({f['size']} bytes)" for f in res.get("files") or []]
        ev += [f"delete {p}" for p in res.get("deleted") or []]
        add("xlm_file_write", "medium", "The XLM macro writes or deletes files", ev)
    probes = [p for p in res.get("probes") or [] if p.startswith(("GET.WORKSPACE", "GET.WINDOW", "GET.DOCUMENT"))]
    if probes:
        add("xlm_anti_analysis", "medium",
            f"The XLM macro probes the environment {len(probes)} way(s) (sandbox / analysis checks)", probes)
    if res.get("written"):
        add("xlm_self_modifying", "medium",
            f"The XLM macro writes {len(res['written'])} cell(s) of its own sheet (staged, obfuscated macro)",
            res["written"][:20])
    return out


def analyze(path: Path | bytes) -> dict[str, Any] | None:
    """Read and run a workbook's XLM macros; None when it is not an Excel file."""
    book = xr.read(path)
    if book is None:
        return None
    res = evaluate(book)
    res["findings"] = findings(res) if res["macro_sheets"] else []
    return res
