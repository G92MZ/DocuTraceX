"""Excel 4.0 (XLM) macro sheets read by DocuTraceX itself.

Three containers, one model (:class:`Book`):

- XLSM / XLTM / XLAM (Office Open XML): ``xl/macrosheets/*.xml`` cells with
  their ``<f>`` text (shared formulas expanded), worksheets for the values the
  macros read, ``definedNames`` (``Auto_Open``...), shared strings.
- XLS / XLT / XLA (BIFF8 in an OLE ``Workbook`` stream): BOUNDSHEET (macro
  sheets, hidden / very hidden), FORMULA records with their parsed-expression
  tokens (``Ptg``), SHRFMLA, LABEL / LABELSST / NUMBER / RK / MULRK / BOOLERR,
  NAME (built-in ``Auto_Open`` = 0x01), EXTERNSHEET / SUPBOOK / EXTERNNAME.
  RC4 "VelvetSweatshop" files are decrypted with msoffcrypto-tool when present.
- XLSB (BIFF12 in a ZIP): BrtBundleSh, BrtName, BrtExternSheet, shared strings
  and the BrtFmla* / BrtCell* records of every sheet.

Formulas become a small AST (tuples, see :func:`render`) from either the text
form (XLSM, and the strings a macro writes with FORMULA / EVALUATE) or the Ptg
token stream (BIFF8 / BIFF12). Function numbers come from the [MS-XLS] Ftab /
Cetab tables (``xlm_functions.json``; command equivalents are 0x8000 + n).

Nothing here executes anything: :mod:`xlm_eval` interprets the AST.

AST nodes::

    ('n', float) ('s', str) ('b', bool) ('e', '#REF!') ('m',)        literals, missing arg
    ('ref', sheet|None, row, col, row_abs, col_abs)                    1-based
    ('area', sheet|None, r1, c1, r2, c2)
    ('name', text)  ('fn', NAME, [args])  ('op', op, a, b)  ('un', op, a)
    ('arr', [[values]])  ('unk', text)
"""

from __future__ import annotations

import io
import json
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

_FUNCS: dict[int, tuple[str, int]] = {int(k): (v[0], v[1]) for k, v in json.loads(
    (Path(__file__).with_name("xlm_functions.json")).read_text("utf-8")).items()}

_KNOWN = {name for name, _ in _FUNCS.values()}
MAX_CELLS = 200_000
_ERRORS = {0x00: "#NULL!", 0x07: "#DIV/0!", 0x0F: "#VALUE!", 0x17: "#REF!", 0x1D: "#NAME?", 0x24: "#NUM!",
           0x2A: "#N/A", 0x2B: "#GETTING_DATA"}
_BUILTIN_NAMES = {0x00: "Consolidate_Area", 0x01: "Auto_Open", 0x02: "Auto_Close", 0x03: "Extract",
                  0x04: "Database", 0x05: "Criteria", 0x06: "Print_Area", 0x07: "Print_Titles",
                  0x08: "Recorder", 0x09: "Data_Form", 0x0A: "Auto_Activate", 0x0B: "Auto_Deactivate",
                  0x0C: "Sheet_Title", 0x0D: "_FilterDatabase"}


class FormulaError(Exception):
    pass


OLD_EXCEL = "Excel 5/95 workbook (BIFF5): its macro formulas are not read"


@dataclass
class Cell:
    value: Any = None            # float | str | bool | Err | None
    formula: Any = None          # AST or None
    text: str = ""               # formula as written (without '=')


@dataclass
class Sheet:
    name: str
    kind: str = "worksheet"      # worksheet | macro | chart | vba | other
    state: str = "visible"       # visible | hidden | veryHidden
    cells: dict[tuple[int, int], Cell] = field(default_factory=dict)


@dataclass
class Book:
    fmt: str
    sheets: list[Sheet] = field(default_factory=list)
    names: dict[str, Any] = field(default_factory=dict)       # lower name -> AST
    name_text: dict[str, str] = field(default_factory=dict)   # lower name -> shown name
    hidden_names: set[str] = field(default_factory=set)
    notes: list[str] = field(default_factory=list)

    def sheet(self, name: str | None) -> Sheet | None:
        if name is None:
            return None
        low = name.lower()
        return next((s for s in self.sheets if s.name.lower() == low), None)

    @property
    def macro_sheets(self) -> list[Sheet]:
        return [s for s in self.sheets if s.kind == "macro"]


class Err(str):
    """An Excel error value (#REF!, #VALUE!...)."""


# --------------------------------------------------------------------------- addresses

def col_name(c: int) -> str:
    s = ""
    while c > 0:
        c, r = divmod(c - 1, 26)
        s = chr(65 + r) + s
    return s


def col_num(letters: str) -> int:
    n = 0
    for ch in letters.upper():
        n = n * 26 + ord(ch) - 64
    return n


def a1(row: int, col: int, rabs: bool = False, cabs: bool = False) -> str:
    return f"{'$' if cabs else ''}{col_name(col)}{'$' if rabs else ''}{row}"


def addr(sheet: str | None, row: int, col: int) -> str:
    return (f"{_qsheet(sheet)}!" if sheet else "") + a1(row, col)


def _qsheet(name: str) -> str:
    return name if re.fullmatch(r"[A-Za-z_][\w.]*", name) else "'" + name.replace("'", "''") + "'"


# --------------------------------------------------------------------------- rendering

def _num(v: float) -> str:
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if float(v).is_integer() and abs(v) < 1e15:
        return str(int(v))
    return f"{v:.15g}"


def lit(v: Any) -> str:
    """A value written back as a formula literal."""
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, Err):
        return str(v)
    if isinstance(v, (int, float)):
        return _num(v)
    if v is None:
        return '""'
    return '"' + str(v).replace('"', '""') + '"'


_PREC = {"=": 1, "<>": 1, "<": 1, ">": 1, "<=": 1, ">=": 1, "&": 2, "+": 3, "-": 3, "*": 4, "/": 4, "^": 5,
         ":": 8, " ": 8, ",": 8}


def render(node: Any, fold: dict[int, Any] | None = None, top: bool = True) -> str:
    """AST back to formula text. With ``fold`` (id(node) -> value seen while
    evaluating) every sub-expression with a known text / number value is shown
    as that literal — the deobfuscated form."""
    if fold is not None and not top and node[0] in ("fn", "op", "un", "name", "ref", "area") and id(node) in fold:
        v = fold[id(node)]
        if isinstance(v, (str, float, int, bool)) and not isinstance(v, Err):
            return lit(v)
    k = node[0]
    if k == "n":
        return _num(node[1])
    if k == "s":
        return lit(node[1])
    if k == "b":
        return "TRUE" if node[1] else "FALSE"
    if k == "e":
        return node[1]
    if k == "m":
        return ""
    if k == "ref":
        return (f"{_qsheet(node[1])}!" if node[1] else "") + a1(node[2], node[3], node[4], node[5])
    if k == "area":
        return (f"{_qsheet(node[1])}!" if node[1] else "") + f"{a1(node[2], node[3])}:{a1(node[4], node[5])}"
    if k == "name":
        return node[1]
    if k == "fn":
        return f"{node[1]}({','.join(render(a, fold, False) for a in node[2])})"
    if k == "op":
        p = _PREC.get(node[1], 1)
        left = render(node[2], fold, False)
        right = render(node[3], fold, False)
        if node[2][0] == "op" and _PREC.get(node[2][1], 1) < p:
            left = f"({left})"
        if node[3][0] == "op" and _PREC.get(node[3][1], 1) <= p:
            right = f"({right})"
        return f"{left}{node[1]}{right}"
    if k == "un":
        inner = render(node[2], fold, False)
        if node[2][0] == "op":
            inner = f"({inner})"
        return f"{inner}%" if node[1] == "%" else f"{node[1]}{inner}"
    if k == "arr":
        return "{" + ";".join(",".join(lit(v) for v in row) for row in node[1]) + "}"
    return str(node[1]) if len(node) > 1 else "?"


def shift(node: Any, dr: int, dc: int) -> Any:
    """A shared formula moved to another cell: relative references follow."""
    k = node[0]
    if k == "ref":
        return ("ref", node[1], node[2] if node[4] else node[2] + dr, node[3] if node[5] else node[3] + dc,
                node[4], node[5])
    if k == "fn":
        return ("fn", node[1], [shift(a, dr, dc) for a in node[2]])
    if k == "op":
        return ("op", node[1], shift(node[2], dr, dc), shift(node[3], dr, dc))
    if k == "un":
        return ("un", node[1], shift(node[2], dr, dc))
    return node


# --------------------------------------------------------------------------- text formulas

_TOKEN = re.compile(r"""
    (?P<ws>\s+)
  | (?P<str>"(?:[^"]|"")*")
  | (?P<err>\#(?:NULL!|DIV/0!|VALUE!|REF!|NAME\?|NUM!|N/A))
  | (?P<sheet>(?:'(?:[^']|'')+'|(?:\[[^\]]*\])?[A-Za-z_\\][\w.]*)!)
  | (?P<rc>R(?:\[-?\d+\]|\d+)?C(?:\[-?\d+\]|\d+)?(?![\w.(]))
  | (?P<a1>\$?[A-Za-z]{1,3}\$?\d+(?![\w.(]))
  | (?P<num>(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)
  | (?P<id>[A-Za-z_\\][\w.]*)
  | (?P<op><>|<=|>=|[-+*/^&=<>%:(),;{}])
""", re.VERBOSE)


def tokenize(text: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise FormulaError(f"unexpected {text[pos:pos + 10]!r}")
        pos = m.end()
        if m.lastgroup != "ws":
            out.append((m.lastgroup, m.group()))
    return out


class _TextParser:
    def __init__(self, text: str, row: int, col: int):
        self.toks = tokenize(text)
        self.i = 0
        self.row, self.col = row, col

    def peek(self, k: int = 0) -> tuple[str, str]:
        j = self.i + k
        return self.toks[j] if j < len(self.toks) else ("eof", "")

    def take(self) -> tuple[str, str]:
        t = self.peek()
        self.i += 1
        return t

    def expect(self, v: str) -> None:
        t = self.take()
        if t[1] != v:
            raise FormulaError(f"expected {v!r}, got {t[1]!r}")

    def parse(self) -> Any:
        node = self.cmp()
        if self.peek()[0] != "eof":
            raise FormulaError(f"trailing {self.peek()[1]!r}")
        return node

    def cmp(self) -> Any:
        node = self.concat()
        while self.peek()[1] in ("=", "<>", "<", ">", "<=", ">="):
            op = self.take()[1]
            node = ("op", op, node, self.concat())
        return node

    def concat(self) -> Any:
        node = self.add()
        while self.peek()[1] == "&":
            self.take()
            node = ("op", "&", node, self.add())
        return node

    def add(self) -> Any:
        node = self.mul()
        while self.peek()[1] in ("+", "-"):
            op = self.take()[1]
            node = ("op", op, node, self.mul())
        return node

    def mul(self) -> Any:
        node = self.power()
        while self.peek()[1] in ("*", "/"):
            op = self.take()[1]
            node = ("op", op, node, self.power())
        return node

    def power(self) -> Any:
        node = self.unary()
        while self.peek()[1] == "^":
            self.take()
            node = ("op", "^", node, self.unary())
        return node

    def unary(self) -> Any:
        if self.peek()[1] in ("-", "+"):
            op = self.take()[1]
            return ("un", op, self.unary())
        node = self.postfix()
        return node

    def postfix(self) -> Any:
        node = self.primary()
        while self.peek()[1] == "%":
            self.take()
            node = ("un", "%", node)
        return node

    def _ref(self, kind: str, tok: str, sheet: str | None) -> Any:
        if kind == "rc":
            m = re.fullmatch(r"R(\[-?\d+\]|\d+)?C(\[-?\d+\]|\d+)?", tok)
            assert m
            r = self._rc(m.group(1), self.row)
            c = self._rc(m.group(2), self.col)
            return ("ref", sheet, r[0], c[0], r[1], c[1])
        m = re.fullmatch(r"(\$?)([A-Za-z]{1,3})(\$?)(\d+)", tok)
        assert m
        return ("ref", sheet, int(m.group(4)), col_num(m.group(2)), bool(m.group(3)), bool(m.group(1)))

    @staticmethod
    def _rc(part: str | None, base: int) -> tuple[int, bool]:
        if not part:
            return base, False
        if part.startswith("["):
            return base + int(part[1:-1]), False
        return int(part), True

    def primary(self) -> Any:
        kind, tok = self.take()
        if kind == "num":
            return ("n", float(tok))
        if kind == "str":
            return ("s", tok[1:-1].replace('""', '"'))
        if kind == "err":
            return ("e", tok)
        if kind == "sheet":
            sheet = tok[:-1]
            sheet = re.sub(r"^\[[^\]]*\]", "", sheet)
            if sheet.startswith("'"):
                sheet = sheet[1:-1].replace("''", "'")
            k2, t2 = self.take()
            if k2 in ("rc", "a1"):
                return self._range(self._ref(k2, t2, sheet))
            if k2 == "id":
                return ("name", t2)
            raise FormulaError(f"bad reference after {tok!r}")
        if kind in ("rc", "a1"):
            return self._range(self._ref(kind, tok, None))
        if kind == "id":
            up = tok.upper()
            if self.peek()[1] == "(":
                self.take()
                bare = re.sub(r"^_XLFN\.|^_XLWS\.", "", up)
                return ("fn", bare if bare in _KNOWN or bare != up else tok, self.args())
            if up in ("TRUE", "FALSE"):
                return ("b", up == "TRUE")
            return ("name", tok)
        if tok == "(":
            node = self.cmp()
            self.expect(")")
            return node
        if tok == "{":
            rows, row = [], []
            while True:
                v = self.unary()
                row.append(v[1] if v[0] in ("n", "s", "b", "e") else
                           (-v[2][1] if v[0] == "un" and v[2][0] == "n" else None))
                sep = self.take()[1]
                if sep == ",":
                    continue
                rows.append(row)
                row = []
                if sep == ";":
                    continue
                if sep == "}":
                    return ("arr", rows)
                raise FormulaError("bad array")
        raise FormulaError(f"unexpected {tok!r}")

    def _range(self, ref: Any) -> Any:
        if self.peek()[1] == ":" and self.peek(1)[0] in ("rc", "a1"):
            self.take()
            k, t = self.take()
            other = self._ref(k, t, ref[1])
            return ("area", ref[1], min(ref[2], other[2]), min(ref[3], other[3]),
                    max(ref[2], other[2]), max(ref[3], other[3]))
        return ref

    def args(self) -> list[Any]:
        out: list[Any] = []
        if self.peek()[1] == ")":
            self.take()
            return out
        while True:
            if self.peek()[1] in (",", ";", ")"):
                out.append(("m",))
            else:
                out.append(self.cmp())
            sep = self.take()[1]
            if sep in (",", ";"):
                continue
            if sep == ")":
                return out
            raise FormulaError(f"expected , or ) got {sep!r}")


def parse_text(text: str, row: int = 1, col: int = 1) -> Any:
    """Formula text (with or without the leading '=') to AST; R1C1 relative
    references are resolved against (row, col)."""
    t = text.strip()
    t = t.removeprefix("=")
    return _TextParser(t, row, col).parse()


# --------------------------------------------------------------------------- Ptg tokens

class _Ptg:
    """Parsed-expression tokens of BIFF8 (``wide=False``) and BIFF12 (``wide=True``)."""

    def __init__(self, book_ctx: _PtgContext, wide: bool):
        self.ctx = book_ctx
        self.wide = wide

    def parse(self, rgce: bytes, row: int, col: int, rgcb: bytes = b"") -> Any:
        st: list[Any] = []
        p, n = 0, len(rgce)
        wide = self.wide
        extra = io.BytesIO(rgcb)

        def u8() -> int:
            nonlocal p
            v = rgce[p]
            p += 1
            return v

        def u16() -> int:
            nonlocal p
            v = struct.unpack_from("<H", rgce, p)[0]
            p += 2
            return v

        def u32() -> int:
            nonlocal p
            v = struct.unpack_from("<I", rgce, p)[0]
            p += 4
            return v

        def pop() -> Any:
            if not st:
                raise FormulaError("token stack underflow")
            return st.pop()

        def ref_rc(relative: bool) -> tuple[int, int, bool, bool]:
            r = u32() if wide else u16()
            c = u16()
            rrel, crel = bool(c & 0x8000), bool(c & 0x4000)
            c &= 0x3FFF if wide else 0xFF
            if relative:          # RefN / AreaN: offsets from the formula's cell
                if rrel:
                    if wide:
                        r = r - (1 << 32) if r & 0x80000000 else r
                    else:
                        r = r - 0x10000 if r & 0x8000 else r
                    r = row - 1 + r
                if crel:
                    bits = 14 if wide else 8
                    c = c - (1 << bits) if c & (1 << (bits - 1)) else c
                    c = col - 1 + c
            return r + 1, c + 1, not rrel, not crel

        while p < n:
            t = u8()
            base = t if t < 0x20 else ((t & 0x1F) | 0x20)
            if base in (0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11):
                b = pop()
                a = pop()
                op = {0x03: "+", 0x04: "-", 0x05: "*", 0x06: "/", 0x07: "^", 0x08: "&", 0x09: "<", 0x0A: "<=",
                      0x0B: "=", 0x0C: ">=", 0x0D: ">", 0x0E: "<>", 0x0F: " ", 0x10: ",", 0x11: ":"}[base]
                if op == ":" and a[0] == "ref" and b[0] == "ref":
                    st.append(("area", a[1], min(a[2], b[2]), min(a[3], b[3]), max(a[2], b[2]), max(a[3], b[3])))
                else:
                    st.append(("op", op, a, b))
            elif base in (0x12, 0x13, 0x14):
                st.append(("un", {0x12: "+", 0x13: "-", 0x14: "%"}[base], pop()))
            elif base == 0x15:
                pass                                   # ptgParen: rendering adds them back
            elif base == 0x16:
                st.append(("m",))
            elif base == 0x17:
                if wide:
                    cch = u16()
                    s = rgce[p:p + 2 * cch].decode("utf-16-le", "replace")
                    p += 2 * cch
                else:
                    cch = u8()
                    hi = u8() & 1
                    ln = cch * (2 if hi else 1)
                    s = rgce[p:p + ln].decode("utf-16-le" if hi else "latin-1", "replace")
                    p += ln
                st.append(("s", s))
            elif base == 0x19:
                grbit = u8()
                w = u16()
                if grbit & 0x04:                        # tAttrChoose: jump table
                    p += 2 * (w + 1)
                if grbit & 0x10:                        # tAttrSum: SUM(one arg)
                    st.append(("fn", "SUM", [pop()]))
            elif base == 0x1C:
                st.append(("e", _ERRORS.get(u8(), "#ERR")))
            elif base == 0x1D:
                st.append(("b", bool(u8())))
            elif base == 0x1E:
                st.append(("n", float(u16())))
            elif base == 0x1F:
                st.append(("n", struct.unpack_from("<d", rgce, p)[0]))
                p += 8
            elif base == 0x01:                          # ptgExp: shared / array formula master
                r = u32() if wide else u16()
                c = 0 if wide else u16()
                if wide:
                    c = col - 1
                st.append(("exp", r + 1, c + 1))
            elif base == 0x02:
                p += 6 if wide else 4
                st.append(("unk", "TABLE"))
            elif base == 0x20:                          # ptgArray, values in rgcb
                p += 14 if wide else 7
                st.append(self._array(extra))
            elif base == 0x21:
                idx = u16()
                name, argc = _FUNCS.get(idx, (f"FUNC_{idx}", 0))
                args = [pop() for _ in range(argc)][::-1]
                st.append(("fn", name, args))
            elif base == 0x22:
                argc = u8() & 0x7F
                idx = u16()
                args = [pop() for _ in range(argc)][::-1]
                if (idx & 0x7FFF) == 255 and args:       # user-defined: first arg is the name
                    fname = args[0]
                    nm = fname[1] if fname[0] == "name" else render(fname)
                    st.append(("fn", nm, args[1:]))
                else:
                    name, _ = _FUNCS.get(idx, (f"FUNC_{idx}", 0))
                    st.append(("fn", name, args))
            elif base == 0x23:
                idx = u32() if wide else (u16(), u16())[0]
                st.append(("name", self.ctx.name_at(idx)))
            elif base in (0x24, 0x2C):
                r, c, ra, ca = ref_rc(base == 0x2C)
                st.append(("ref", None, r, c, ra, ca))
            elif base in (0x25, 0x2D):
                if wide:
                    r1, r2 = u32(), u32()
                else:
                    r1, r2 = u16(), u16()
                c1, c2 = u16(), u16()
                rel = base == 0x2D

                def fix(rv: int, cv: int, rel: bool = rel) -> tuple[int, int]:
                    rr, cr = bool(cv & 0x8000), bool(cv & 0x4000)
                    cc = cv & (0x3FFF if wide else 0xFF)
                    if rel and rr:
                        rv = (rv - ((1 << 32) if wide and rv & 0x80000000 else (0x10000 if not wide and rv & 0x8000
                                                                                  else 0))) + row - 1
                    if rel and cr:
                        bits = 14 if wide else 8
                        cc = (cc - (1 << bits) if cc & (1 << (bits - 1)) else cc) + col - 1
                    return rv + 1, cc + 1
                a_r, a_c = fix(r1, c1)
                b_r, b_c = fix(r2, c2)
                st.append(("area", None, min(a_r, b_r), min(a_c, b_c), max(a_r, b_r), max(a_c, b_c)))
            elif base in (0x26, 0x27, 0x28):
                p += 6
                if base == 0x26:
                    self._skip_mem(extra)
            elif base in (0x29, 0x2E, 0x2F):
                p += 2
            elif base == 0x2A:
                p += 6 if wide else 4
                st.append(("e", "#REF!"))
            elif base == 0x2B:
                p += 12 if wide else 8
                st.append(("e", "#REF!"))
            elif base == 0x39:
                ixti = u16()
                iname = u32() if wide else (u16(), u16())[0]
                st.append(("name", self.ctx.extern_name(ixti, iname)))
            elif base == 0x3A:
                ixti = u16()
                r, c, ra, ca = ref_rc(False)
                st.append(("ref", self.ctx.sheet_of(ixti), r, c, ra, ca))
            elif base == 0x3B:
                ixti = u16()
                if wide:
                    r1, r2 = u32(), u32()
                else:
                    r1, r2 = u16(), u16()
                c1, c2 = u16(), u16()
                m = 0x3FFF if wide else 0xFF
                st.append(("area", self.ctx.sheet_of(ixti), min(r1, r2) + 1, min(c1 & m, c2 & m) + 1,
                           max(r1, r2) + 1, max(c1 & m, c2 & m) + 1))
            elif base == 0x3C:
                p += 8 if wide else 6
                st.append(("e", "#REF!"))
            elif base == 0x3D:
                p += 14 if wide else 10
                st.append(("e", "#REF!"))
            else:
                raise FormulaError(f"unsupported token 0x{t:02X}")
        if not st:
            raise FormulaError("empty formula")
        return st[-1] if len(st) == 1 else ("fn", "UNION", st)

    def _array(self, extra: io.BytesIO) -> Any:
        try:
            if self.wide:
                rows, cols = struct.unpack("<II", extra.read(8))
            else:
                cols, rows = struct.unpack("<BH", extra.read(3))
                cols, rows = cols + 1, rows + 1
            out = []
            for _ in range(rows):
                row = []
                for _ in range(cols):
                    kind = extra.read(1)[0]
                    if kind == 0x01:
                        row.append(struct.unpack("<d", extra.read(8))[0])
                    elif kind == 0x02:
                        if self.wide:
                            cch = struct.unpack("<I", extra.read(4))[0]
                            row.append(extra.read(2 * cch).decode("utf-16-le", "replace"))
                        else:
                            cch, hi = struct.unpack("<HB", extra.read(3))
                            row.append(extra.read(cch * (2 if hi & 1 else 1)).decode(
                                "utf-16-le" if hi & 1 else "latin-1", "replace"))
                    elif kind == 0x04:
                        row.append(bool(extra.read(8)[0]))
                    else:
                        extra.read(8)
                        row.append(None)
                out.append(row)
            return ("arr", out)
        except (struct.error, IndexError):
            return ("arr", [[None]])

    @staticmethod
    def _skip_mem(extra: io.BytesIO) -> None:
        try:
            cref = struct.unpack("<H", extra.read(2))[0]
            extra.read(cref * 6)
        except struct.error:
            pass


class _PtgContext:
    def __init__(self) -> None:
        self.names: list[str] = []
        self.xti: list[tuple[int, int, int]] = []
        self.sheet_names: list[str] = []
        self.supbook_self: set[int] = set()
        self.extern_names: dict[int, list[str]] = {}

    def name_at(self, idx: int) -> str:
        return self.names[idx - 1] if 0 < idx <= len(self.names) else f"NAME_{idx}"

    def sheet_of(self, ixti: int) -> str | None:
        if ixti < len(self.xti):
            first = self.xti[ixti][1]
            if 0 <= first < len(self.sheet_names):
                return self.sheet_names[first]
        return None

    def extern_name(self, ixti: int, iname: int) -> str:
        if ixti < len(self.xti):
            sb = self.xti[ixti][0]
            if sb in self.supbook_self:
                return self.name_at(iname)
            names = self.extern_names.get(sb) or []
            if 0 < iname <= len(names):
                return names[iname - 1]
        return self.name_at(iname)


# --------------------------------------------------------------------------- XLSM

_X = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_REL = "{http://schemas.openxmlformats.org/officeDocument/2006/relationships}"


def _xml(data: bytes) -> ET.Element:
    if b"<!DOCTYPE" in data[:2048] or b"<!ENTITY" in data[:4096]:
        raise ValueError("DTD in a workbook part")
    return ET.fromstring(data)


def _rels(zf: zipfile.ZipFile, part: str) -> dict[str, str]:
    folder, _, base = part.rpartition("/")
    name = f"{folder}/_rels/{base}.rels"
    out: dict[str, str] = {}
    if name not in zf.namelist():
        return out
    for r in _xml(zf.read(name)):
        tgt = r.get("Target") or ""
        if tgt.startswith("/"):
            full = tgt[1:]
        else:
            parts = (folder + "/" + tgt).split("/") if folder else tgt.split("/")
            stack: list[str] = []
            for s in parts:
                if s == "..":
                    if stack:
                        stack.pop()
                elif s and s != ".":
                    stack.append(s)
            full = "/".join(stack)
        out[r.get("Id") or ""] = full
    return out


def read_xlsx(data: bytes) -> Book:
    zf = zipfile.ZipFile(io.BytesIO(data))
    names = zf.namelist()
    if "xl/workbook.bin" in names:
        return read_xlsb(zf)
    wbpart = next((n for n in names if re.fullmatch(r"xl/workbook\d*\.xml", n)), None)
    book = Book("xlsm")
    if not wbpart:
        return book
    root = _xml(zf.read(wbpart))
    rels = _rels(zf, wbpart)
    shared: list[str] = []
    if "xl/sharedStrings.xml" in names:
        try:
            for si in _xml(zf.read("xl/sharedStrings.xml")).iter(f"{_X}si"):
                shared.append("".join(t.text or "" for t in si.iter(f"{_X}t")))
        except Exception as exc:  # noqa: BLE001  (a broken part: the cells keep their indexes)
            book.notes.append(f"sharedStrings: {exc}"[:200])
    for sh in root.iter(f"{_X}sheet"):
        part = rels.get(sh.get(f"{_REL}id") or "", "")
        kind = "macro" if "macrosheet" in part else ("worksheet" if "worksheets/" in part else "other")
        s = Sheet(sh.get("name") or "?", kind, sh.get("state") or "visible")
        book.sheets.append(s)
        if part in names and kind in ("macro", "worksheet"):
            try:
                _xlsx_cells(_xml(zf.read(part)), s, shared, book)
            except Exception as exc:  # noqa: BLE001
                book.notes.append(f"{s.name}: {exc}"[:200])
    for dn in root.iter(f"{_X}definedName"):
        nm = dn.get("name") or ""
        text = (dn.text or "").strip()
        sid = dn.get("localSheetId")
        try:
            ast = parse_text(text) if text else ("e", "#REF!")
        except FormulaError:
            ast = ("unk", text)
        key = nm.lower().replace("_xlnm.", "")
        book.names.setdefault(key, ast)
        book.name_text.setdefault(key, nm.replace("_xlnm.", ""))
        if dn.get("hidden") in ("1", "true"):
            book.hidden_names.add(key)
        if sid is not None:
            book.names.setdefault(f"{sid}!{key}", ast)
    return book


def _xlsx_cells(root: ET.Element, s: Sheet, shared: list[str], book: Book) -> None:
    masters: dict[str, tuple[int, int, Any, str]] = {}
    for c in root.iter(f"{_X}c"):
        if len(s.cells) >= MAX_CELLS:
            book.notes.append(f"{s.name}: cell limit reached")
            return
        ref = c.get("r") or ""
        m = re.fullmatch(r"([A-Za-z]{1,3})(\d+)", ref)
        if not m:
            continue
        row, col = int(m.group(2)), col_num(m.group(1))
        cell = Cell()
        t = c.get("t") or "n"
        v = c.find(f"{_X}v")
        vt = v.text if v is not None else None
        if t == "s" and vt is not None:
            try:
                cell.value = shared[int(vt)]
            except (ValueError, IndexError):
                cell.value = ""
        elif t == "inlineStr":
            cell.value = "".join(x.text or "" for x in c.iter(f"{_X}t"))
        elif t in ("str",):
            cell.value = vt or ""
        elif t == "b":
            cell.value = vt == "1"
        elif t == "e":
            cell.value = Err(vt or "#N/A")
        elif vt is not None:
            try:
                cell.value = float(vt)
            except ValueError:
                cell.value = vt
        f = c.find(f"{_X}f")
        if f is not None:
            text = f.text or ""
            if f.get("t") == "shared" and f.get("si") is not None:
                si = f.get("si") or ""
                if text:
                    masters[si] = (row, col, None, text)
                elif si in masters:
                    mr, mc, mast, mtext = masters[si]
                    if mast is None:
                        try:
                            mast = parse_text(mtext, mr, mc)
                        except FormulaError:
                            mast = ("unk", mtext)
                        masters[si] = (mr, mc, mast, mtext)
                    cell.formula = shift(mast, row - mr, col - mc)
                    cell.text = render(cell.formula)
            if text:
                cell.text = text
                try:
                    cell.formula = parse_text(text, row, col)
                except FormulaError:
                    cell.formula = ("unk", text)
        if cell.formula is not None or cell.value is not None:
            s.cells[(row, col)] = cell


# --------------------------------------------------------------------------- XLSB

def _brecords(data: bytes):
    p, n = 0, len(data)
    while p < n:
        b = data[p]
        p += 1
        rt = b & 0x7F
        if b & 0x80:
            if p >= n:
                return
            rt |= (data[p] & 0x7F) << 7
            p += 1
        size, shift_ = 0, 0
        for _ in range(4):
            if p >= n:
                return
            b = data[p]
            p += 1
            size |= (b & 0x7F) << shift_
            shift_ += 7
            if not b & 0x80:
                break
        yield rt, data[p:p + size]
        p += size


def _wstr(buf: bytes, p: int) -> tuple[str, int]:
    cch = struct.unpack_from("<I", buf, p)[0]
    p += 4
    if cch > 0x7FFFFFF or p + 2 * cch > len(buf):
        raise FormulaError("bad string")
    return buf[p:p + 2 * cch].decode("utf-16-le", "replace"), p + 2 * cch


def _formula_xlsb(buf: bytes, p: int) -> tuple[bytes, bytes]:
    cce = struct.unpack_from("<I", buf, p)[0]
    rgce = buf[p + 4:p + 4 + cce]
    q = p + 4 + cce
    cb = struct.unpack_from("<I", buf, q)[0] if q + 4 <= len(buf) else 0
    return rgce, buf[q + 4:q + 4 + cb]


def read_xlsb(zf: zipfile.ZipFile) -> Book:
    book = Book("xlsb")
    names = zf.namelist()
    rels = _rels(zf, "xl/workbook.bin")
    ctx = _PtgContext()
    ptg = _Ptg(ctx, wide=True)
    shared: list[str] = []
    if "xl/sharedStrings.bin" in names:
        for rt, rec in _brecords(zf.read("xl/sharedStrings.bin")):
            if rt == 19:
                try:
                    shared.append(_wstr(rec, 1)[0])
                except (FormulaError, struct.error):
                    shared.append("")
    parts: list[tuple[Sheet, str]] = []
    raw_names: list[tuple[str, bytes, bytes, int, int]] = []
    supbook = -1
    for rt, rec in _brecords(zf.read("xl/workbook.bin")):
        try:
            if rt == 156:                                  # BrtBundleSh
                state, _sid = struct.unpack_from("<II", rec, 0)
                rid, p = _wstr(rec, 8)
                nm, _ = _wstr(rec, p)
                part = rels.get(rid, "")
                kind = "macro" if "macrosheet" in part else ("worksheet" if "worksheets/" in part else "other")
                s = Sheet(nm, kind, {0: "visible", 1: "hidden", 2: "veryHidden"}.get(state & 3, "visible"))
                book.sheets.append(s)
                ctx.sheet_names.append(nm)
                parts.append((s, part))
            elif rt == 39:                                 # BrtName
                flags = struct.unpack_from("<I", rec, 0)[0]
                nm, p = _wstr(rec, 9)
                rgce, rgcb = _formula_xlsb(rec, p)
                ctx.names.append(nm)
                raw_names.append((nm, rgce, rgcb, flags, struct.unpack_from("<I", rec, 5)[0]))
            elif rt == 362:                                # BrtExternSheet
                cnt = struct.unpack_from("<I", rec, 0)[0]
                for i in range(min(cnt, 10000)):
                    ctx.xti.append(struct.unpack_from("<iii", rec, 4 + 12 * i))
            elif rt in (355, 357, 358, 667):               # each starts a supporting link
                supbook += 1
                if rt in (357, 358):                       # BrtSupSelf / BrtSupSame
                    ctx.supbook_self.add(supbook)
        except (struct.error, FormulaError):
            continue
    if not ctx.supbook_self:
        ctx.supbook_self.add(0)
    for s, part in parts:
        if part in names and s.kind in ("macro", "worksheet"):
            try:
                _xlsb_cells(zf.read(part), s, shared, ptg, book)
            except Exception as exc:  # noqa: BLE001
                book.notes.append(f"{s.name}: {exc}"[:200])
    for nm, rgce, rgcb, flags, _itab in raw_names:
        key = nm.lower().replace("_xlnm.", "")
        try:
            ast = ptg.parse(rgce, 1, 1, rgcb) if rgce else ("e", "#REF!")
        except (FormulaError, struct.error, IndexError):
            ast = ("unk", rgce.hex())
        book.names.setdefault(key, ast)
        book.name_text.setdefault(key, nm.replace("_xlnm.", ""))
        if flags & 1:
            book.hidden_names.add(key)
    return book


def _xlsb_cells(data: bytes, s: Sheet, shared: list[str], ptg: _Ptg, book: Book) -> None:
    row = 0
    for rt, rec in _brecords(data):
        if len(s.cells) >= MAX_CELLS:
            book.notes.append(f"{s.name}: cell limit reached")
            return
        try:
            if rt == 0:
                row = struct.unpack_from("<I", rec, 0)[0] + 1
                continue
            if rt not in (2, 3, 4, 5, 6, 7, 8, 9, 10, 11):
                continue
            col = struct.unpack_from("<I", rec, 0)[0] + 1
            cell = Cell()
            p = 8
            if rt == 2:
                cell.value = _rk(struct.unpack_from("<I", rec, p)[0])
            elif rt in (3, 11):
                cell.value = Err(_ERRORS.get(rec[p], "#ERR"))
                p += 1
            elif rt in (4, 10):
                cell.value = bool(rec[p])
                p += 1
            elif rt in (5, 9):
                cell.value = struct.unpack_from("<d", rec, p)[0]
                p += 8
            elif rt in (6, 8):
                cell.value, p = _wstr(rec, p)
            elif rt == 7:
                i = struct.unpack_from("<I", rec, p)[0]
                cell.value = shared[i] if i < len(shared) else ""
            if rt >= 8:
                rgce, rgcb = _formula_xlsb(rec, p + 2)
                try:
                    cell.formula = ptg.parse(rgce, row, col, rgcb)
                    cell.text = render(cell.formula)
                except (FormulaError, struct.error, IndexError) as exc:
                    cell.formula = ("unk", f"<{exc}>")
                    cell.text = f"<unparsed: {exc}>"
            s.cells[(row, col)] = cell
        except (struct.error, FormulaError, IndexError):
            continue


def _rk(v: int) -> float:
    if v & 2:
        num = float(v >> 2 if not v & 0x80000000 else (v >> 2) - (1 << 30))
    else:
        num = struct.unpack("<d", struct.pack("<Q", (v & 0xFFFFFFFC) << 32))[0]
    return num / 100 if v & 1 else num


# --------------------------------------------------------------------------- XLS (BIFF8)

def _workbook_stream(data: bytes) -> bytes | None:
    import olefile
    try:
        ole = olefile.OleFileIO(io.BytesIO(data))
    except Exception:  # noqa: BLE001
        return None
    try:
        for name in ("Workbook", "Book", "WORKBOOK", "BOOK"):
            if ole.exists(name):
                return ole.openstream(name).read()
    finally:
        ole.close()
    return None


def _decrypt_xls(data: bytes, book: Book) -> bytes | None:
    """BIFF8 with FILEPASS: try Excel's default password (VelvetSweatshop)."""
    try:
        import msoffcrypto
    except ImportError:
        book.notes.append("encrypted workbook (FILEPASS) and msoffcrypto-tool is missing")
        return None
    try:
        f = msoffcrypto.OfficeFile(io.BytesIO(data))
        f.load_key(password="VelvetSweatshop")
        out = io.BytesIO()
        f.decrypt(out)
        book.notes.append("decrypted with Excel's default password (VelvetSweatshop)")
        return out.getvalue()
    except Exception as exc:  # noqa: BLE001
        book.notes.append(f"encrypted workbook, default password failed: {exc}"[:200])
        return None


def _records(stream: bytes):
    p, n = 0, len(stream)
    while p + 4 <= n:
        rt, ln = struct.unpack_from("<HH", stream, p)
        yield p, rt, stream[p + 4:p + 4 + ln]
        p += 4 + ln


def _xlstr(buf: bytes, p: int, cch: int) -> tuple[str, int]:
    flags = buf[p]
    p += 1
    rich = struct.unpack_from("<H", buf, p)[0] if flags & 0x08 else 0
    p += 2 if flags & 0x08 else 0
    ext = struct.unpack_from("<I", buf, p)[0] if flags & 0x04 else 0
    p += 4 if flags & 0x04 else 0
    ln = cch * (2 if flags & 1 else 1)
    s = buf[p:p + ln].decode("utf-16-le" if flags & 1 else "latin-1", "replace")
    return s, p + ln + 4 * rich + ext


def _sst(recs: list[bytes]) -> list[str]:
    """SST with its CONTINUE records (a string may break across them)."""
    out: list[str] = []
    if not recs:
        return out
    total = struct.unpack_from("<I", recs[0], 4)[0] if len(recs[0]) >= 8 else 0
    ri, p = 0, 8
    buf = recs[0]
    while len(out) < total:
        if p >= len(buf):
            ri += 1
            if ri >= len(recs):
                break
            buf, p = recs[ri], 0
        try:
            cch = struct.unpack_from("<H", buf, p)[0]
            flags = buf[p + 2]
        except (struct.error, IndexError):
            break
        p += 3
        rich = ext = 0
        if flags & 0x08:
            rich = struct.unpack_from("<H", buf, p)[0]
            p += 2
        if flags & 0x04:
            ext = struct.unpack_from("<I", buf, p)[0]
            p += 4
        chars: list[str] = []
        left = cch
        wide = flags & 1
        while left > 0:
            avail = (len(buf) - p) // (2 if wide else 1)
            take = min(left, avail)
            ln = take * (2 if wide else 1)
            chars.append(buf[p:p + ln].decode("utf-16-le" if wide else "latin-1", "replace"))
            p += ln
            left -= take
            if left > 0:
                ri += 1
                if ri >= len(recs):
                    break
                buf = recs[ri]
                wide = buf[0] & 1
                p = 1
        out.append("".join(chars))
        skip = 4 * rich + ext
        while skip > 0:
            here = min(skip, len(buf) - p)
            p += here
            skip -= here
            if skip > 0:
                ri += 1
                if ri >= len(recs):
                    break
                buf, p = recs[ri], 0
    return out


def _old_sheets(stream: bytes, book: Book) -> Book:
    """Excel 5 / 95 (BIFF5): only the sheets are listed, its formulas have another layout that is not read."""
    for _, rt, rec in _records(stream):
        if rt == 0x000A:
            break
        if rt == 0x0085 and len(rec) >= 7:
            book.sheets.append(Sheet(rec[7:7 + rec[6]].decode("cp1252", "replace"),
                                     {0: "worksheet", 1: "macro", 2: "chart", 6: "vba"}.get(rec[5], "other"),
                                     {0: "visible", 1: "hidden", 2: "veryHidden"}.get(rec[4] & 3, "visible")))
    if any(s.kind == "macro" for s in book.sheets):
        book.notes.append(OLD_EXCEL)
    return book


def read_xls(data: bytes) -> Book:
    book = Book("xls")
    stream = _workbook_stream(data)
    if stream is None:
        book.notes.append("no Workbook stream")
        return book
    if any(rt == 0x002F for _, rt, _ in _records(stream[:4096])):
        dec = _decrypt_xls(data, book)
        if dec is None:
            return book
        stream = _workbook_stream(dec) or stream
    if len(stream) >= 6 and stream[:2] == b"\x09\x08" and stream[4:6] == b"\x00\x05":
        return _old_sheets(stream, book)
    ctx = _PtgContext()
    ptg = _Ptg(ctx, wide=False)
    bound: list[tuple[int, Sheet]] = []
    sst_recs: list[bytes] = []
    raw_names: list[tuple[str, bytes, bytes, int]] = []
    supbook = -1
    in_sst = False
    globals_end = len(stream)
    for off, rt, rec in _records(stream):
        if rt == 0x000A:                                    # EOF of the globals
            globals_end = off + 4
            break
        if rt == 0x003C and in_sst:
            sst_recs.append(rec)
            continue
        in_sst = False
        try:
            if rt == 0x0085:                                # BOUNDSHEET8
                pos, state, dt = struct.unpack_from("<IBB", rec, 0)
                cch = rec[6]
                nm, _ = _xlstr(rec, 7, cch)
                kind = {0: "worksheet", 1: "macro", 2: "chart", 6: "vba"}.get(dt, "other")
                s = Sheet(nm, kind, {0: "visible", 1: "hidden", 2: "veryHidden"}.get(state & 3, "visible"))
                book.sheets.append(s)
                ctx.sheet_names.append(nm)
                bound.append((pos, s))
            elif rt == 0x00FC:
                sst_recs = [rec]
                in_sst = True
            elif rt == 0x0018:                              # NAME (Lbl)
                grbit, _key, cch, cce = struct.unpack_from("<HBBH", rec, 0)
                if grbit & 0x20:
                    flags = rec[14]
                    code = rec[15] if not flags & 1 else struct.unpack_from("<H", rec, 15)[0]
                    nm = _BUILTIN_NAMES.get(code, f"builtin_{code}")
                    p = 15 + cch * (2 if flags & 1 else 1)
                else:
                    nm, p = _xlstr(rec, 14, cch)
                ctx.names.append(nm)
                raw_names.append((nm, rec[p:p + cce], rec[p + cce:], grbit))
            elif rt == 0x01AE:                              # SUPBOOK
                supbook += 1
                if len(rec) == 4 and rec[2:4] == b"\x01\x04":
                    ctx.supbook_self.add(supbook)
            elif rt == 0x0023:                              # EXTERNNAME
                try:
                    cch = rec[6]
                    nm, _ = _xlstr(rec, 7, cch)
                except (IndexError, struct.error):
                    nm = "?"
                ctx.extern_names.setdefault(supbook, []).append(nm)
            elif rt == 0x0017:                              # EXTERNSHEET
                cnt = struct.unpack_from("<H", rec, 0)[0]
                for i in range(cnt):
                    ctx.xti.append(struct.unpack_from("<HHH", rec, 2 + 6 * i))
        except (struct.error, IndexError):
            continue
    del globals_end
    shared = _sst(sst_recs)
    for pos, s in bound:
        if s.kind in ("macro", "worksheet"):
            try:
                _xls_sheet(stream, pos, s, shared, ptg, book)
            except Exception as exc:  # noqa: BLE001
                book.notes.append(f"{s.name}: {exc}"[:200])
    for nm, rgce, rgcb, grbit in raw_names:
        key = nm.lower().replace("_xlnm.", "")
        try:
            ast = ptg.parse(rgce, 1, 1, rgcb) if rgce else ("e", "#REF!")
        except (FormulaError, struct.error, IndexError):
            ast = ("unk", rgce.hex())
        book.names.setdefault(key, ast)
        book.name_text.setdefault(key, nm)
        if grbit & 1:
            book.hidden_names.add(key)
    return book


def _xls_sheet(stream: bytes, pos: int, s: Sheet, shared: list[str], ptg: _Ptg, book: Book) -> None:
    shrfmla: dict[tuple[int, int], tuple[int, int, int, int, bytes, bytes]] = {}
    pending: Cell | None = None
    expcells: list[tuple[int, int, Cell, int, int]] = []
    depth = 0
    for _off, rt, rec in _records(stream[pos:]):
        if rt == 0x0809:
            depth += 1
            continue
        if rt == 0x000A:
            depth -= 1
            if depth <= 0:
                break
            continue
        if len(s.cells) >= MAX_CELLS:
            book.notes.append(f"{s.name}: cell limit reached")
            break
        try:
            if rt == 0x0207 and pending is not None:        # STRING after a FORMULA
                cch = struct.unpack_from("<H", rec, 0)[0]
                pending.value, _ = _xlstr(rec, 2, cch)
                pending = None
                continue
            pending = None
            if rt == 0x0006:                                # FORMULA
                row, col = struct.unpack_from("<HH", rec, 0)
                row, col = row + 1, col + 1
                cell = Cell()
                val = rec[6:14]
                if val[6:8] == b"\xff\xff":
                    kind = val[0]
                    if kind == 0:
                        pending = cell
                    elif kind == 1:
                        cell.value = bool(val[2])
                    elif kind == 2:
                        cell.value = Err(_ERRORS.get(val[2], "#ERR"))
                    else:
                        cell.value = ""
                else:
                    cell.value = struct.unpack("<d", val)[0]
                cce = struct.unpack_from("<H", rec, 20)[0]
                rgce, rgcb = rec[22:22 + cce], rec[22 + cce:]
                if rgce[:1] == b"\x01":
                    mr, mc = struct.unpack_from("<HH", rgce, 1)
                    expcells.append((row, col, cell, mr + 1, mc + 1))
                else:
                    try:
                        cell.formula = ptg.parse(rgce, row, col, rgcb)
                        cell.text = render(cell.formula)
                    except (FormulaError, struct.error, IndexError) as exc:
                        cell.formula = ("unk", f"<{exc}>")
                        cell.text = f"<unparsed: {exc}>"
                s.cells[(row, col)] = cell
            elif rt == 0x04BC:                              # SHRFMLA
                r1, r2, c1, c2 = struct.unpack_from("<HHBB", rec, 0)
                cce = struct.unpack_from("<H", rec, 8)[0]
                shrfmla[(r1 + 1, c1 + 1)] = (r1 + 1, r2 + 1, c1 + 1, c2 + 1, rec[10:10 + cce], rec[10 + cce:])
            elif rt == 0x00FD:                              # LABELSST
                row, col, _x, i = struct.unpack_from("<HHHI", rec, 0)
                s.cells[(row + 1, col + 1)] = Cell(shared[i] if i < len(shared) else "")
            elif rt == 0x0204:                              # LABEL
                row, col, _x, cch = struct.unpack_from("<HHHH", rec, 0)
                s.cells[(row + 1, col + 1)] = Cell(_xlstr(rec, 8, cch)[0])
            elif rt == 0x0203:                              # NUMBER
                row, col, _x, v = struct.unpack_from("<HHHd", rec, 0)
                s.cells[(row + 1, col + 1)] = Cell(v)
            elif rt == 0x027E:                              # RK
                row, col, _x, v = struct.unpack_from("<HHHI", rec, 0)
                s.cells[(row + 1, col + 1)] = Cell(_rk(v))
            elif rt == 0x00BD:                              # MULRK
                row, col = struct.unpack_from("<HH", rec, 0)
                n = (len(rec) - 6) // 6
                for i in range(n):
                    v = struct.unpack_from("<I", rec, 4 + 6 * i + 2)[0]
                    s.cells[(row + 1, col + 1 + i)] = Cell(_rk(v))
            elif rt == 0x0205:                              # BOOLERR
                row, col, _x, v, is_err = struct.unpack_from("<HHHBB", rec, 0)
                s.cells[(row + 1, col + 1)] = Cell(Err(_ERRORS.get(v, "#ERR")) if is_err else bool(v))
        except (struct.error, IndexError):
            continue
    for row, col, cell, mr, mc in expcells:
        sh = shrfmla.get((mr, mc))
        if not sh:
            cell.formula = ("unk", f"<shared formula at {a1(mr, mc)} missing>")
            cell.text = cell.formula[1]
            continue
        try:
            cell.formula = ptg.parse(sh[4], row, col, sh[5])
            cell.text = render(cell.formula)
        except (FormulaError, struct.error, IndexError) as exc:
            cell.formula = ("unk", f"<{exc}>")
            cell.text = f"<unparsed: {exc}>"


# --------------------------------------------------------------------------- entry

def read(path_or_data: Path | bytes) -> Book | None:
    """The workbook as a :class:`Book`, or None when it is not Excel."""
    data = path_or_data if isinstance(path_or_data, bytes) else Path(path_or_data).read_bytes()
    if data[:4] == b"PK\x03\x04":
        try:
            return read_xlsx(data)
        except zipfile.BadZipFile:
            return None
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        if b"E\x00n\x00c\x00r\x00y\x00p\x00t\x00e\x00d\x00P\x00a\x00c\x00k\x00a\x00g\x00e" in data:
            probe = Book("xlsm")                           # OOXML encrypted with the default password
            dec = _decrypt_xls(data, probe)
            if dec and dec[:4] == b"PK\x03\x04":
                book = read_xlsx(dec)
                book.notes = probe.notes + book.notes
                return book
            return probe
        return read_xls(data)
    return None
