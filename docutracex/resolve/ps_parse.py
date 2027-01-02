"""PowerShell: tokens and syntax tree of the subset loaders are written in.

Not a full PowerShell grammar: enough to follow what a loader computes — variables,
here-strings, functions with parameters, .NET calls, operators (``-bxor``, ``-join``, ``-f``,
``-replace``…), loops and conditions, pipelines, script blocks and commands whose name is
computed (``& ("Inv"+"oke-Expression")``). Whatever it cannot parse becomes an ``unknown``
statement and the rest of the script is still read.

The tree is plain tuples: ``(kind, line, *fields)``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

KEYWORDS = {"if", "elseif", "else", "while", "do", "until", "for", "foreach", "in", "switch", "function",
            "filter", "param", "return", "break", "continue", "throw", "try", "catch", "finally", "trap",
            "begin", "process", "end", "exit", "class", "using", "dynamicparam"}

OPERATORS = {
    "and", "or", "xor", "not", "band", "bor", "bxor", "bnot", "shl", "shr", "join", "split", "isplit", "csplit",
    "replace", "ireplace", "creplace", "f", "eq", "ne", "gt", "ge", "lt", "le", "ieq", "ine", "igt", "ige", "ilt",
    "ile", "ceq", "cne", "cgt", "cge", "clt", "cle", "like", "notlike", "ilike", "clike", "match", "notmatch",
    "imatch", "cmatch", "cnotmatch", "cnotlike", "cnotcontains", "cin", "cnotin", "contains", "notcontains", "icontains", "ccontains", "in", "notin", "is", "isnot", "as",
}
CMP_OPS = OPERATORS - {"and", "or", "xor", "not", "band", "bor", "bxor", "bnot", "shl", "shr", "f"}
# the spellings that change nothing: -inotmatch is -notmatch
_SAME_OP = {"i" + x: x for x in ("notmatch", "notlike", "notcontains", "in", "notin")}
BIT_OPS = {"band", "bor", "bxor", "shl", "shr"}


@dataclass
class Tok:
    kind: str           # VAR STR XSTR NUM NUMLIST TYPE WORD PARAM OP PUNCT NL EOF
    value: Any
    line: int
    sp: bool            # whitespace before it
    pos: int = 0


class ParseError(Exception):
    pass


_WS = re.compile(r"[ \t\f\v\u00a0\ufeff]+|`\r?\n")       # a backtick at the end of a line continues it
_COMMENT = re.compile(r"#[^\r\n]*")
_BLOCK_COMMENT = re.compile(r"<#.*?#>", re.S)
_NL = re.compile(r"\r?\n|\r")
_HERE = re.compile(r"@(['\"])[ \t]*\r?\n(.*?)\r?\n[ \t]*\1@", re.S)
_VAR = re.compile(r"\$(?:\{(?P<b>(?:`.|[^}`])+)\}|(?P<n>(?:[A-Za-z_][\w]*:)?[A-Za-z_\d?^$][\w]*|[?^$_]))")
_REDIRECT = re.compile(r"([1-6*])?>{1,2}(&[12])?")
_SPLAT = re.compile(r"@((?:[A-Za-z_]\w*:)?[A-Za-z_]\w*)")
_NUM = re.compile(r"(?:0[xX][0-9A-Fa-f]+|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?:[uU]?[lLyYsS]|[uUnN]|[dD])?(?:[kK][bB]|[mM][bB]|[gG][bB])?(?![\w])")
_NUMLIST = re.compile(r"(?:-?(?:0[xX][0-9A-Fa-f]+|\d{1,10})\s*,\s*(?:`?\r?\n\s*)?){31,}-?(?:0[xX][0-9A-Fa-f]+|\d{1,10})(?![\w.])")
_ATTRIBUTE = re.compile(r"\[\s*(?:Parameter|Validate\w*|Alias|Allow\w*|CmdletBinding|OutputType|SupportsWildcards|"
                        r"PSDefaultValue|Diagnostics\.CodeAnalysis\.\w+|System\.\w+Attribute)\s*\((?:[^()]|\([^()]*\))*\)\s*\]",
                        re.I)
_FROM_PIPE = re.compile(r"(?i)ValueFromPipeline(?:ByPropertyName)?\b(?!\s*=\s*\$false)")
_TYPE = re.compile(r"\[\s*([A-Za-z_][\w.`]*(?:\s*\[(?:[\w.,\s]|\[(?:[\w.,\s]|\[[\w.,\s]*\])*\])*\])*)\s*\]")
_MEMBER = re.compile(r"[A-Za-z_\u0080-\uffff](?:`?\w)*")
_WORD = re.compile(r"[A-Za-z_\u0080-\uffff](?:`(?=[\w-])|[\w\-\u0080-\uffff])*(?:\.[A-Za-z]\w*)*|[?%]")
_PATH_CMD = re.compile(r"(?:\.{1,2}[\\/]|~[\\/]|[A-Za-z]:[\\/]|\\\\[\w.-]+\\)[^\s;|&(){}\"'`,<>$]+")   # a file run by its path, unquoted
_DASHWORD = re.compile(r"-([A-Za-z][\w]*)(:)?")
_PUNCT = ("??=", "??", "?.", "+=", "-=", "*=", "/=", "%=", "++", "--", "..", "::", "$(", "@(", "@{", "&&", "||", "2>&1", "2>", ">>",
          "=", "+", "-", "*", "/", "%", "(", ")", "{", "}", "[", "]", ",", ";", ".", "|", "&", "!", ">", "<", "@")
_KEYWORDS_BEFORE_VALUE = {"static", "hidden", "catch", "trap", "return", "throw", "exit", "in", "else", "elseif", "if", "while", "foreach", "switch", "until"}
_VALUE_END = {"VAR", "STR", "XSTR", "NUM", "NUMLIST", "TYPE"}


def _after_member_dot(out: list[Any]) -> bool:
    """``$x.`` / ``(…).a.`` / ``[int]::``: the word that follows is a member, and ``$x.Length-1`` a subtraction. Not in
    an unquoted argument (``www.a-b.example``), whose first part is a word."""
    if not out or out[-1].kind != "PUNCT" or out[-1].value not in (".", "::"):
        return False
    if out[-1].value == "::":
        return True
    k = len(out) - 2
    while k >= 1 and out[k].kind == "WORD" and out[k - 1].kind == "PUNCT" and out[k - 1].value in (".", "::") and not out[k].sp:
        if out[k - 1].value == "::":
            return True
        k -= 2
    return k >= 0 and not out[k + 1].sp and (out[k].kind in _VALUE_END or (out[k].kind == "PUNCT" and out[k].value in (")", "]", "}")))


def _num_value(t: str) -> int | float:
    s = t.lower()
    mult = 1
    for suf, m in (("kb", 1024), ("mb", 1024 ** 2), ("gb", 1024 ** 3)):
        if s.endswith(suf):
            s, mult = s[:-2], m
    s = s.rstrip("luysn" if s.startswith("0x") else "ldusyn")             # (the d of 0x4d is a digit)
    v: int | float = int(s, 16) if s.startswith("0x") else (float(s) if any(c in s for c in ".e") and not s.startswith("0x") else int(s))
    return v * mult


def tokenize(code: str) -> list[Tok]:
    out: list[Tok] = []
    i, n, line = 0, len(code), 1
    sp = True
    while i < n:
        m = _WS.match(code, i)
        if m:
            line += m.group(0).count("\n")
            i, sp = m.end(), True
            continue
        c = code[i]
        if code.startswith("<#", i):
            m = _BLOCK_COMMENT.match(code, i)
            end = m.end() if m else n
            line += code.count("\n", i, end)
            i, sp = end, True
            continue
        if c == "#":
            m = _COMMENT.match(code, i)
            i = m.end()
            continue
        m = _NL.match(code, i)
        if m:
            out.append(Tok("NL", None, line, sp, i))
            line += 1
            i, sp = m.end(), True
            continue
        start_line = line
        if c == "@" and i + 1 < n and code[i + 1] in "'\"":
            m = _HERE.match(code, i)
            if m:
                out.append(Tok("STR" if m.group(1) == "'" else "XSTR", m.group(2), start_line, sp, i))
                line += m.group(0).count("\n")
                i, sp = m.end(), False
                continue
        if c == "@" and sp and (m := _SPLAT.match(code, i)):          # @params: a splatted variable
            out.append(Tok("SPLAT", m.group(1), line, sp, i))
            i, sp = m.end(), False
            continue
        if c == "'" or c in "\u2018\u2019":
            j = i + 1
            buf = []
            while j < n:
                if code[j] in "'\u2018\u2019":
                    if j + 1 < n and code[j + 1] in "'\u2018\u2019":
                        buf.append("'")
                        j += 2
                        continue
                    break
                buf.append(code[j])
                j += 1
            s = "".join(buf)
            out.append(Tok("STR", s, start_line, sp, i))
            line += s.count("\n")
            i, sp = j + 1, False
            continue
        if c == '"' or c in "\u201c\u201d":
            j = i + 1
            while j < n:
                if code[j] == "`" and j + 1 < n:
                    j += 2
                    continue
                if code[j] in '"\u201c\u201d':
                    if j + 1 < n and code[j + 1] in '"\u201c\u201d':
                        j += 2
                        continue
                    break
                if code.startswith("${", j) and (v := _VAR.match(code, j)):           # ${$(}: a name with a parenthesis
                    j = v.end()
                    continue
                if code[j] == "$" and j + 1 < n and code[j + 1] == "(":
                    depth, j = 1, j + 2
                    while j < n and depth:
                        depth += {"(": 1, ")": -1}.get(code[j], 0)
                        j += 1
                    continue
                j += 1
            s = code[i + 1:j]
            out.append(Tok("XSTR", s, start_line, sp, i))
            line += s.count("\n")
            i, sp = j + 1, False
            continue
        if c == "$" and not code.startswith("$(", i):
            m = _VAR.match(code, i)
            if m:
                out.append(Tok("VAR", re.sub(r"`(.)", r"\1", m.group("b")) if m.group("b") else m.group("n"), line, sp, i))
                i, sp = m.end(), False
                continue
        if (sp or c == ">") and (m := _REDIRECT.match(code, i)):
            out.append(Tok("PUNCT", "2>&1" if m.group(2) else m.group(0) if m.group(0) in (">", ">>") else "2>", line, sp, i))
            i, sp = m.end(), True
            continue
        if c.isdigit() or (c == "-" and i + 1 < n and code[i + 1].isdigit() and (
                not out or out[-1].kind in ("OP", "NL")
                or (out[-1].kind == "PUNCT" and out[-1].value in ("(", ",", "=", "@(", "[", "..", "+", "*", "/", "%", "{", ";")))):
            m = _NUMLIST.match(code, i)
            if m:
                vals = [int(x, 16) if x.lower().lstrip("-").startswith("0x") else int(x)
                        for x in re.findall(r"-?0[xX][0-9A-Fa-f]+|-?\d+", m.group(0))]
                out.append(Tok("NUMLIST", vals, line, sp, i))
                line += m.group(0).count("\n")
                i, sp = m.end(), False
                continue
            m = _NUM.match(code, i + 1 if c == "-" else i)
            if m:
                v = _num_value(m.group(0))
                out.append(Tok("NUM", -v if c == "-" else v, line, sp, i))
                i, sp = m.end(), False
                continue
            m = re.compile(r"\d+[A-Za-z_]\w*").match(code, i)
            if m:                                           # Set 3zMn …: a name that starts with a digit
                out.append(Tok("WORD", m.group(0), line, sp, i))
                i, sp = m.end(), False
                continue
        if c == "[":
            prev = out[-1] if out else None
            value_before = prev is not None and not prev.sp and prev.kind != "TYPE" and (prev.kind in _VALUE_END or (prev.kind == "PUNCT" and prev.value in (")", "]", "}")) or (prev.kind == "WORD" and prev.value.lower() not in _KEYWORDS_BEFORE_VALUE))
            if not value_before:
                m = _ATTRIBUTE.match(code, i)
                if m:                                   # [Parameter(Mandatory)]: says nothing about values
                    if _FROM_PIPE.search(m.group(0)):   # …but for this one: the parameter takes what is piped
                        out.append(Tok("ATTR", "pipeline", line, sp, i))
                    line += m.group(0).count("\n")
                    i, sp = m.end(), True
                    continue
                m = _TYPE.match(code, i)
                if m and not re.fullmatch(r"\d+", m.group(1)):
                    out.append(Tok("TYPE", m.group(1).replace("`", "").replace(" ", ""), line, sp, i))
                    i, sp = m.end(), False
                    continue
        if c == "-" or c in "\u2013\u2014":
            m = _DASHWORD.match(code, i) if c == "-" else _DASHWORD.match("-" + code[i + 1:], 0)
            if m:
                w = m.group(1).lower()
                w = _SAME_OP.get(w, w)
                end = i + len(m.group(0)) - (0 if c == "-" else 0)
                if w in OPERATORS:
                    out.append(Tok("OP", w, line, sp, i))
                else:
                    out.append(Tok("PARAM", m.group(1), line, sp, i))
                i, sp = end, False
                continue
        if c in "%?" and (not out or out[-1].kind == "NL" or (out[-1].kind == "PUNCT" and out[-1].value in ("|", ";", "{", "("))) \
                and (i + 1 >= n or code[i + 1] in " \t{"):
            out.append(Tok("WORD", c, line, sp, i))          # ForEach-Object / Where-Object aliases
            i, sp = i + 1, False
            continue
        if (c in ".~\\" or c.isalpha()) and (not out or out[-1].kind == "NL" or (
                out[-1].kind == "PUNCT" and out[-1].value in ("&", ".", ";", "|", "{", "(", "&&", "||", "$("))):
            m = _PATH_CMD.match(code, i)
            if m and (sp or not out or out[-1].value != "."):
                out.append(Tok("WORD", m.group(0), line, sp, i))
                i, sp = m.end(), False
                continue
        if c.isalpha() or c == "_" or ord(c) > 0x7F:
            m = (_MEMBER if not sp and _after_member_dot(out) else _WORD).match(code, i)
            if m:
                w = m.group(0)
                # a word followed by .member is a type or a call target, keep the dot out
                if "." in w and not re.match(r"(?i)[a-z_][\w`-]*\.(?:exe|dll|ps1|bat|cmd|vbs|js|txt)$", w):
                    w = w.split(".", 1)[0]
                out.append(Tok("WORD", w, line, sp, i))           # backticks kept: resolve_name drops them
                i, sp = i + len(w), False
                continue
        for p in _PUNCT:
            if code.startswith(p, i):
                out.append(Tok("PUNCT", p, line, sp, i))
                i, sp = i + len(p), False
                break
        else:
            out.append(Tok("PUNCT", c, line, sp, i))
            i, sp = i + 1, False
    out.append(Tok("EOF", None, line, True, n))
    return out


# --- parser ---------------------------------------------------------------------------
_ASSIGN = {"??=", "=", "+=", "-=", "*=", "/=", "%="}
_STMT_END = {";", "}", ")"}
_LOOPS = ("foreach", "for", "while", "do", "switch")
_VALUE_STMTS = ("if", "switch", "foreach", "for", "while", "do", "try")
MAX_MEMBERS = 5000                   # of one class: more is not a class


_USING = re.compile(r"(?i)using\s+namespace\s+([\w.]+)")


class Parser:
    def __init__(self, toks: list[Tok], code: str = "") -> None:
        self.t = toks
        self.i = 0
        self.past = 0
        self.code = code

    # -- helpers ------------------------------------------------------------------------
    @property
    def cur(self) -> Tok:
        if self.i >= len(self.t):                        # past the end: still the end, but not for ever
            over, self.i = self.i - len(self.t), len(self.t) - 1
            self.past += 1
            if self.past > 200 or over > 200:
                self.past = 0
                raise ParseError("the script ends in the middle of something")
        return self.t[self.i]

    def peek(self, k: int = 1) -> Tok:
        return self.t[min(self.i + k, len(self.t) - 1)]

    def is_(self, kind: str, value: Any = None, tok: Tok | None = None) -> bool:
        t = tok or self.cur
        if t.kind != kind:
            return False
        if value is None:
            return True
        if isinstance(value, (set, tuple, frozenset)):
            return (t.value.lower() if isinstance(t.value, str) else t.value) in value
        return (t.value.lower() if isinstance(t.value, str) and kind == "WORD" else t.value) == value

    def eat(self, kind: str, value: Any = None) -> Tok:
        if not self.is_(kind, value):
            raise ParseError(f"line {self.cur.line}: expected {value or kind}, found {self.cur.value!r}")
        t = self.cur
        self.i += 1
        return t

    def accept(self, kind: str, value: Any = None) -> Tok | None:
        if self.is_(kind, value):
            t = self.cur
            self.i += 1
            return t
        return None

    def skip_nl(self) -> None:
        while self.cur.kind == "NL" or self.is_("PUNCT", ";"):
            self.i += 1

    def skip_newlines_only(self) -> None:
        while self.cur.kind == "NL":
            self.i += 1

    # -- statements ------------------------------------------------------------------------
    def program(self) -> list:
        body = self.statements(top=True)
        return body

    def statements(self, top: bool = False) -> list:
        out = []
        while True:
            self.skip_nl()
            if self.cur.kind == "EOF" or (not top and self.is_("PUNCT", "}")) or self.is_("PUNCT", ")"):
                if top and self.is_("PUNCT", (")", "}")):
                    self.i += 1                          # stray closer at top level: skip it
                    continue
                break
            start = self.i
            try:
                st = self.statement()
            except (ParseError, RecursionError, IndexError) as exc:
                self.i = max(self.i, start + 1)
                self._recover()
                st = ("unknown", self.t[start].line, str(exc))
            if st is not None:
                out.append(st)
        return out

    def _recover(self) -> None:
        depth = 0
        while self.cur.kind != "EOF":
            if self.is_("PUNCT", ("{", "(", "@(", "$(", "@{")):
                depth += 1
            elif self.is_("PUNCT", ("}", ")")):
                if depth == 0:
                    return
                depth -= 1
            elif depth == 0 and (self.cur.kind == "NL" or self.is_("PUNCT", ";")):
                return
            self.i += 1

    def block(self) -> list:
        self.skip_newlines_only()
        self.eat("PUNCT", "{")
        body = self.statements()
        self.eat("PUNCT", "}")
        return body

    def statement(self) -> Any:
        t = self.cur
        line = t.line
        if self.is_("PUNCT", ":") and self.is_("WORD", None, self.peek()) and not self.peek().sp:      # :outer foreach (…)
            self.i += 2
            self.skip_newlines_only()
            return ("label", line, str(self.t[self.i - 1].value).lower() if self.t[self.i - 1].kind == "WORD" else "", self.statement())
        if self.is_("PUNCT", "[") and self.is_("WORD", None, self.peek()):          # [Some.Attribute(…)] over what follows
            self._skip_brackets()
            return None
        if (t.kind == "WORD" and t.value.lower() in ("class", "enum") and self.peek().kind == "WORD"
                and self._opens_class(self.i + 2)):
            return self.class_stmt() if t.value.lower() == "class" else self.enum_stmt()
        if t.kind == "WORD" and t.value.lower() in KEYWORDS and not self.is_("PUNCT", "-", self.peek()):
            kw = t.value.lower()
            if kw in ("function", "filter"):
                self.i += 1
                name = self.cur.value
                self.i += 1
                if self.is_("PUNCT", ":") and self.peek().kind == "WORD":           # function global:x
                    name = self.peek().value
                    self.i += 2
                params = []
                if self.is_("PUNCT", "("):
                    self.i += 1
                    params = self.param_list(")")
                body = self.block()
                params = params or self._body_params(body)
                body = [s for s in body if s[0] != "param"]
                if kw == "filter" and not any(s[0] == "block" for s in body):
                    body = [("block", line, body, "process")]
                return ("function", line, str(name), params, body)
            if kw == "param":
                self.i += 1
                self.skip_newlines_only()
                self.eat("PUNCT", "(")
                return ("param", line, self.param_list(")"))
            if kw == "if":
                return self.if_stmt()
            if kw == "while":
                self.i += 1
                self.eat("PUNCT", "(")
                cond = self.condition()
                self.skip_newlines_only()
                self.eat("PUNCT", ")")
                return ("while", line, cond, self.block())
            if kw == "do":
                self.i += 1
                body = self.block()
                self.skip_newlines_only()
                until = self.accept("WORD", "until") is not None
                if not until:
                    self.eat("WORD", "while")
                self.eat("PUNCT", "(")
                cond = self.condition()
                self.eat("PUNCT", ")")
                return ("do", line, body, cond, until)
            if kw == "for":
                self.i += 1
                self.eat("PUNCT", "(")
                init = None if self.is_("PUNCT", ";") else self.pipeline_stmt()
                self.accept("PUNCT", ";")
                cond = None if self.is_("PUNCT", ";") else self.pipeline()
                self.accept("PUNCT", ";")
                step = None if self.is_("PUNCT", ")") else self.pipeline_stmt()
                self.eat("PUNCT", ")")
                return ("for", line, init, cond, step, self.block())
            if kw == "foreach":
                self.i += 1
                self.eat("PUNCT", "(")
                var = self.eat("VAR").value
                self.eat("WORD", "in")
                seq = self.pipeline()
                self.eat("PUNCT", ")")
                return ("foreach", line, var, seq, self.block())
            if kw == "switch":
                return self.switch_stmt()
            if kw == "try":
                self.i += 1
                body = self.block()
                catches, fin = [], []
                while True:
                    self.skip_newlines_only()
                    if self.accept("WORD", "catch"):
                        types = self._types()
                        catches.append((types, self.block()))
                    elif self.accept("WORD", "finally"):
                        fin = self.block()
                    else:
                        break
                return ("try", line, body, catches, fin)
            if kw == "trap":
                self.i += 1
                types = self._types()
                return ("trap", line, types, self.block())
            if kw in ("return", "throw", "exit"):
                self.i += 1
                val = None if self.cur.kind in ("NL", "EOF") or self.is_("PUNCT", tuple(_STMT_END)) else self.pipeline()
                return (kw, line, val)
            if kw in ("break", "continue"):
                self.i += 1
                label = None
                if self.cur.kind == "WORD" and self.cur.sp and self.cur.value.lower() not in KEYWORDS:
                    label = self.cur.value.lower()
                    self.i += 1
                return (kw, line, label)
            if kw in ("begin", "process", "end") and self.is_("PUNCT", "{", self.peek()):
                self.i += 1
                return ("block", line, self.block(), kw)
            if kw == "using":
                m = _USING.match(self.code, t.pos)
                self._recover()
                return ("using", line, m.group(1)) if m else None
            if kw in ("class", "dynamicparam"):
                self._recover()
                return None
        return self.pipeline_stmt()

    def _types(self) -> list[str]:
        """The types of a ``catch`` / ``trap``: ``[IO.IOException], [Net.WebException]``."""
        out = []
        while self.cur.kind == "TYPE" or self.is_("PUNCT", ","):
            if self.cur.kind == "TYPE":
                out.append(self.cur.value)
            self.i += 1
            self.skip_newlines_only()
        return out

    # -- classes and enums ----------------------------------------------------------------------
    def _opens_class(self, j: int) -> bool:
        while j < len(self.t) and self.t[j].kind == "NL":
            j += 1
        return j < len(self.t) and self.t[j].kind == "PUNCT" and self.t[j].value in ("{", ":")

    def _skip_brackets(self) -> None:
        """An attribute the tokenizer kept in pieces: ``[DllImport("x.dll")]``."""
        depth = 0
        while self.cur.kind != "EOF":
            if self.is_("PUNCT", "["):
                depth += 1
            elif self.is_("PUNCT", "]"):
                depth -= 1
                if depth <= 0:
                    self.i += 1
                    return
            self.i += 1

    def class_stmt(self) -> Any:
        """``("class", line, name, bases, members)``; a member is ``("prop", name, type, default, static)`` or
        ``("method", name, params, body, static, base arguments)``."""
        line = self.cur.line
        self.i += 1
        name = str(self.eat("WORD").value)
        bases: list[str] = []
        self.skip_newlines_only()
        if self.accept("PUNCT", ":"):
            while self.cur.kind not in ("EOF",) and not self.is_("PUNCT", "{"):
                if self.cur.kind == "WORD":
                    word = str(self.cur.value)
                    self.i += 1
                    while self.is_("PUNCT", ".") and self.peek().kind == "WORD":     # System.IO.Stream
                        word += "." + str(self.peek().value)
                        self.i += 2
                    bases.append(word)
                    continue
                self.i += 1
        self.eat("PUNCT", "{")
        members: list = []
        while True:
            self.skip_nl()
            if self.accept("PUNCT", "}"):
                break
            if self.cur.kind == "EOF" or len(members) > MAX_MEMBERS:
                raise ParseError(f"line {line}: the class {name} does not end")
            static, typ = False, None
            while True:
                self.skip_newlines_only()
                if self.is_("WORD", ("static", "hidden")):
                    static = static or self.is_("WORD", "static")
                    self.i += 1
                elif self.cur.kind == "TYPE":
                    typ = self.cur.value
                    self.i += 1
                elif self.cur.kind == "ATTR":
                    self.i += 1
                elif self.is_("PUNCT", "["):
                    self._skip_brackets()
                else:
                    break
            if self.cur.kind == "VAR":
                var = str(self.eat("VAR").value)
                default = None
                if self.accept("PUNCT", "="):
                    self.skip_newlines_only()
                    default = self._rhs()
                members.append(("prop", var, typ, default, static))
            elif self.cur.kind == "WORD" and self.is_("PUNCT", "(", self.peek()):
                mname = str(self.cur.value)
                self.i += 2
                params = self.param_list(")")
                self.skip_newlines_only()
                base = None
                if self.accept("PUNCT", ":"):
                    self.skip_newlines_only()
                    self.eat("WORD", "base")
                    base = self.call_args()
                members.append(("method", mname, params, self.block(), static, base))
            else:
                raise ParseError(f"line {self.cur.line}: a member of {name} expected, found {self.cur.value!r}")
        return ("class", line, name, bases, members)

    def enum_stmt(self) -> Any:
        line = self.cur.line
        self.i += 1
        name = str(self.eat("WORD").value)
        self.skip_newlines_only()
        if self.accept("PUNCT", ":"):
            self.i += 1
            self.skip_newlines_only()
        self.eat("PUNCT", "{")
        items: list = []
        while True:
            self.skip_nl()
            if self.accept("PUNCT", "}"):
                return ("enum", line, name, items)
            if len(items) > MAX_MEMBERS:
                raise ParseError(f"line {line}: the enum {name} does not end")
            item = str(self.eat("WORD").value)
            items.append((item, self.pipeline() if self.accept("PUNCT", "=") else None))

    def _body_params(self, body: list) -> list:
        for s in body:
            if s[0] == "param":
                return s[2]
        return []

    def param_list(self, close: str) -> list:
        params = []
        while True:
            self.skip_nl()
            if self.accept("PUNCT", close):
                break
            typ, piped = None, False
            while self.cur.kind in ("TYPE", "ATTR") or self.is_("PUNCT", "["):
                if self.cur.kind == "PUNCT":
                    self._skip_brackets()
                    self.skip_newlines_only()
                    continue
                if self.cur.kind == "ATTR":
                    piped = True
                    self.i += 1
                    self.skip_newlines_only()
                    continue
                v = self.cur.value
                self.i += 1
                if self.is_("PUNCT", "("):                      # [Parameter(Mandatory)]
                    self._skip_group()
                    continue
                if not v.lower().startswith(("parameter", "validate", "alias", "allow", "cmdletbinding")):
                    typ = v
                self.skip_newlines_only()
            if self.cur.kind == "VAR":
                name = self.eat("VAR").value
                default = None
                if self.accept("PUNCT", "="):
                    default = self.expr(no_comma=True)
                params.append((name, typ, default, piped))
            elif self.cur.kind == "EOF":
                break
            elif not self.accept("PUNCT", ","):
                self.i += 1
        return params

    def _skip_group(self) -> None:
        depth = 0
        while self.cur.kind != "EOF":
            if self.is_("PUNCT", ("(", "@(", "$(")):
                depth += 1
            elif self.is_("PUNCT", ")"):
                depth -= 1
                if depth == 0:
                    self.i += 1
                    return
            self.i += 1

    def condition(self) -> Any:
        """What an ``if`` / ``while`` looks at: also an assignment, ``if ($x = Get-It) { … }``."""
        self.skip_newlines_only()
        return self._paren_inner()

    def if_stmt(self) -> Any:
        line = self.cur.line
        self.i += 1
        branches = []
        self.eat("PUNCT", "(")
        cond = self.condition()
        self.skip_newlines_only()
        self.eat("PUNCT", ")")
        branches.append((cond, self.block()))
        els = None
        while True:
            save = self.i
            self.skip_newlines_only()
            if self.accept("WORD", "elseif"):
                self.eat("PUNCT", "(")
                c = self.condition()
                self.skip_newlines_only()
                self.eat("PUNCT", ")")
                branches.append((c, self.block()))
            elif self.accept("WORD", "else"):
                els = self.block()
                break
            else:
                self.i = save
                break
        return ("if", line, branches, els)

    def switch_stmt(self) -> Any:
        line = self.cur.line
        self.i += 1
        flags = set()
        while self.cur.kind == "PARAM":
            flags.add(self.cur.value.lower())
            self.i += 1
        if "file" in flags and not self.is_("PUNCT", "("):           # switch -File <path> { … }
            subj: Any = ("command", line, ("str", line, "Get-Content"), [self.cmd_arg()], None)
        else:
            self.eat("PUNCT", "(")
            subj = self.pipeline()
            self.skip_newlines_only()
            self.eat("PUNCT", ")")
            if "file" in flags:
                subj = ("command", line, ("str", line, "Get-Content"), [subj], None)
        self.skip_newlines_only()
        self.eat("PUNCT", "{")
        cases = []
        while True:
            self.skip_nl()
            if self.accept("PUNCT", "}"):
                break
            if self.is_("WORD", "default"):
                self.i += 1
                cases.append((None, self.block()))
                continue
            if self.is_("PUNCT", "{"):
                key = ("sblock", self.cur.line, self.block())
            else:
                key = self.primary_or_word()
            cases.append((key, self.block()))
        return ("switch", line, subj, cases, frozenset(flags))

    def pipeline_stmt(self) -> Any:
        line = self.cur.line
        # assignment: <lvalue> = <statement>
        start = self.i
        if (self.cur.kind in ("VAR", "TYPE") or self.is_("PUNCT", ("[", "("))) and self._assign_ahead():
            try:
                lhs = self.expr(no_comma=True, lvalue=True)
                if self.is_("PUNCT", ",") and _is_lvalue(lhs):               # $a, $b = …
                    targets = [lhs]
                    while self.accept("PUNCT", ","):
                        self.skip_newlines_only()
                        targets.append(self.expr(no_comma=True, lvalue=True))
                    lhs = ("targets", line, targets) if all(_is_lvalue(x) for x in targets) else None
            except ParseError:
                lhs = None
            if lhs is not None and self.cur.kind == "PUNCT" and self.cur.value in _ASSIGN and _is_lvalue(lhs):
                op = self.cur.value
                self.i += 1
                self.skip_newlines_only()
                rhs = self._rhs()
                return ("assign", line, lhs, op, rhs)
            self.i = start
        p = self.pipeline()
        return ("expr", line, p)

    def _assign_ahead(self) -> bool:
        """An assignment operator comes before this statement ends. Checked before reading the left side: reading it
        to find out, at every level of ``(((…)))``, took time that doubled with each parenthesis."""
        depth = 0
        for j in range(self.i, len(self.t)):
            t = self.t[j]
            if t.kind == "EOF":
                return False
            if t.kind == "NL":
                if depth == 0:
                    return False
            elif t.kind == "PUNCT":
                v = t.value
                if v in ("(", "$(", "@(", "@{", "{", "["):
                    depth += 1
                elif v in (")", "}", "]"):
                    depth -= 1
                    if depth < 0:
                        return False
                elif depth == 0:
                    if v in _ASSIGN:
                        return True
                    if v in (";", "|", "||", "&&"):
                        return False
        return False

    def _rhs(self) -> Any:
        t = self.cur
        if t.kind == "WORD" and t.value.lower() in _VALUE_STMTS:
            return ("stmtexpr", t.line, self.statement())
        if (t.kind == "VAR" or t.kind == "TYPE") and self._assign_ahead():
            save = self.i
            try:
                lhs = self.expr(no_comma=True, lvalue=True)
                if self.cur.kind == "PUNCT" and self.cur.value in _ASSIGN and _is_lvalue(lhs):
                    op = self.cur.value
                    self.i += 1
                    return ("chainassign", t.line, lhs, op, self._rhs())
            except ParseError:
                pass
            self.i = save
        return self.pipeline()

    def _redirected(self) -> None:
        """``2>&1``, ``2>$null``: the errors go somewhere else, the value is the same."""
        while self.is_("PUNCT", ("2>", "2>&1")):
            to_file = self.cur.value == "2>"
            self.i += 1
            if to_file and self.cur.kind in ("WORD", "STR", "XSTR", "VAR", "NUM"):
                self.cmd_atom()

    def _saved(self, parts: list) -> None:
        """``… > file``: what ``| Out-File file`` does."""
        self._redirected()
        while self.is_("PUNCT", (">", ">>")):
            line = self.cur.line
            self.i += 1
            if self.cur.kind in ("NL", "EOF") or self.is_("PUNCT", (";", ")", "}")):
                return
            to = self.cmd_atom()
            if to != ("var", to[1], "null"):
                parts.append(("command", line, ("str", line, "Out-File"), [to], None))
            self._redirected()

    def pipeline(self) -> Any:
        line = self.cur.line
        parts = [self.pipe_element()]
        self._saved(parts)
        while True:
            save = self.i
            self.skip_newlines_only()
            if self.accept("PUNCT", "|"):
                self.skip_newlines_only()
                # after a pipe, foreach is ForEach-Object and not the statement
                parts.append(self.command() if self.cur.kind == "WORD" and self.cur.value.lower() == "foreach" else self.pipe_element())
                self._saved(parts)
            else:
                self.i = save
                break
        if self.is_("PUNCT", ("&&", "||")):
            op = self.cur.value
            self.i += 1
            return ("chain", line, parts[0] if len(parts) == 1 else ("pipe", line, parts), op, self.pipeline())
        return parts[0] if len(parts) == 1 else ("pipe", line, parts)

    def pipe_element(self) -> Any:
        t = self.cur
        if t.kind == "WORD" and t.value.lower() not in KEYWORDS:
            return self.command()
        if self.is_("PUNCT", ("&", ".")) and (self.peek().sp or self.peek().kind in ("STR", "XSTR", "VAR")
                                              or self.is_("PUNCT", ("(", "{", "$("), self.peek())
                                              or (self.peek().kind == "WORD" and t.value == "&")):
            return self.command()
        return self.expr()

    def command(self) -> Any:
        line = self.cur.line
        invoke = None
        if self.is_("PUNCT", ("&", ".")):
            invoke = self.cur.value
            self.i += 1
            if self.cur.kind == "WORD":
                name: Any = ("str", self.cur.line, self.cur.value)
                self.i += 1
            elif self.cur.kind == "VAR" and self._glued_tail(self.i + 1) and self.t[self.i + 1].value in ("\\", "/"):
                atom = self.cmd_atom()                    # & $env:TEMP\x.exe
                name = (atom[0], atom[1], atom[2].rstrip())
            else:
                name = self.postfix()
        else:
            name = ("str", line, self.cur.value)
            self.i += 1
            if name[2].lower() in ("global", "script", "local", "private") and self.is_("PUNCT", ":") and not self.cur.sp and \
                    self.peek().kind == "WORD" and not self.peek().sp:
                name = ("str", line, self.peek().value)
                self.i += 2
        args: list = []
        while True:
            self._redirected()
            c = self.cur
            if c.kind in ("NL", "EOF") or (c.kind == "PUNCT" and c.value in (";", "|", ")", "}", "&&", "||", ">", ">>")):
                break
            if c.kind == "SPLAT":
                self.i += 1
                args.append(("splat", c.line, c.value))
                continue
            if c.kind == "PARAM":
                self.i += 1
                pname = c.value
                if self.is_("PUNCT", ":") and not self.cur.sp:
                    self.i += 1
                    args.append(("param", c.line, pname, self.cmd_arg()))
                else:
                    args.append(("param", c.line, pname, None))
                continue
            if c.kind == "OP" and c.sp:
                # "-f" etc. in command mode are parameters
                self.i += 1
                args.append(("param", c.line, c.value, None))
                continue
            args.append(self.cmd_arg())
        return ("command", line, name, args, invoke)

    def _glued_tail(self, j: int) -> bool:
        t = self.t[j] if j < len(self.t) else None
        return bool(t and not t.sp and (t.kind in ("WORD", "NUM") or (t.kind == "PUNCT" and t.value in ("\\", "/", ".", "..", ":", "-"))
                                       and t.kind != "EOF"))

    def cmd_arg(self) -> Any:
        line = self.cur.line
        first = self.cmd_atom()
        items = [first]
        while self.is_("PUNCT", ",") :
            self.i += 1
            self.skip_newlines_only()
            items.append(self.cmd_atom())
        return items[0] if len(items) == 1 else ("array", line, items)

    _GLUE = ("??", "?.", "..", "--", ".", ":", "\\", "/", "-", "=", "*", "?", "@", "%", "+", "~", "!", "[", "]")

    def cmd_atom(self) -> Any:
        c = self.cur
        t = self.t
        j = self.i + 1                                     # $d.Length, $MyInvocation.MyCommand.Path: members, as in argument mode
        while (c.kind == "VAR" and j + 1 < len(t) and t[j].kind == "PUNCT" and t[j].value == "." and not t[j].sp and t[j + 1].kind == "WORD" and not t[j + 1].sp):
            j += 2
        if j > self.i + 1 and not self._glued_tail(j):
            return self.postfix()
        if c.kind == "VAR" and self._glued_tail(self.i + 1):
            # $env:TEMP\x.exe: a variable glued to more text is one expandable argument
            j = self.i + 1
            while self._glued_tail(j):
                j += 1
            end = self.t[j].pos if j < len(self.t) else len(self.code)
            raw = self.code[c.pos:end] if self.code else ""
            self.i = j
            return ("xstr", c.line, raw)
        if c.kind == "PUNCT" and c.value in ("-", "+", "=", "*", "?", ".", "\\", "/", "~", "!", "%", ":") and \
                (self.peek().sp or self.peek().kind in ("NL", "EOF") or (self.peek().kind == "PUNCT" and self.peek().value in (";", "|", ")", "}"))):
            self.i += 1                                    # a lone symbol as an argument ("sv x -")
            return ("str", c.line, c.value)
        if c.kind == "WORD" or (c.kind == "NUM" and self.is_("PUNCT", ".", self.peek()) and not self.peek().sp) or (
                c.kind == "PUNCT" and c.value in ("*", "?", ".", "..", "--", "\\", "/", "~") and (
                not self.peek().sp and self.peek().kind in ("WORD", "PUNCT", "NUM", "PARAM") or c.value == "..")):
            # a bare word, possibly glued to more (a path: C:\x\y.exe, a URL)
            j = self.i
            parts = []
            while True:
                t = self.t[j]
                if j > self.i and t.sp:
                    break
                if t.kind in ("WORD", "NUM") or (t.kind == "PUNCT" and t.value in self._GLUE):
                    parts.append(str(t.value))
                    j += 1
                    continue
                if t.kind in ("PARAM", "OP") and j > self.i:                    # *-Item, --no-cache
                    parts.append(f"-{t.value}")
                    j += 1
                    continue
                break
            self.i = j
            return ("str", c.line, "".join(parts).replace("`", ""))
        if c.kind == "PUNCT" and c.value == "{":
            return ("sblock", c.line, self.block())
        return self.postfix()

    # -- expressions --------------------------------------------------------------------------
    def expr(self, no_comma: bool = False, lvalue: bool = False) -> Any:
        cond = self.logical(no_comma)
        if not self.is_("PUNCT", "?") or not self.cur.sp:
            return cond
        line = self.cur.line                                     # PowerShell 7: <condition> ? <yes> : <no>
        self.i += 1
        self.skip_newlines_only()
        yes = self.expr(no_comma=True)
        self.skip_newlines_only()
        self.eat("PUNCT", ":")
        self.skip_newlines_only()
        return ("ternary", line, cond, yes, self.expr(no_comma=no_comma))

    def logical(self, nc: bool) -> Any:
        left = self.comparison(nc)
        while self.cur.kind == "OP" and self.cur.value in ("and", "or", "xor"):
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            self.skip_newlines_only()
            left = ("bin", line, op, left, self.comparison(nc))
        return left

    def comparison(self, nc: bool) -> Any:
        left = self.bitwise(nc)
        while self.cur.kind == "OP" and self.cur.value in CMP_OPS:
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            self.skip_newlines_only()
            left = ("bin", line, op, left, self.bitwise(nc))
        return left

    def bitwise(self, nc: bool) -> Any:
        left = self.coalesce(nc)
        while self.cur.kind == "OP" and self.cur.value in BIT_OPS:
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            self.skip_newlines_only()
            left = ("bin", line, op, left, self.coalesce(nc))
        return left

    def coalesce(self, nc: bool) -> Any:
        left = self.additive(nc)
        while self.is_("PUNCT", "??"):
            line = self.cur.line
            self.i += 1
            self.skip_newlines_only()
            left = ("coalesce", line, left, self.additive(nc))
        return left

    def additive(self, nc: bool) -> Any:
        left = self.mult(nc)
        while self.is_("PUNCT", ("+", "-")):
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            self.skip_newlines_only()
            left = ("bin", line, op, left, self.mult(nc))
        return left

    def mult(self, nc: bool) -> Any:
        left = self.neg(nc)
        while self.is_("PUNCT", ("*", "/", "%")):
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            left = ("bin", line, op, left, self.neg(nc))
        return left

    def neg(self, nc: bool) -> Any:
        return self.format_(nc)

    def format_(self, nc: bool) -> Any:
        left = self.range_(nc)
        while self.cur.kind == "OP" and self.cur.value == "f":
            line = self.cur.line
            self.i += 1
            left = ("bin", line, "f", left, self.range_(nc))
        return left

    def range_(self, nc: bool) -> Any:
        left = self.signed(nc)
        if self.is_("PUNCT", ".."):
            line = self.cur.line
            self.i += 1
            return ("range", line, left, self.signed(nc))
        return left

    def signed(self, nc: bool) -> Any:
        if self.is_("PUNCT", ("-", "+")):                        # - 1 ..- $x.Length: the sign goes before the range
            op, line = self.cur.value, self.cur.line
            self.i += 1
            return ("neg", line, self.signed(nc)) if op == "-" else ("unary", line, "plus", self.signed(nc))
        return self.unary(nc)

    def unary(self, nc: bool) -> Any:
        if self.is_("PUNCT", "!") or (self.cur.kind == "OP" and self.cur.value in ("not", "bnot")):
            op = "not" if self.cur.value in ("!", "not") else "bnot"
            line = self.cur.line
            self.i += 1
            return ("unary", line, op, self.unary(nc))
        if self.is_("PUNCT", ("++", "--")):
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            return ("preinc", line, op, self.unary(nc))
        return self.comma(nc)

    def comma(self, nc: bool) -> Any:
        line = self.cur.line
        if not nc and self.is_("PUNCT", ","):
            self.i += 1
            return ("array", line, [self.unary_split()])
        first = self.unary_split()
        if nc or not self.is_("PUNCT", ","):
            return first
        items = [first]
        while self.accept("PUNCT", ","):
            self.skip_newlines_only()
            items.append(self.unary_split())
        return ("array", line, items)

    def unary_split(self) -> Any:
        if self.cur.kind == "OP" and self.cur.value in ("split", "join") and (not self.t[self.i - 1:self.i] or self.t[self.i - 1].kind in ("PUNCT", "OP", "NL") or
                                                                                 self.is_("WORD", ("return", "throw", "in"), self.t[self.i - 1])):
            op = self.cur.value
            line = self.cur.line
            self.i += 1
            return ("unary", line, op, self.unary_split())
        return self.cast()

    def cast(self) -> Any:
        if self.cur.kind == "TYPE" and not self.is_("PUNCT", ("::", "."), self.peek()):
            nxt = self.peek()
            if nxt.kind in ("VAR", "STR", "XSTR", "NUM", "NUMLIST", "TYPE") or (nxt.kind == "PUNCT" and nxt.value in ("(", "@(", "$(", "@{", "{", "-", "[")):
                t = self.cur
                self.i += 1
                return ("cast", t.line, t.value, self.cast())
        return self.postfix()

    def postfix(self) -> Any:
        node = self.primary()
        while True:
            c = self.cur
            if c.kind == "PUNCT" and c.value in (".", "::", "?.") and not c.sp:
                static = c.value == "::"
                self.i += 1
                if self.cur.kind == "WORD":
                    member: Any = ("str", self.cur.line, self.cur.value)
                    self.i += 1
                elif self.cur.kind == "NUM":                                         # $Matches.1
                    member = ("str", self.cur.line, str(self.cur.value))
                    self.i += 1
                elif self.cur.kind in ("STR", "XSTR", "VAR"):
                    member = self.primary()
                elif self.is_("PUNCT", "("):
                    self.i += 1
                    member = self.pipeline()
                    self.eat("PUNCT", ")")
                elif self.is_("PUNCT", "$("):
                    member = self.primary()
                else:
                    raise ParseError(f"line {c.line}: member name expected")
                if self.is_("PUNCT", "(") and not self.cur.sp:
                    args = self.call_args()
                    node = ("call", c.line, node, member, args, static)
                elif self.is_("PUNCT", "{") and not self.cur.sp:                    # $x.ForEach{ … }
                    node = ("call", c.line, node, member, [self.primary()], static)
                else:
                    node = ("member", c.line, node, member, static)
                continue
            if c.kind == "PUNCT" and c.value == "?" and not c.sp and self.is_("PUNCT", "[", self.peek()) and not self.peek().sp:
                self.i += 1                                      # ${a}?[0]
                continue
            if c.kind == "PUNCT" and c.value == "[" and not c.sp:
                self.i += 1
                self.skip_newlines_only()
                idx = self.expr()
                self.skip_newlines_only()
                self.eat("PUNCT", "]")
                node = ("index", c.line, node, idx)
                continue
            if c.kind == "PUNCT" and c.value in ("++", "--") and not c.sp:
                self.i += 1
                node = ("postinc", c.line, c.value, node)
                continue
            if c.kind == "PUNCT" and c.value == "(" and not c.sp and node[0] == "sblock_ref":
                node = ("callsb", c.line, node, self.call_args())
                continue
            break
        return node

    def call_args(self) -> list:
        self.eat("PUNCT", "(")
        args = []
        self.skip_newlines_only()
        if self.accept("PUNCT", ")"):
            return args
        while True:
            self.skip_newlines_only()
            args.append(self.expr(no_comma=True))
            self.skip_newlines_only()
            if self.accept("PUNCT", ","):
                continue
            self.eat("PUNCT", ")")
            return args

    def primary_or_word(self) -> Any:
        if self.cur.kind == "WORD":
            t = self.cur
            self.i += 1
            return ("str", t.line, t.value)
        return self.postfix()

    def primary(self) -> Any:
        t = self.cur
        k = t.kind
        if k == "VAR":
            self.i += 1
            return ("var", t.line, t.value)
        if k == "STR":
            self.i += 1
            return ("str", t.line, t.value)
        if k == "XSTR":
            self.i += 1
            return ("xstr", t.line, t.value)
        if k == "NUM":
            self.i += 1
            return ("num", t.line, t.value)
        if k == "NUMLIST":
            self.i += 1
            return ("numlist", t.line, t.value)
        if k == "TYPE":
            self.i += 1
            return ("type", t.line, t.value)
        if k == "WORD":
            # a bare word in an expression: a command in parentheses' place, or a string
            self.i += 1
            return ("str", t.line, t.value)
        if k == "PUNCT":
            v = t.value
            if v == "(":
                self.i += 1
                self.skip_nl()
                if self.accept("PUNCT", ")"):
                    return ("array", t.line, [])
                inner = self._paren_inner()
                self.skip_nl()
                self.eat("PUNCT", ")")
                return ("paren", t.line, inner)
            if v in ("$(", "@("):
                self.i += 1
                body = self.statements()
                self.eat("PUNCT", ")")
                return ("subexpr" if v == "$(" else "arrayexpr", t.line, body)
            if v == "@{":
                self.i += 1
                return self.hashtable(t.line)
            if v == "{":
                return ("sblock", t.line, self.block())
            if v in ("-", "+") and self.peek().kind == "NUM":
                self.i += 1
                n = self.eat("NUM").value
                return ("num", t.line, -n if v == "-" else n)
        raise ParseError(f"line {t.line}: unexpected {t.value!r}")

    def _paren_inner(self) -> Any:
        # (statement) — an assignment in parentheses yields its value
        t = self.cur
        if t.kind == "WORD" and t.value.lower() in _VALUE_STMTS:
            return ("stmtexpr", t.line, self.statement())
        st = self.pipeline_stmt()
        return st[2] if st[0] == "expr" else ("stmtexpr", st[1], st)

    def hashtable(self, line: int) -> Any:
        items = []
        while True:
            self.skip_nl()
            if self.accept("PUNCT", "}"):
                break
            if self.cur.kind in ("WORD", "STR", "XSTR", "NUM"):
                key: Any = ("str", self.cur.line, str(self.cur.value))
                self.i += 1
            else:
                key = self.postfix()
            self.eat("PUNCT", "=")
            self.skip_newlines_only()
            if self.is_("WORD", _VALUE_STMTS):                          # key = if (…) { … } else { … }
                items.append((key, ("expr", self.cur.line, ("stmtexpr", self.cur.line, self.statement()))))
            else:
                items.append((key, self.pipeline_stmt()))
        return ("hash", line, items)


def _is_lvalue(n: Any) -> bool:
    return n[0] in ("var", "index", "member", "targets") or (n[0] == "cast" and _is_lvalue(n[3]))


def parse(code: str) -> list:
    """The script's statements; what does not parse becomes an ``unknown`` statement."""
    return Parser(tokenize(code), code).program()
