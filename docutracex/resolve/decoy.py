"""Code a script defines and never reaches: decoy functions that bury the few lines doing the work.

For the languages with their own evaluator (JavaScript, VBScript, PowerShell, AutoIt, Python), read from the
text: every function definition, then what the top-level code reaches through names (a name that appears
anywhere reachable, in a call or in a string, counts as used — dynamic calls stay on the safe side). What is left
is filler. The generic evaluator (Lua, PHP, Perl, Ruby, AutoHotkey) measures it while it runs instead.
"""

from __future__ import annotations

import re
from typing import Any

LANGS = ("js", "vbs", "ps", "au3", "py")
MAX_SOURCE = 4_000_000
MAX_FUNCS = 5000

_VBS = re.compile(r"(?im)^[ \t]*(?:(?:public|private)[ \t]+)?(?:default[ \t]+)?(function|sub)[ \t]+(\w+)")
_AU3 = re.compile(r"(?im)^[ \t]*(?:volatile[ \t]+)?func[ \t]+(\w+)[ \t]*\(")
_PS = re.compile(r"(?i)\bfunction[ \t]+([\w-]+(?::[\w-]+)?)[ \t]*(?:\([^)]*\))?\s*\{")
_JS = re.compile(r"\bfunction[ \t]*\*?[ \t]*([A-Za-z_$][\w$]*)[ \t]*\(|"
                 r"\b(?:var|let|const)[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*function\b")
_PY = re.compile(r"(?m)^([ \t]*)(?:async[ \t]+)?def[ \t]+(\w+)[ \t]*\(")


def _braces(code: str, i: int) -> int:
    """The index after the brace block that opens at or after ``i`` (strings and comments skipped)."""
    j = code.find("{", i)
    if j < 0:
        return len(code)
    depth, n = 0, len(code)
    while j < n:
        c = code[j]
        if c in "\"'`":
            k = j + 1
            while k < n and code[k] != c:
                k += 2 if code[k] == "\\" else 1
            j = k + 1
            continue
        if c == "/" and j + 1 < n and code[j + 1] in "/*":
            end = code.find("\n" if code[j + 1] == "/" else "*/", j + 2)
            j = n if end < 0 else end + (1 if code[j + 1] == "/" else 2)
            continue
        if c == "#" and code[j - 1:j] != "$":        # PowerShell line comment
            end = code.find("\n", j)
            j = n if end < 0 else end
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return n


def definitions(code: str, lang: str) -> list[tuple[str, int, int, int]]:
    """(name, start, end, where the body starts) of each function definition."""
    out: list[tuple[str, int, int, int]] = []
    if lang == "vbs":
        for m in _VBS.finditer(code):
            end = re.compile(rf"(?im)^[ \t]*end[ \t]+{m.group(1)}\b").search(code, m.end())
            out.append((m.group(2), m.start(), end.end() if end else len(code), m.end()))
    elif lang == "au3":
        for m in _AU3.finditer(code):
            end = re.compile(r"(?im)^[ \t]*endfunc\b").search(code, m.end())
            out.append((m.group(1), m.start(), end.end() if end else len(code), m.end()))
    elif lang == "ps":
        for m in _PS.finditer(code):
            out.append((m.group(1), m.start(), _braces(code, m.end() - 1), m.end()))
    elif lang == "js":
        for m in _JS.finditer(code):
            out.append((m.group(1) or m.group(2), m.start(), _braces(code, m.end()), m.end()))
    elif lang == "py":
        for m in _PY.finditer(code):
            ind = len(m.group(1).expandtabs())
            nxt = re.compile(rf"(?m)^(?![ \t]{{{ind + 1},}}|[ \t]*$|[ \t]*#)").search(code, code.find("\n", m.end()) + 1)
            out.append((m.group(2), m.start(), nxt.start() if nxt else len(code), m.end()))
        out = [d for d in out if d[2] > d[1]]
    return out[:MAX_FUNCS]


def static(code: str, lang: str) -> dict[str, Any] | None:
    """{"functions", "chars", "share"} of the code in functions the script never reaches, or None."""
    if lang not in LANGS or not code or len(code) > MAX_SOURCE:
        return None
    defs = definitions(code, lang)
    if not defs:
        return None
    outer = []                                        # nested definitions go with the one that holds them
    for d in sorted(defs, key=lambda d: (d[1], -d[2])):
        if not outer or d[1] >= outer[-1][2]:
            outer.append(d)
    nocase = lang in ("vbs", "au3", "ps")
    key = (lambda s: s.lower()) if nocase else (lambda s: s)
    names = {key(d[0]) for d in outer}
    pat = re.compile(r"(?<![\w$-])(" + "|".join(sorted((re.escape(d[0]) for d in outer), key=len, reverse=True))
                     + r")(?![\w$-])", re.IGNORECASE if nocase else 0)
    top, last = [], 0
    for d in outer:
        top.append(code[last:d[1]])
        last = d[2]
    top.append(code[last:])
    reached: set[str] = set()
    todo = [m.group(1) for m in pat.finditer("".join(top))]
    by_name: dict[str, list[tuple[str, int, int, int]]] = {}
    for d in outer:
        by_name.setdefault(key(d[0]), []).append(d)
    while todo:
        n = key(todo.pop())
        if n in reached or n not in names:
            continue
        reached.add(n)
        for d in by_name.get(n, []):
            todo.extend(m.group(1) for m in pat.finditer(code, d[3], d[2]))
    left = [d for d in outer if key(d[0]) not in reached]
    if not left:
        return None
    size = sum(d[2] - d[1] for d in left)
    return {"functions": len(left), "chars": size, "share": round(size / len(code), 2)}
