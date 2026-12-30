"""The code a script hands to a call that runs it, when nobody could say what that code is.

An evaluator that does not know a construction skips it, and a script whose only line that matters was skipped looks like one that
does nothing. Here the calls that run code are looked for in the text (outside its strings and comments), and the ones the evaluator
neither resolved nor explained are reported with their line: it is said that something was not seen, never that it was harmless.
"""

from __future__ import annotations

import re
from typing import Any

MAX_SOURCE = 4_000_000

_CALLS: dict[str, re.Pattern[str]] = {k: re.compile(v) for k, v in {
    "js": r"(?<![\w$.])(?:eval\s*\)?\s*\(|(?:new\s+)?Function\s*\(|execScript\s*\()|\.(?:runInThisContext|runInNewContext|runInContext)\s*\(",
    "ps": r"(?i)(?<![\w$.-])(?:iex|invoke-expression)(?![\w-])|\[(?:system\.management\.automation\.)?scriptblock\]\s*::\s*create\s*\(|\.addscript\s*\(",
    "py": r"(?<![\w.])(?:exec|eval)\s*\(",
    "vbs": r"(?i)(?<![\w.])(?:executeglobal|execute|eval)(?=[ \t(])(?![ \t]*=)",
    "php": r"(?i)(?<![\w$>:])(?:eval|assert|create_function)\s*\(",
    "ruby": r"(?<![\w.])(?:eval|instance_eval|class_eval)\s*\(",
    "lua": r"(?<![\w.:])(?:loadstring|load)\s*\(",
}.items()}
# what is not code: comments and strings (a here-string, a template and a triple-quoted text too)
_TEXTS: dict[str, re.Pattern[str]] = {k: re.compile(v, re.S) for k, v in {
    "js": r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`",
    "ps": r"<#.*?#>|@'\r?\n.*?\n'@|@\"\r?\n.*?\n\"@|(?<![\w`$])#[^\n]*|'(?:''|[^'])*'|\"(?:`.|\"\"|[^\"`])*\"",
    "py": r"#[^\n]*|'''.*?'''|\"\"\".*?\"\"\"|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"",
    "vbs": r"'[^\n]*|(?i:(?<![^\n:])[ \t]*rem[ \t][^\n]*)|\"(?:\"\"|[^\"\n])*\"",
    "php": r"//[^\n]*|/\*.*?\*/|#[^\n]*|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"",
    "ruby": r"#[^\n]*|'(?:\\.|[^'\\])*'|\"(?:\\.|[^\"\\])*\"",
    "lua": r"--\[\[.*?\]\]|--[^\n]*|\[\[.*?\]\]|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"",
}.items()}
_PACKED = re.compile(r"(?<!base64,)(?:[A-Za-z0-9+/=_-]{120,}|(?:\\x[0-9a-fA-F]{2}|%[0-9a-fA-F]{2}){40,}|(?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){60,})")
_SHARE = 0.2                  # of the script, in packed text


def _blank(code: str, lang: str) -> str:
    """The script with its strings (the quotes stay) and comments as spaces: the same length, so the places are the same."""
    def gap(m: re.Match[str]) -> str:
        t = m[0]
        inner = "".join(c if c in "\r\n" else " " for c in t)
        return t[0] + inner[1:-1] + t[-1] if t[0] in "'\"`" and len(t) > 1 and t[-1] == t[0] else inner
    return _TEXTS[lang].sub(gap, code)


def _argument(blank: str, at: int) -> tuple[int, int]:
    """Where what is given to the call begins and ends."""
    end = min(len(blank), at + 4000)
    if blank[at - 1] != "(":
        while at < end and blank[at] in " \t(":
            at += 1
        stop = re.compile(r"[\r\n;|]").search(blank, at, end)
        return at, stop.start() if stop else end
    depth = 1
    for i in range(at, end):
        depth += (blank[i] == "(") - (blank[i] == ")")
        if not depth:
            return at, i
    return at, end


def calls(code: str, lang: str, sinks: Any, explained: bool = False) -> list[dict[str, Any]]:
    """[{line, expression}] of the calls that run code whose code is not known; with ``explained``, the ones the evaluator gave a
    reason for too."""
    if lang not in _CALLS or not code or len(code) > MAX_SOURCE:
        return []
    done = {s.line for s in sinks.stages if s.kind == "exec"} | (set() if explained else {u.get("line") for u in sinks.unresolved})
    done |= {d.get("line") for d in sinks.downloads if "runs it" in d["use"]}
    if None in done or (done and code.count("\n") < 2):         # (somewhere: no line to compare, or all of it in one)
        return []
    blank, out = _blank(code, lang), []
    for m in _CALLS[lang].finditer(blank):
        a, b = _argument(blank, m.end())
        given = blank[a:b].strip()
        # a text as it is, or nothing: there is nothing hidden. In PowerShell, a name alone after a pipe is the pipe's
        if not re.search(r"[\w$]", given) and not (lang == "ps" and re.search(r"\|\s*$", blank[max(0, m.start() - 40):m.start()])):
            continue
        if re.search(r"(?:\bfunction|\bdef|\bsub|\bend|\bon|\balias|\bnew-alias|\bset-alias|\bsal)\s+$", blank[max(0, m.start() - 24):m.start()], re.I):
            continue
        line = code.count("\n", 0, m.start()) + 1
        if line in done or any(x["line"] == line for x in out):
            continue
        first = code.rfind("\n", 0, m.start()) + 1
        text = re.sub(r"\s+", " ", code[max(first, m.start() - 60):b + 1]).strip()
        out.append({"line": line, "expression": text[:200] + ("…" if len(text) > 200 else "")})
        if len(out) >= 20:
            break
    return out


def finding(code: str, lang: str, sinks: Any) -> dict[str, Any] | None:
    """One finding for all of them. Medium when much of the script is packed text: that is what the call runs."""
    packed = sum(len(m[0]) for m in _PACKED.finditer(code)) if lang in _CALLS and len(code) <= MAX_SOURCE else 0
    hidden = packed >= 120 and packed >= _SHARE * len(code)
    found = calls(code, lang, sinks, hidden)
    if not found:
        return None
    where = f"line {found[0]['line']}" if len(found) == 1 else f"lines {', '.join(str(x['line']) for x in found[:6])}" + ("…" if len(found) > 6 else "")
    errors = [str(e)[:160] for e in (getattr(sinks, "errors", None) or [])[:3]]
    errors += [f"it depends on {u['depends_on']}"[:160] for u in sinks.unresolved if u.get("line") in {x["line"] for x in found}][:2]
    return {"rule": f"{lang}_code_not_followed", "severity": "medium" if hidden else "low", "attack": "T1027",
            "detail": f"{where}: runs code that could not be worked out"
                      + (f"; {round(100 * packed / len(code))}% of the script is packed text, which is what it hides" if hidden else ""),
            "evidence": "\n".join(f"line {x['line']}: {x['expression']}" for x in found[:6])
                        + ("\nWhat stopped the reading: " + " · ".join(errors) if errors else "")}
