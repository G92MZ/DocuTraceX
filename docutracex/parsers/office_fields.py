"""The field codes of a Word document, whole.

Word splits an instruction in as many runs as it likes, and droppers use it: ``DDE`` in one run and ``AUTO`` in the next, or the
letters given as numbers in a nested ``QUOTE`` field. Here each field comes out as Word reads it."""

from __future__ import annotations

import re
from typing import Any

_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_QUOTE = re.compile(r"^\s*QUOTE\s+((?:\d{1,3}\s+)*\d{1,3})\s*$", re.I)


def plain(instr: str) -> str:
    """``QUOTE 68 68 69`` is the text ``DDE``."""
    m = _QUOTE.match(instr)
    return "".join(chr(int(n)) for n in m[1].split() if 0 < int(n) < 256) if m else instr


def fields(root: Any) -> list[str]:
    """Every instruction of a part (document, header, footnotes…), in order; the nested ones are put in the place they fill."""
    out: list[str] = [f.get(f"{_W}instr") for f in root.iter(f"{_W}fldSimple") if f.get(f"{_W}instr")]
    stack: list[list[Any]] = []                       # [text, still reading the instruction]
    for el in root.iter():
        if el.tag == f"{_W}fldChar":
            kind = el.get(f"{_W}fldCharType")
            if kind == "begin":
                stack.append([[], True])
            elif kind == "separate" and stack:
                stack[-1][1] = False
            elif kind == "end" and stack:
                parts, _open = stack.pop()
                instr = "".join(parts).strip()
                if not instr:
                    continue
                if stack and stack[-1][1]:
                    stack[-1][0].append(plain(instr) if _QUOTE.match(instr) else " " + instr + " ")
                    if not _QUOTE.match(instr):
                        out.append(instr)
                else:
                    out.append(instr)
        elif el.tag in (f"{_W}instrText", f"{_W}delInstrText") and el.text:
            if stack:
                stack[-1][0].append(el.text)
            else:
                out.append(el.text)
    out += ["".join(p).strip() for p, _open in stack if "".join(p).strip()]            # never closed: Word reads it all the same
    return out


def name_of(instr: str) -> str:
    m = re.match(r"\s*([A-Za-z]+)", instr)
    return m[1].upper() if m else ""
