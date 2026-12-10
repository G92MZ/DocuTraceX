"""VBA macros evaluated statically, on the VBScript evaluator (in place of ViperMonkey).

A macro project is VBScript plus a few things: typed declarations (``Dim x As String``), ``Declare`` of Windows
APIs, conditional compilation (``#If VBA7``), file I/O statements (``Open … For Output As #1`` / ``Print #1`` /
``Put #1`` / ``Close``), ``Shell`` / ``Environ`` / ``Kill``, and the Office object model the code reads its data
from (document text and properties, shapes, cells, form controls). The project is rewritten into VBScript the
evaluator runs, the object model is given from what the static analysis read from the document, and the
entry points Office calls (``AutoOpen``, ``Document_Open``, ``Workbook_Open``, control events…) are run in turn.
Nothing is executed for real: launches, downloads and written files are recorded as they are for VBScript.
"""

from __future__ import annotations

import ntpath
import re
from typing import Any

from . import js_eval as J
from . import vbs_eval as V
from .sinks import Sinks, Value

ENTRY = re.compile(r"(?i)^(?:auto_?open|autoexec|autonew|auto_?close|autoexit|document_(?:open|close|new|beforeclose)|"
                   r"workbook_(?:open|activate|beforeclose|deactivate)|app_\w+|\w+_(?:initialize|activate|layout|"
                   r"click|change|gotfocus|lostfocus|mouseenter|mousemove|painted|resize|dblclick|keydown))$")
_DECLARE = re.compile(r"(?im)^[ \t]*(?:(?:public|private|global)[ \t]+)?declare[ \t]+(?:ptrsafe[ \t]+)?"
                      r"(?:function|sub)[ \t]+(\w+)[ \t]+lib[ \t]+\"([^\"]+)\"(?:[ \t]+alias[ \t]+\"([^\"]+)\")?"
                      r"(?:[^\n]*?[ \t]_[ \t]*\r?\n)*[^\n]*$")
_AS_TYPE = re.compile(r"(?i)(?<=[\w)\s])\s+As\s+(?!#)(?:New\s+)?[\w.]+(?:\s*\*\s*\d+)?(?:\s*\(\s*\))?")
_SUFFIX = re.compile(r"\b([A-Za-z_]\w*)\$(?=\s*\()")
_TYPE_SUFFIX_VAR = re.compile(r"\b([A-Za-z_]\w*)[%&!@](?=\s*(?:[,)=\n]|As\b))")


def _ifdefs(lines: list[str]) -> list[str]:
    """#If / #ElseIf / #Else / #End If: keep the first branch (VBA7, Win64 true)."""
    out, stack = [], []
    for ln in lines:
        t = ln.strip().lower()
        if t.startswith("#if "):
            stack.append([True, True])                 # [this branch kept, a branch was kept]
        elif t.startswith(("#elseif", "#else")) and stack:
            stack[-1][0] = False
        elif t.startswith("#end if") and stack:
            stack.pop()
        elif not t.startswith("#const") and all(keep for keep, _ in stack):
            out.append(ln)
            continue
        out.append("")                                 # the line stays (numbers in the trace match the macro)
    return out


def _file_io(ln: str) -> str:
    """Open / Print # / Write # / Put # / Close / Kill → calls the evaluator knows."""
    s = ln.strip()
    m = re.match(r"(?i)open\s+(.+?)\s+for\s+(\w+)(?:\s+access\s+\w+(?:\s+\w+)?)?(?:\s+lock\s+[\w ]+?)?\s+as\s+#?\s*(\w+)"
                 r"(?:\s+len\s*=\s*\S+)?\s*$", s)
    if m:
        return f'vba_open {m.group(1)}, "{m.group(2).lower()}", {m.group(3)}'
    m = re.match(r"(?i)(print|write)\s+#\s*(\w+)\s*,\s*(.*?);?\s*$", s)
    if m:
        return f"vba_print {m.group(2)}, {m.group(3) or chr(34) * 2}"
    m = re.match(r"(?i)put\s+#\s*(\w+)\s*,\s*[^,]*,\s*(.+)$", s)
    if m:
        return f"vba_print {m.group(1)}, {m.group(2)}"
    m = re.match(r"(?i)close(?:\s+#?\s*(\w+))?\s*$", s)
    if m:
        return f"vba_close {m.group(1) or 0}"
    m = re.match(r"(?i)kill\s+(.+)$", s)
    if m:
        return f"vba_kill {m.group(1)}"
    if re.match(r"(?i)debug\.(print|assert)\b", s):
        return ""
    return ln


def preprocess(code: str) -> tuple[str, list[dict[str, str]]]:
    """VBA → VBScript the evaluator reads, and the Windows APIs the project declares."""
    declares = [{"name": m.group(1), "lib": m.group(2), "alias": m.group(3) or m.group(1)}
                for m in _DECLARE.finditer(code)]
    code = _DECLARE.sub(lambda m: "\n" * m.group(0).count("\n"), code)   # the lines stay where they were
    lines = []
    for ln in _ifdefs(code.replace("\r\n", "\n").replace("\r", "\n").split("\n")):
        t = ln.strip().lower()
        if t.startswith(("attribute ", "option ", "deftype", "defint", "deflng", "defstr")):
            lines.append("")
            continue
        lines.append(_file_io(ln))
    code = "\n".join(lines)
    code = re.sub(r"(?ims)^[ \t]*(?:public\s+|private\s+)?(?:type|enum)\b.*?^[ \t]*end\s+(?:type|enum)\b[^\n]*",
                  lambda m: "\n" * m.group(0).count("\n"), code)
    code = _AS_TYPE.sub("", code)
    code = _SUFFIX.sub(r"\1", code)
    code = _TYPE_SUFFIX_VAR.sub(r"\1", code)
    code = re.sub(r"(?im)^(\s*)(?:static|global)\s+(?!sub\b|function\b)", r"\1Dim ", code)
    for d in declares:                                 # a declared alias: the evaluator knows the API by its name
        if d["alias"].lower() != d["name"].lower() and re.fullmatch(r"\w+", d["alias"]):
            code = re.sub(rf"(?i)\b{re.escape(d['name'])}\b", d["alias"], code)
    return code, declares


def _unk(why: str) -> J.Unk:
    return J.Unk(why)


def office(ctx: dict[str, Any]) -> dict[str, Any]:
    """The Office objects the macro reads, from what the static analysis read from the document. A value the
    document did not give is unknown (and the evaluator says so), never invented."""
    text = ctx.get("text")
    props = {str(k).lower(): v for k, v in (ctx.get("properties") or {}).items()}
    dvars = {str(k).lower(): v for k, v in (ctx.get("variables") or {}).items()}
    cells = {(str(s).lower(), str(a).upper().replace("$", "")): v for (s, a), v in (ctx.get("cells") or {}).items()}
    controls = {str(k).lower(): v for k, v in (ctx.get("controls") or {}).items()}
    path = ctx.get("path") or "C:\\Users\\Public\\Documents\\document.docm"

    def prop(vals: list) -> dict:
        n = V.vb_str(vals[0]).lower() if vals else ""
        v = props.get(n)
        return {"value": v if v is not None else _unk(f"the document property '{n}'"), "name": n}

    def var(vals: list) -> dict:
        n = V.vb_str(vals[0]).lower() if vals else ""
        v = dvars.get(n)
        return {"value": v if v is not None else _unk(f"the document variable '{n}'"), "name": n}

    def col(c: int) -> str:
        s = ""
        while c > 0:
            c, r = divmod(c - 1, 26)
            s = chr(65 + r) + s
        return s

    def sheet(name: str) -> dict:
        def rng(vals: list) -> dict:
            addr = V.vb_str(vals[0]).upper().replace("$", "") if vals else "A1"
            v = cells.get((name.lower(), addr), cells.get(("", addr)))
            v = v if v is not None else _unk(f"cell {name}!{addr}")
            return {"value": v, "value2": v, "text": v, "formula": v}

        def cell(vals: list) -> dict:
            try:
                return rng([f"{col(int(V.vb_num(vals[1])))}{int(V.vb_num(vals[0]))}"])
            except (IndexError, ValueError, TypeError):
                return {"value": _unk("a cell")}
        return {"range": rng, "cells": cell, "name": name}

    sheets = {"__call__": lambda vals: sheet(V.vb_str(vals[0]) if vals and isinstance(vals[0], str) else
                                             (ctx.get("sheets") or ["Sheet1"])[0])}
    first = sheet((ctx.get("sheets") or ["Sheet1"])[0])

    def shape(vals: list) -> dict:
        n = V.vb_str(vals[0]).lower() if vals else ""
        v = (ctx.get("shapes") or {}).get(n)
        v = v if v is not None else _unk(f"the shape '{n}'")
        return {"textframe": {"textrange": {"text": v}, "characters": {"text": v}}, "alternativetext": v,
                "title": v, "name": n}

    content = text if text is not None else _unk("the document's text")
    doc = {"content": {"text": content}, "range": lambda vals: {"text": content}, "name": ntpath.basename(path),
           "fullname": path, "path": ntpath.dirname(path), "customdocumentproperties": {"__call__": prop},
           "builtindocumentproperties": {"__call__": prop}, "variables": {"__call__": var}, "shapes": {"__call__": shape},
           "inlineshapes": {"__call__": shape}, "sheets": sheets, "worksheets": sheets, "activesheet": first,
           "saved": True, "save": lambda vals: 0, "close": lambda vals: 0}
    app = {"activedocument": doc, "activeworkbook": doc, "thisworkbook": doc, "version": "16.0", "username": "user",
           "name": "Microsoft Office", "operatingsystem": "Windows (64-bit) NT 10.00",
           "startuppath": "C:\\Users\\user\\AppData\\Roaming\\Microsoft\\Word\\STARTUP", "path": "C:\\Program Files\\Microsoft Office\\root\\Office16",
           "displayalerts": False, "screenupdating": False, "wait": lambda vals: True, "ontime": lambda vals: 0,
           "enableevents": True}
    g = {"activedocument": doc, "thisdocument": doc, "activeworkbook": doc, "thisworkbook": doc, "application": app,
         "sheets": sheets, "worksheets": sheets, "activesheet": first, "range": {"__call__": first["range"]},
         "cells": {"__call__": first["cells"]}}
    for form, ctls in controls.items():                # UserForm1.TextBox1.Text and the like
        if isinstance(ctls, dict):
            g[form] = {c.lower(): {"text": v, "value": v, "caption": v, "tag": v, "controltiptext": v}
                       for c, v in ctls.items()}
    return g


def resolve(code: str, ctx: dict[str, Any] | None = None, location: str = "vba") -> Sinks:
    """Evaluate a macro project (its modules joined) and run its entry points."""
    ctx = ctx or {}
    vbs, declares = preprocess(code.lstrip("\ufeff"))
    s = Sinks("vba")
    it = V.Interp(s, vbs)
    it.com.script_path = ctx.get("path") or "C:\\Users\\Public\\Documents\\document.docm"
    for low, v in office(ctx).items():
        it.g.vars[low] = v
    files: dict[str, dict[str, Any]] = {}

    def _open(a: list, line: int | None, sc: Any) -> Any:
        files[V.vb_str(a[2]) if len(a) > 2 else "0"] = {"path": a[0] if a else "", "parts": []}
        return V.EMPTY

    def _print(a: list, line: int | None, sc: Any) -> Any:
        f = files.get(V.vb_str(a[0]) if a else "0")
        if f is not None and len(a) > 1:
            f["parts"].append(a[1])
        return V.EMPTY

    def _close(a: list, line: int | None, sc: Any) -> Any:
        keys = [V.vb_str(a[0])] if a and V.vb_str(a[0]) not in ("0", "") else list(files)
        for k in keys:
            f = files.pop(k, None)
            if not f or not f["parts"]:
                continue
            parts = f["parts"]
            if any(isinstance(p, J.Unk) for p in parts):
                s.unresolved_(it.text_of(line), next(p for p in parts if isinstance(p, J.Unk)).why,
                              "what it writes to the file is computed at run time", line)
                continue
            data = "".join(V.vb_str(p) for p in parts)
            path = f["path"]
            s.write(Value("str", data, J.rec(parts[0])), V.vb_str(path) if not isinstance(path, J.Unk) else "?",
                    "Open / Print # (VBA file I/O)", line)
        return V.EMPTY

    def _kill(a: list, line: int | None, sc: Any) -> Any:
        s.step(line, "Kill", Value("str", V.vb_str(a[0]) if a else "", ()))
        return V.EMPTY

    def _shell(a: list, line: int | None, sc: Any) -> Any:
        it.com.launch(it.to_js(a[0]) if a else "", "Shell", None)
        return 4242

    def _environ(a: list, line: int | None, sc: Any) -> Any:
        n = V.vb_str(a[0]).lower() if a else ""
        return {"temp": "C:\\Users\\user\\AppData\\Local\\Temp", "tmp": "C:\\Users\\user\\AppData\\Local\\Temp",
                "appdata": "C:\\Users\\user\\AppData\\Roaming", "localappdata": "C:\\Users\\user\\AppData\\Local",
                "userprofile": "C:\\Users\\user", "username": "user", "computername": "DESKTOP-DTX",
                "public": "C:\\Users\\Public", "programdata": "C:\\ProgramData", "windir": "C:\\Windows",
                "systemroot": "C:\\Windows", "comspec": "C:\\Windows\\system32\\cmd.exe",
                "userdomain": "WORKGROUP", "homedrive": "C:", "homepath": "\\Users\\user"}.get(n, "")

    def _download(a: list, line: int | None, sc: Any) -> Any:
        """URLDownloadToFile(caller, url, file, …) of a Declare'd urlmon."""
        if len(a) > 2:
            it.com.download(it.to_js(a[1]), "URLDownloadToFile (Declare'd urlmon)", "saved to a file", line,
                            V.vb_str(a[2]) if not isinstance(a[2], J.Unk) else "")
        return 0

    def _callbyname(a: list, line: int | None, sc: Any) -> Any:
        if len(a) >= 2:
            return it.member_call(a[0], V.vb_str(a[1]), list(a[3:]), line)
        return V.EMPTY

    def _run(a: list, line: int | None, sc: Any) -> Any:
        name = V.vb_str(a[0]).rsplit("!", 1)[-1].rsplit(".", 1)[-1].lower() if a else ""
        if name in it.procs:
            return it.call_proc(it.procs[name], [("const", x) for x in a[1:]], it.g, line)
        return V.EMPTY

    for name, fn in (("vba_open", _open), ("vba_print", _print), ("vba_close", _close), ("vba_kill", _kill),
                     ("shell", _shell), ("environ", _environ), ("callbyname", _callbyname), ("doevents", lambda a, l, sc: 0),
                     ("urldownloadtofilea", _download), ("urldownloadtofilew", _download),
                     ("urldownloadtofile", _download), ("msgbox", lambda a, l, sc: 1), ("filelen", lambda a, l, sc: 0), ("dir", lambda a, l, sc: "")):
        it.builtins[name] = fn
    it.g.vars["application"]["run"] = lambda vals: _run(vals, None, it.g)
    try:
        prog = it.parse(vbs)
    except (SyntaxError, RecursionError) as exc:
        it.errors.append(f"not parsed: {exc}"[:300])
        prog = []
    entries: list[str] = []
    try:
        it.hoist(prog)
        it.block(prog, it.g, top=True)
        entries = [p.name for low, p in it.procs.items() if ENTRY.match(low)]
        for name in entries:
            try:
                it.call_proc(it.procs[name.lower()], [], it.g, None)
            except (V.VBError, J._Throw, Exception) as exc:  # one entry point's error: the next one runs
                if isinstance(exc, (V.Limit, V._Quit)):
                    raise
                it.errors.append(f"{name}: {type(exc).__name__}: {exc}"[:300])
    except (V.Limit, V._Quit, V._Exit):
        pass
    _close([], None, it.g)
    seen, uniq = set(), []                              # AutoOpen and Document_Open often run the same code
    for d in s.downloads:
        k = (d.get("url"), d.get("saved_to"))
        if k not in seen:
            seen.add(k)
            uniq.append(d)
    s.downloads[:] = uniq
    for h in it.com.streams:
        it.com._flush_text(h, None)
    s.errors = it.errors + it.com.errors  # type: ignore[attr-defined]
    s.stats = {"steps": it.steps, "entry_points": entries,  # type: ignore[attr-defined]
               "declares": [f"{d['lib']}!{d['alias']}" for d in declares][:40]}
    return s
