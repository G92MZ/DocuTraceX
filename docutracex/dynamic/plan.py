"""A run set up the way a dropper script does it.

When a script's static analysis wrote files (``wrote C:\\…\\name`` in Nested) and saw how it launches them
(``WScript.Shell.Run``, ``Exec``, ``ShellExecute``, ``Win32_Process.Create``…), the Dynamic tab can propose the
run: the program it starts as main, the other files it wrote next to it under the names it gave them, and the
rest of the command line as the arguments. ``rundll32 x.dll,Export`` and ``regsvr32 x.dll`` run the DLL with
that export.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from ..storage import CasePaths, read_json

_LAUNCH = re.compile(r"(\.Run|\.Exec|ShellExecute(Ex)?[AW]?|Win32_Process\.Create|\.Create|Start-Process|"
                     r"CreateObject\(.*\)\.Run)(\s+launches)?$", re.IGNORECASE)
_WROTE = re.compile(r": wrote (.+?)(?: → \w+)?$")
_HOSTS = {"rundll32", "rundll32.exe"}
_REGSVR = {"regsvr32", "regsvr32.exe"}
_INTERP = {"cmd", "cmd.exe", "start"}
MAX_COMMANDS = 50


def _base(p: str) -> str:
    return p.strip().strip('"').strip("'").replace("/", "\\").rsplit("\\", 1)[-1]


def _split(cmd: str) -> list[str]:
    try:
        parts = shlex.split(cmd, posix=False)
    except ValueError:
        parts = cmd.split()
    return [x for x in parts if x.strip('"')]


def drops(paths: CasePaths) -> list[dict]:
    """Files a script wrote, from Nested: {rel, as (the name it gave), pe ('exe' / 'dll' / '')}."""
    try:
        tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    except (OSError, ValueError):
        return []
    out, stack = [], list(tree)
    while stack:
        n = stack.pop(0)
        if not isinstance(n, dict):
            continue
        stack.extend(n.get("children") or [])
        m = _WROTE.search(str(n.get("decrypted_from") or ""))
        rel = n.get("stored_path") or ""
        if not m or not rel or not (paths.root / rel).is_file():
            continue
        name = re.sub(r"[^A-Za-z0-9._ -]+", "_", _base(m.group(1))).strip(" .")[:100]
        if not name or any(d["rel"] == rel for d in out):
            continue
        head = (paths.root / rel).read_bytes()[:4096]
        pe = ""
        try:
            e = int.from_bytes(head[0x3C:0x40], "little")
            if head[:2] == b"MZ" and head[e:e + 4] == b"PE\0\0":
                pe = "dll" if int.from_bytes(head[e + 22:e + 24], "little") & 0x2000 else "exe"
        except (IndexError, ValueError):
            pass
        out.append({"rel": rel, "as": name, "pe": pe})
    return out


def commands(paths: CasePaths) -> list[str]:
    """Command lines the scripts of the case launch (sandbox log, emulator events, resolution steps)."""
    found: list[str] = []

    def add(c) -> None:
        c = str(c or "").strip()
        if len(c) >= 2 and c[0] == c[-1] == "'":
            c = c[1:-1]
        if c and c not in found and len(found) < MAX_COMMANDS:
            found.append(c)

    def walk(o) -> None:
        if isinstance(o, dict):
            name = str(o.get("name") or o.get("what") or "")
            if _LAUNCH.search(name):
                if o.get("kind") == "call" and o.get("args"):
                    add(o["args"][0])
                elif "value" in o:
                    add(o["value"])
                elif o.get("detail"):
                    add(re.sub(r",\s*\d+\s*,\s*(true|false)\s*$", "", str(o["detail"]), flags=re.IGNORECASE))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    for mod in ("javascript", "vbscript", "powershell", "batch"):
        p = paths.subresult(mod)
        if p.is_file():
            try:
                walk(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
    return found


def _quote(a: str) -> str:
    return f'"{a}"' if " " in a else a


def propose(paths: CasePaths) -> dict | None:
    """The run as the script does it, or None when it wrote no program. Keys: main (rel), with (rels), names
    ({rel: name}), arguments, export, command (the one it launches, '' when unknown), why."""
    files = drops(paths)
    if not any(d["pe"] for d in files):
        return None
    by_name = {d["as"].lower(): d for d in files}
    for cmd in commands(paths):
        toks = _split(cmd)
        while toks and _base(toks[0]).lower() in _INTERP or toks and toks[0].lower() in ("/c", "/k", "/b", '""'):
            toks = toks[1:]                      # cmd /c start "" prog …
        if not toks:
            continue
        head = _base(toks[0]).lower()
        export = ""
        if head in _HOSTS and len(toks) > 1:     # rundll32 x.dll,Export args
            dll, _, export = toks[1].strip('"').partition(",")
            main, rest = by_name.get(_base(dll).lower()), toks[2:]
        elif head in _REGSVR:
            dll = next((t for t in toks[1:] if not t.startswith(("/", "-"))), "")
            main, rest, export = by_name.get(_base(dll).lower()), [], "DllRegisterServer"
            if any(t.lower() in ("/u", "-u") for t in toks[1:]):
                export = "DllUnregisterServer"
        else:
            main, rest = by_name.get(head), toks[1:]
        if not main or not main["pe"]:
            continue
        args = " ".join(_quote(by_name[_base(t).lower()]["as"]) if _base(t).lower() in by_name else t for t in rest)
        return _plan(files, main, args, export.strip(), cmd,
                     "the script launches it: " + cmd[:300])
    exes = [d for d in files if d["pe"] == "exe"]
    if len(exes) == 1:
        return _plan(files, exes[0], "", "", "", "the only program the script writes; how it launches it was not "
                     "seen, so check the arguments")
    dlls = [d for d in files if d["pe"] == "dll"]
    if not exes and len(dlls) == 1:
        return _plan(files, dlls[0], "", "", "", "the only DLL the script writes; how it loads it was not seen")
    return None


def _plan(files: list[dict], main: dict, args: str, export: str, cmd: str, why: str) -> dict:
    return {"main": main["rel"], "with": [d["rel"] for d in files if d is not main],
            "names": {d["rel"]: d["as"] for d in files}, "arguments": args, "export": export,
            "command": cmd, "why": why, "files": [{**d, "main": d is main} for d in files]}


def name_for(rel: str, names: dict | None, fallback: str) -> str:
    n = (names or {}).get(rel) or ""
    n = re.sub(r"[^A-Za-z0-9._ -]+", "_", Path(str(n)).name).strip(" .")[:100]
    return n or fallback
