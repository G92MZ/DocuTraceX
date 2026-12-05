"""A run set up the way a dropper does it.

When the static analysis saw files written (``wrote C:\\…\\name`` in Nested) and how they are launched, the
Dynamic tab can propose the run: the program started as main, the other files next to it under the names they
were given, and the rest of the command line as the arguments. ``rundll32 x.dll,Export`` and ``regsvr32 x.dll``
run the DLL with that export. Where it comes from:

* a script: JavaScript / VBScript / PowerShell / batch, and the languages of the generic resolver (Python,
  AutoIt, AutoHotkey, Perl, PHP, Ruby, Lua, Tcl…): the files it writes and the commands it launches
  (``WScript.Shell.Run``, ``ShellExecute``, ``Start-Process``, ``subprocess`` / ``os.system``, ``Run``…);
* an Office macro, when ViperMonkey emulated it: the files it dropped and the commands it executed;
* a shortcut (``.lnk``) inside a container (ISO / IMG / ZIP…) that launches a file shipped next to it — the
  usual delivery (``rundll32 payload.dll,Start``, ``cmd /c start x.exe``): the files are the shortcut's
  siblings, under their own names.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

from ..storage import CasePaths, read_json

_LAUNCH = re.compile(r"(\.Run|\.Exec|ShellExecute(Ex)?[AW]?|Win32_Process\.Create|\.Create|Start-Process|"
                     r"CreateObject\(.*\)\.Run)(\s+launches)?$", re.IGNORECASE)
_WROTE = re.compile(r": wrote (.+?)(?: → .*)?$")        # "… → EXE", "… → PE at offset 0x0 (3072 bytes)"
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
        given = _base(m.group(1))
        # a path only known on the victim's machine (<the victim's TEMP folder>): the file keeps its own name
        name = _safe(given if "<" not in given and ">" not in given else Path(rel).name)
        if not name or any(d["rel"] == rel for d in out):
            continue
        out.append({"rel": rel, "as": name, "pe": _pe_kind(paths.root / rel)})
    out += [d for d in _vm_drops(paths) if not any(o["rel"] == d["rel"] for o in out)]
    return out


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._ -]+", "_", name).strip(" .")[:100]


def _pe_kind(p: Path) -> str:
    """'exe' / 'dll' for a PE, '' otherwise."""
    try:
        head = p.read_bytes()[:4096]
        e = int.from_bytes(head[0x3C:0x40], "little")
        if head[:2] == b"MZ" and head[e:e + 4] == b"PE\0\0":
            return "dll" if int.from_bytes(head[e + 22:e + 24], "little") & 0x2000 else "exe"
    except (OSError, IndexError, ValueError):
        pass
    return ""


def _vm_drops(paths: CasePaths) -> list[dict]:
    """Files an Office macro dropped in ViperMonkey's emulation (its artifacts), under the names it wrote."""
    try:
        vm = read_json(paths.subresult("vipermonkey")) or {}
    except (OSError, ValueError):
        return []
    written = [_base(str(a.get("parameters") or "")) for a in vm.get("actions") or []
               if re.search(r"(?i)write file|dropped file|savetofile|save file", str(a.get("action") or ""))]
    out = []
    for rel in vm.get("artifacts") or []:
        p = paths.root / str(rel)
        if not p.is_file():
            continue
        name = next((w for w in written if w.lower() == p.name.lower()), p.name)
        out.append({"rel": str(rel), "as": _safe(name), "pe": _pe_kind(p)})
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
            if _LAUNCH.search(name) or (o.get("what") and name.endswith(" launches") and "value" in o):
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
    for mod in ("javascript", "vbscript", "powershell", "batch", "python", "script"):
        p = paths.subresult(mod)
        if p.is_file():
            try:
                walk(json.loads(p.read_text(encoding="utf-8")))
            except (OSError, ValueError):
                continue
    try:                                          # an Office macro emulated by ViperMonkey
        vm = read_json(paths.subresult("vipermonkey")) or {}
    except (OSError, ValueError):
        vm = {}
    for a in vm.get("actions") or []:
        if re.search(r"(?i)execute command|^shell|^run\b|wscript\.shell|\bexec\b|shellexecute",
                     str(a.get("action") or "")):
            add(a.get("parameters"))
    return found


def _quote(a: str) -> str:
    return f'"{a}"' if " " in a else a


def shortcut_sets(paths: CasePaths) -> list[tuple[list[dict], str, str]]:
    """Shortcuts inside a container (ISO / IMG / ZIP…): (their sibling files, the command line the shortcut
    runs, its name). The siblings keep the names they have in the container."""
    try:
        tree = (read_json(paths.subresult("nested")) or {}).get("tree") or []
    except (OSError, ValueError):
        return []
    from ..nested import view_path
    out: list[tuple[list[dict], str, str]] = []

    def visit(level: list) -> None:
        nodes = [n for n in level if isinstance(n, dict)]
        for n in nodes:
            if n.get("kind") == "shortcut" and n.get("view_id"):
                try:
                    view = read_json(view_path(paths, n["view_id"])) or {}
                except (OSError, ValueError):
                    view = {}
                for it in ((view.get("modules") or {}).get("shortcut") or {}).get("items") or []:
                    cmd = str(it.get("command") or " ".join(
                        str(x) for x in (it.get("target"), it.get("arguments")) if x)).strip()
                    if not cmd:
                        continue
                    sibs = [{"rel": m["stored_path"], "as": _safe(str(m.get("filename") or "")),
                             "pe": _pe_kind(paths.root / m["stored_path"])}
                            for m in nodes if m is not n and m.get("kind") != "shortcut" and m.get("stored_path")
                            and (paths.root / m["stored_path"]).is_file()]
                    if sibs:
                        out.append((sibs, cmd, str(n.get("filename") or "")))
        for n in nodes:
            visit(n.get("children") or [])
    visit(tree)
    return out


def propose(paths: CasePaths) -> dict | None:
    """The run as the dropper does it, or None when it wrote no program. Keys: main (rel), with (rels), names
    ({rel: name}), arguments, export, command (the one it launches, '' when unknown), why."""
    plan = _propose(drops(paths), commands(paths), "the script launches it: ")
    if plan:
        return plan
    for sibs, cmd, lnk in shortcut_sets(paths):
        plan = _propose(sibs, [cmd], f"the shortcut {lnk} launches it: ", fallback=False)
        if plan:
            return plan
    return None


def _propose(files: list[dict], cmds: list[str], said: str, fallback: bool = True) -> dict | None:
    if not any(d["pe"] for d in files):
        return None
    by_name = {d["as"].lower(): d for d in files}
    for cmd in cmds:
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
        return _plan(files, main, args, export.strip(), cmd, said + cmd[:300])
    if not fallback:
        return None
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
